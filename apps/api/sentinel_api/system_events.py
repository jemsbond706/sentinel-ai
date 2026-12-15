"""Device health and operations events out of syslog lines (anything that is not a cyberattack).

What counts: interface/link, VPN tunnel, HA/cluster failover, routing neighbours (BGP/OSPF), power supply /
UPS, fans, temperature, disks/RAID, memory (FortiGate conserve mode), CPU, reboots, licences/certificates,
administrator logins and configuration changes, plus any line the device itself marked emergency / alert /
critical (syslog severity 0-2).

Each event says whether something broke ("problem"), came back ("recovered") or simply happened ("info"),
and names its subject (port1, GigabitEthernet0/1, the tunnel, the neighbour) so the bot can pair a recovery
with the problem it ends. Traffic/flow logs are never read as health events.
"""

import re

from .attacks import fields

CATEGORIES = (
    "ha",
    "vpn",
    "routing",
    "power",
    "fan",
    "temperature",
    "disk",
    "memory",
    "cpu",
    "link",
    "reboot",
    "license",
    "auth",
    "config",
    "other",
)
# Cheap SQL prefilter (ILIKE ANY); lines with syslog severity 0-2 are read as well.
LIKE = (
    "%interface%",
    "%link%",
    "%updown%",
    "%port%",
    "%tunnel%",
    "%vpn%",
    "%ipsec%",
    "%failover%",
    "%ha %",
    '%subtype="ha"%',
    "%cluster%",
    "%vrrp%",
    "%hsrp%",
    "%carp%",
    "%bgp%",
    "%ospf%",
    "%neighbor%",
    "%power%",
    "%psu%",
    "%ups%",
    "%battery%",
    "%fan%",
    "%temperat%",
    "%thermal%",
    "%disk%",
    "%raid%",
    "%filesystem%",
    "%storage%",
    "%conserve%",
    "%memory%",
    "%cpu%",
    "%reboot%",
    "%restart%",
    "%cold%start%",
    "%shutdown%",
    "%licen%",
    "%expir%",
    "%login%",
    "%logon%",
    "%authentic%",
    "%configured%",
    "%config%change%",
    "%commit%",
    "%config_i%",
)

TOPICS: tuple[tuple[str, re.Pattern], ...] = tuple(
    (name, re.compile(pattern, re.I))
    for name, pattern in (
        (
            "ha",
            r"\bha\b|failover|high availability|\bcluster|redundancy|switching to (active|standby)|"
            r"\bvrrp|\bhsrp|\bcarp\b|member state",
        ),
        (
            "vpn",
            r"\bvpn|ipsec|tunnel|\bike(v2)?\b|ssl-?vpn|wireguard|strongswan|phase ?[12]",
        ),
        ("routing", r"\bbgp|\bospf|adjchange|\bneighbou?r\b|\beigrp|\bis-?is\b"),
        (
            "power",
            r"power supply|\bpsu\d*\b|power[- ]?(fail|loss|lost)|\bups\b|on battery|ac power|"
            r"redundant power",
        ),
        ("fan", r"\bfans?\b|\bfan\d|fantray"),
        ("temperature", r"temperat|overheat|thermal"),
        (
            "disk",
            r"\bdisks?\b|\braid\b|\bssd\b|\bhdd\b|file ?system|\bstorage\b|smart error|log disk",
        ),
        ("memory", r"conserve mode|\bmemory\b|\bram\b|out of memory|\boom\b"),
        ("cpu", r"\bcpu\b|processor load"),
        (
            "auth",
            r"\blog ?in\b|\blogin\b|\blogon\b|authenticat|(failed|accepted|invalid) password",
        ),
        (
            "link",
            r"\binterface\b|\blink\b|lineproto|updown|\bport\d+\b|\bether\d+|\bge-\d|gigabit|"
            r"\bintf\b|\bifnet\b|\bwan\d*\b",
        ),
        (
            "reboot",
            r"reboot|restart|cold ?start|warm ?start|system (started|boot)|power[- ]?on\b|shut ?down",
        ),
        (
            "license",
            r"licen[cs]e|subscription|certificate.{0,40}expir|expir.{0,40}certificate|contract.{0,20}expir",
        ),
        (
            "config",
            r"configured from|config(uration)? (change|changed|saved)|attribute configured|"
            r"\bcommit(ted)?\b|config_i\b|cfgpath=",
        ),
    )
)
RECOVERED = re.compile(
    r"\b(up|restored|recovered|recovery|ok|normal|resumed|established|online|cleared|inserted|returned|"
    r"leaves?|left|exits?|exited|back)\b|changed state to up|tunnel-up|state .{0,30}\bto (full|up|active)",
    re.I,
)
PROBLEM = re.compile(
    r"\b(down|fail(s|ed|ure)?|lost|loss|error|errors|critical|exceed(s|ed)?|high|degraded|full(?!\s*duplex)|offline|"
    r"unreachable|expire[sd]?|expiring|enter(s|ed)?|timeout|timed out|dead|removed|fault(y)?|alarm|over|"
    r"overload|missing|stopped|disconnected|deleted|refused|denied|invalid|bad)\b|tunnel-down|"
    r"to (down|idle|active)\b|switching to active|failover|failed over",
    re.I,
)
# A flow/traffic record has both a source address and a destination port: never a health event.
TRAFFIC = re.compile(
    r"\b(srcip|src_ip|src|sourceip|source_ip)=\S+.*\b(dstport|dst_port|dport|dpt|destination_port)=",
    re.I,
)
SUBJECTS = (
    re.compile(r"\binterface[=:\s\"]+([A-Za-z][\w/.:-]*\d[\w/.:-]*)", re.I),
    re.compile(r"\b(?:intf|ifname)[=:\s\"]+([A-Za-z]?[\w/.:-]*\d[\w/.:-]*)", re.I),
    re.compile(r"\b(port\d+)\b", re.I),
    re.compile(
        r"\b(?:vpntunnel|tunnel|phase1name|peer|remgw|remip)[=:\s\"]+([\w./:-]+)", re.I
    ),
    re.compile(r"\bneighbou?r\s+([0-9a-fA-F.:]+)", re.I),
    re.compile(r"\b((?:ether|sfp|wlan|bridge|vlan)[\w-]*\d)\b", re.I),
    re.compile(r"\b((?:ge|xe|et)-\d+/\d+/\d+)\b"),
    re.compile(r"\b(psu\s?\d+|power supply\s?\d+|fan\s?\d+|disk\s?\d+)\b", re.I),
)
CISCO_TAG = re.compile(
    r"%(?P<facility>[A-Z][A-Z0-9_]+)-(?P<sev>\d)-(?P<mnemonic>[A-Z0-9_]+)"
)
SEVERITY = {
    "ha": "critical",
    "power": "critical",
    "vpn": "high",
    "routing": "high",
    "link": "high",
    "fan": "high",
    "temperature": "high",
    "disk": "high",
    "memory": "high",
    "cpu": "medium",
    "reboot": "high",
    "license": "medium",
    "auth": "medium",
    "config": "low",
    "other": "critical",
}
INFO_ONLY = {"reboot", "config"}


def vendor_of(message: str) -> str | None:
    if "devname=" in message or "logid=" in message:
        return "FortiGate"
    if re.search(r"%(ASA|FTD)-\d-", message):
        return "Cisco ASA"
    if CISCO_TAG.search(message):
        return "Cisco"
    if ",SYSTEM," in message:
        return "Palo Alto"
    if "%%01" in message or "%%" in message and "/4/" in message:
        return "Huawei"
    if re.search(r"\b(SNMP_TRAP_LINK|RPD_|CHASSISD_|KERNEL\b)", message):
        return "Juniper"
    if re.search(r"\b(ether\d+|sfp\d+|bridge\d*) link (up|down)\b", message):
        return "MikroTik"
    if 'device="SFW"' in message:
        return "Sophos"
    return None


def text_of(message: str) -> tuple[str, dict]:
    """The words that describe the event, without key names that would mislead the keyword rules."""
    f = fields(message)
    if f.get("logdesc") or f.get("type") == "event":
        parts = (
            f.get(k, "")
            for k in (
                "logdesc",
                "msg",
                "status",
                "action",
                "subtype",
                "ha_state",
                "vpntunnel",
            )
        )
        return " ".join(p for p in parts if p), f
    return message, f


def subject_of(message: str, f: dict) -> str | None:
    for key in (
        "interface",
        "intf",
        "vpntunnel",
        "tunnelname",
        "neighbor",
        "peer",
        "sensor",
        "member",
        "user",
    ):
        if f.get(key):
            return f[key][:80]
    for pattern in SUBJECTS:
        if match := pattern.search(message):
            return match.group(1).strip(",.;\"'")[:80]
    return None


def classify(message: str, syslog_severity: int | None = None) -> dict | None:
    """A health/operations event out of one syslog line, or None when the line is not one."""
    if TRAFFIC.search(message):
        return None
    f_type = fields(message).get("type")
    if f_type in ("traffic", "utm", "anomaly"):
        return None
    text, f = text_of(message)
    topic = next((name for name, pattern in TOPICS if pattern.search(text)), None)
    tag = CISCO_TAG.search(message)
    if (
        tag
        and tag["mnemonic"] in ("UPDOWN", "CHANGED")
        and tag["facility"] in ("LINK", "LINEPROTO")
    ):
        topic = "link"
    if topic is None:
        if syslog_severity is not None and syslog_severity <= 2:
            topic = "other"
        else:
            return None

    recovered, problem = RECOVERED.search(text), PROBLEM.search(text)
    if topic == "auth":
        if re.search(r"fail|invalid|denied|\bbad\b|wrong|locked", text, re.I):
            state = "problem"
        elif re.search(r"success|logged in|login ok|accepted|\blogin\b", text, re.I):
            state = "info"
        else:
            return None
    elif topic in INFO_ONLY:
        state = "info"
    elif topic == "other":
        state = "problem"
    elif problem and recovered:
        # "changed state to up" after "was down", "leaves conserve mode": whichever comes last wins.
        state = "recovered" if recovered.start() > problem.start() else "problem"
    elif problem:
        state = "problem"
    elif recovered:
        state = "recovered"
    else:
        return None

    severity = SEVERITY[topic]
    if state == "info":
        severity = "high" if topic == "reboot" else "low"
    if topic == "temperature" and re.search(r"critical|shutdown|exceed", text, re.I):
        severity = "critical"
    if topic in ("disk", "memory") and re.search(r"full|out of|fail", text, re.I):
        severity = "critical" if topic == "disk" else "high"
    if syslog_severity is not None and syslog_severity <= 2 and state == "problem":
        severity = "critical"

    time = " ".join(p for p in (f.get("date"), f.get("time")) if p) or None
    return {
        "vendor": vendor_of(message),
        "category": topic,
        "state": state,
        "severity": severity,
        "subject": subject_of(message, f),
        "device": f.get("devname") or f.get("device_name") or f.get("hostname"),
        "time": time,
        "message": (
            f.get("msg") or f.get("logdesc") or re.sub(r"^<\d+>", "", message)
        ).strip()[:300],
    }
