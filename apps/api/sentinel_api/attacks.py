"""Attack events (DoS/anomaly, IPS/IDS, threat) out of firewall syslog lines, whatever the vendor, and IP
reputation for the attacker.

Each organization may run a different firewall, so the vendor is recognised per line:
  FortiGate (key=value, subtype anomaly/ips), Palo Alto PAN-OS (CSV THREAT logs), Cisco ASA/FTD (%ASA-x-4000nn
  IDS messages), Sophos Firewall (log_type IDP / ATP), Suricata / Snort (fast.log and EVE JSON alerts:
  pfSense, OPNsense, Security Onion ...) and any device that speaks CEF (Check Point, Sophos, Trend Micro,
  Fortinet, Barracuda ...). Every parser returns the same event shape; the vendor's name is part of it.

Parsing is done when reading (the syslog receiver stays a plain, fast writer).

IP reputation (VPN/proxy/hosting, ISP) comes from IPHub only when IPHUB_API_KEY is set: the attacker's
public address is sent to iphub.info (an external service the owner opts into with the key). Private
addresses are never sent. Answers are cached for a day.
"""

import csv
import json
import os
import re
from ipaddress import ip_address
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from redis.exceptions import RedisError

from .storage import connect_redis

SEVERITIES = ("critical", "high", "medium", "low", "information")
# Cheap SQL prefilter (LIKE ANY) so only candidate lines are parsed.
LIKE = (
    '%subtype="anomaly"%',
    '%subtype="ips"%',
    "%subtype=anomaly%",
    "%subtype=ips%",
    "%,THREAT,%",
    "%ASA-_-4000%",
    "%FTD-_-4000%",
    '%log_type="IDP"%',
    '%log_type="Advanced Threat Protection"%',
    "%log_type=IDP%",
    "%[Classification:%",
    '%"event_type":"alert"%',
    '%"event_type": "alert"%',
    "%CEF:%",
    # Unknown vendors (MikroTik, Kerio, Huawei, UserGate, ...): attack words anywhere in the line.
    "%attack%",
    "%intrusion%",
    "%flood%",
    "%ddos%",
    "%scan%",
    "%threat%",
    "%exploit%",
    "%malware%",
    "%virus%",
    "%botnet%",
    "%brute%",
    "%ips/%",
    "%ids/%",
    "%anomal%",
)
KV = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|[^\s"]+)')
REPEATS = re.compile(r"repeats (\d+) times")
DOS_WORDS = ("flood", "dos", "anomaly", "scan", "sweep")


def fields(message: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in KV.findall(message):
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1].replace('\\"', '"')
        out.setdefault(key.lower(), value[:500])
    return out


def number(value) -> int | None:
    try:
        return int(str(value).strip()) if value not in (None, "") else None
    except ValueError:
        return None


def public_ip(value: str | None) -> str | None:
    try:
        address = ip_address((value or "").strip())
    except ValueError:
        return None
    return str(address) if address.is_global else None


def https(url: str | None) -> str | None:
    return url if url and url.startswith(("https://", "http://")) else None


def level(value: str | None, default: str = "medium") -> str:
    value = (value or "").strip().lower()
    aliases = {
        "crit": "critical",
        "alert": "critical",
        "emergency": "critical",
        "error": "high",
        "warning": "medium",
        "warn": "medium",
        "informational": "information",
        "info": "information",
        "notice": "low",
    }
    value = aliases.get(value, value)
    return value if value in SEVERITIES else default


def event(vendor: str, **values) -> dict:
    base = {
        "vendor": vendor,
        "time": None,
        "device": None,
        "kind": "attack",
        "severity": "medium",
        "src_ip": None,
        "src_country": None,
        "src_port": None,
        "dst_ip": None,
        "dst_port": None,
        "attack": "?",
        "service": None,
        "proto": None,
        "repeats": None,
        "action": None,
        "message": "",
        "link": None,
        "link_name": None,
    }
    base.update({k: v for k, v in values.items() if v not in (None, "")})
    base["message"] = (base["message"] or "")[:500]
    return base


PROTO = {"tcp": 6, "udp": 17, "icmp": 1, "ipv6-icmp": 58, "sctp": 132}


def proto_number(value) -> int | None:
    return (
        number(value)
        if str(value or "").isdigit()
        else PROTO.get(str(value or "").lower())
    )


# ---------- vendors ----------


def fortigate(message: str) -> dict | None:
    if "devname=" not in message and "logid=" not in message:
        return None
    f = fields(message)
    subtype = f.get("subtype") or (
        f.get("type") if f.get("type") in ("anomaly", "ips") else None
    )
    if subtype not in ("anomaly", "ips") or not f.get("srcip"):
        return None
    text = f.get("msg", "")
    repeats = number(f.get("count"))
    if repeats is None and (match := REPEATS.search(text)):
        repeats = int(match.group(1))
    name = f.get("attack") or f.get("attackname") or "?"
    return event(
        "FortiGate",
        time=" ".join(p for p in (f.get("date"), f.get("time")) if p),
        device=f.get("devname"),
        kind=subtype,
        severity=level(f.get("severity") or f.get("crlevel"), level(f.get("level"))),
        src_ip=f.get("srcip"),
        src_country=f.get("srccountry") if f.get("srccountry") != "Reserved" else None,
        src_port=number(f.get("srcport")),
        dst_ip=f.get("dstip"),
        dst_port=number(f.get("dstport")),
        attack=name,
        service=f.get("service"),
        proto=number(f.get("proto")),
        repeats=repeats,
        action=f.get("action"),
        message=text,
        link=https(f.get("ref"))
        or f"https://www.fortiguard.com/search?q={quote(name)}&engine=1",
        link_name="FortiGuard",
    )


def palo_alto(message: str) -> dict | None:
    """PAN-OS THREAT log (CSV): subtype vulnerability / spyware / virus / flood / scan / wildfire."""
    index = message.find(",THREAT,")
    if index < 0:
        return None
    # The CSV starts right after the syslog header: at the last space before its first comma.
    start = message.rfind(" ", 0, message.find(","))
    cols = next(iter(csv.reader([message[start + 1 :]])), [])
    if len(cols) < 35 or cols[3] != "THREAT":
        return None
    threat = cols[32]
    threat_id = (re.search(r"\((\d+)\)", threat) or [None, None])[1]
    name = re.sub(r"\(\d+\)$", "", threat).strip() or threat
    subtype = cols[4]
    return event(
        "Palo Alto",
        time=cols[6] or cols[1],
        device=cols[2] or None,
        kind="flood" if subtype == "flood" else subtype,
        severity=level(cols[34]),
        src_ip=cols[7],
        dst_ip=cols[8],
        src_country=cols[37]
        if len(cols) > 37 and not re.match(r"^\d|^10\.|^192\.168", cols[37])
        else None,
        src_port=number(cols[24]),
        dst_port=number(cols[25]),
        attack=name,
        service=cols[14],
        proto=proto_number(cols[29]),
        repeats=number(cols[23]),
        action=cols[30],
        message=f"{subtype}: {cols[33]} {cols[31]}".strip(),
        link=f"https://threatvault.paloaltonetworks.com/?query={threat_id}"
        if threat_id
        else None,
        link_name="Threat Vault",
    )


CISCO = re.compile(
    r"%(?P<kind>ASA|FTD)-(?P<sev>\d)-(?P<id>4000\d\d):\s*IDS:(?P<sig>\d+)\s+(?P<name>.+?)\s+from\s+"
    r"(?P<src>[0-9a-fA-F:.]+)\s+to\s+(?P<dst>[0-9a-fA-F:.]+)\s+on interface\s+(?P<iface>\S+)"
)


def cisco(message: str) -> dict | None:
    match = CISCO.search(message)
    if not match:
        return None
    severity = {
        "0": "critical",
        "1": "critical",
        "2": "critical",
        "3": "high",
        "4": "medium",
    }.get(match["sev"], "low")
    return event(
        "Cisco " + match["kind"],
        kind="ids",
        severity=severity,
        src_ip=match["src"],
        dst_ip=match["dst"],
        attack=f"{match['name']} (IDS {match['sig']})",
        message=match.group(0)[1:300],
        service=f"interface {match['iface']}",
    )


def sophos(message: str) -> dict | None:
    f = fields(message)
    if f.get("log_type") not in ("IDP", "Advanced Threat Protection") or not f.get(
        "src_ip"
    ):
        return None
    return event(
        "Sophos",
        time=" ".join(p for p in (f.get("date"), f.get("time")) if p),
        device=f.get("device_name") or f.get("device"),
        kind="ips" if f["log_type"] == "IDP" else "atp",
        severity=level(f.get("priority") or f.get("severity") or f.get("log_subtype")),
        src_ip=f.get("src_ip"),
        src_country=f.get("src_country_code") or f.get("src_country"),
        src_port=number(f.get("src_port")),
        dst_ip=f.get("dst_ip"),
        dst_port=number(f.get("dst_port")),
        attack=f.get("signature_msg") or f.get("threatname") or f.get("message") or "?",
        service=f.get("classification") or f.get("log_component"),
        proto=proto_number(f.get("protocol")),
        action=f.get("log_subtype") or f.get("action"),
        message=f.get("message", ""),
    )


FAST = re.compile(
    r"\[(?P<gid>\d+):(?P<sid>\d+):\d+\]\s*(?P<name>.*?)\s*\[Classification:\s*(?P<cls>[^\]]*)\]\s*"
    r"\[Priority:\s*(?P<pri>\d)\]\s*\{(?P<proto>[^}]+)\}\s*(?P<src>[0-9a-fA-F:.]+?)(?::(?P<sport>\d+))?\s*->\s*"
    r"(?P<dst>[0-9a-fA-F:.]+?)(?::(?P<dport>\d+))?\s*$"
)
PRIORITY = {1: "high", 2: "medium", 3: "low", 4: "information"}


def suricata(message: str) -> dict | None:
    brace = message.find("{")
    if '"event_type"' in message and brace >= 0:
        try:
            data = json.loads(message[brace:])
        except ValueError:
            return None
        if data.get("event_type") != "alert" or not data.get("src_ip"):
            return None
        alert = data.get("alert") or {}
        return event(
            "Suricata",
            time=str(data.get("timestamp", ""))[:19].replace("T", " "),
            device=data.get("host"),
            kind="ids",
            severity=PRIORITY.get(number(alert.get("severity")) or 3, "low"),
            src_ip=data.get("src_ip"),
            src_port=number(data.get("src_port")),
            dst_ip=data.get("dest_ip"),
            dst_port=number(data.get("dest_port")),
            attack=alert.get("signature", "?"),
            service=alert.get("category"),
            proto=proto_number(data.get("proto")),
            action=alert.get("action"),
            message=f"SID {alert.get('signature_id', '?')}",
        )
    match = FAST.search(message)
    if not match:
        return None
    return event(
        "Suricata/Snort",
        kind="ids",
        severity=PRIORITY.get(int(match["pri"]), "low"),
        src_ip=match["src"],
        src_port=number(match["sport"]),
        dst_ip=match["dst"],
        dst_port=number(match["dport"]),
        attack=match["name"] or "?",
        service=match["cls"],
        proto=proto_number(match["proto"]),
        message=f"SID {match['gid']}:{match['sid']}",
    )


CEF_ATTACK = re.compile(
    r"ips|ids|intrusion|attack|threat|anomal|flood|dos|exploit|malware|virus|scan|botnet",
    re.I,
)


def cef(message: str) -> dict | None:
    index = message.find("CEF:")
    if index < 0:
        return None
    parts = re.split(r"(?<!\\)\|", message[index:], maxsplit=7)
    if len(parts) < 8:
        return None
    _, vendor, product, _, signature, name, severity, extension = parts
    ext = {}
    for pair in re.split(r"\s+(?=[A-Za-z0-9_]+=)", extension.strip()):
        key, _, value = pair.partition("=")
        ext.setdefault(key.lower(), value.replace("\\=", "=").strip()[:500])
    category = ext.get("cat", "")
    sev_number = number(severity)
    if sev_number is not None:
        mapped = (
            "critical"
            if sev_number >= 9
            else "high"
            if sev_number >= 7
            else "medium"
            if sev_number >= 4
            else "low"
        )
    else:
        mapped = level(severity)
    if not ext.get("src") or not (
        CEF_ATTACK.search(category)
        or CEF_ATTACK.search(name)
        or mapped in ("critical", "high")
    ):
        return None
    label = (
        " ".join(dict.fromkeys(w for w in (vendor.strip(), product.strip()) if w))
        or "CEF"
    )
    return event(
        label,
        device=ext.get("dvchost") or ext.get("dvc"),
        kind=category or "attack",
        severity=mapped,
        src_ip=ext.get("src"),
        dst_ip=ext.get("dst"),
        src_port=number(ext.get("spt")),
        dst_port=number(ext.get("dpt")),
        attack=name or signature,
        service=ext.get("app"),
        proto=proto_number(ext.get("proto")),
        repeats=number(ext.get("cnt")),
        action=ext.get("act"),
        message=ext.get("msg", ""),
    )


# ---------- any other vendor ----------

GENERIC_WORDS = re.compile(
    r"attack|intrusion|flood|ddos|\bdos\b|port ?scan|scan(?:ning|ner)?\b|threat|exploit|malware|virus|botnet|"
    r"brute|\bips\b|\bids\b|anomal",
    re.I,
)
# A line a known vendor's parser owns but did not call an attack is not an attack: no second guess.
KNOWN = re.compile(
    r"devname=|logid=|CEF:|,(TRAFFIC|THREAT|SYSTEM|CONFIG),|%(ASA|FTD)-|log_type=|\"event_type\""
)
GENERIC_KV = re.compile(
    # key=value, or "Key: value" when that value is not itself the start of a key=value pair.
    r"([A-Za-z][A-Za-z0-9_.-]*)(?:\s*=\s*|:\s+)(\"[^\"]*\"|'[^']*'|[^\s,;()\"'=]+)(?![\w.-]*\s*=)"
)
# Huawei-style "(Key=value with spaces, Key=value)": a value runs to the next ", Key=" or the closing bracket.
LISTED_KV = re.compile(
    r"([A-Za-z][A-Za-z0-9_]*)=([^,()=]+?)\s*(?=,\s*[A-Za-z][A-Za-z0-9_]*=|\)|$)"
)
ARROW = re.compile(
    r"(?P<src>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<sport>\d+))?\s*->\s*(?P<dst>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<dport>\d+))?"
)
ALIASES = {
    "src_ip": (
        "srcip",
        "src",
        "sourceip",
        "sourceaddress",
        "srcaddr",
        "clientip",
        "attackerip",
        "ipsrc",
        "fromip",
    ),
    "dst_ip": (
        "dstip",
        "dst",
        "destip",
        "destinationip",
        "destinationaddress",
        "dstaddr",
        "targetip",
        "ipdst",
        "toip",
    ),
    "src_port": ("srcport", "sport", "sourceport", "spt"),
    "dst_port": ("dstport", "dport", "destport", "destinationport", "dpt"),
    "attack": (
        "attack",
        "attackname",
        "threatname",
        "threat",
        "signature",
        "signaturename",
        "signame",
        "rulename",
        "eventname",
        "name",
        "event",
    ),
    "severity": ("severity", "level", "priority", "risklevel", "risk"),
    "action": ("action", "act", "result"),
    "proto": ("proto", "protocol"),
    "country": ("srccountry", "sourcecountry", "country"),
    "message": ("msg", "message", "description", "detail"),
    "time": ("time", "datetime", "timestamp", "date"),
    "device": ("devname", "devicename", "device", "hostname", "host"),
}


def generic(message: str) -> dict | None:
    """Best effort for devices without a dedicated parser: key=value / key: value pairs in any spelling, or
    'a.b.c.d:port->e.f.g.h:port' text (MikroTik-style). Only lines with attack words count."""
    if KNOWN.search(message):
        return None
    pairs: dict[str, str] = {}
    for key, value in LISTED_KV.findall(message) + GENERIC_KV.findall(message):
        pairs.setdefault(
            re.sub(r"[^a-z0-9]", "", key.lower()), value.strip().strip("\"'")[:500]
        )

    def pick(name):
        return next((pairs[k] for k in ALIASES[name] if pairs.get(k)), None)

    src, dst = pick("src_ip"), pick("dst_ip")
    sport, dport = pick("src_port"), pick("dst_port")
    if not (src and ip_ok(src)) and (arrow := ARROW.search(message)):
        src, dst, sport, dport = (
            arrow["src"],
            arrow["dst"],
            arrow["sport"],
            arrow["dport"],
        )
    if not src or not ip_ok(src):
        return None
    words = " ".join(v for k, v in pairs.items()) + " " + GENERIC_KV.sub(" ", message)
    found = GENERIC_WORDS.search(words)
    if not found:
        return None
    # A named attack field, else the word that made it an attack (e.g. a MikroTik log prefix "PORTSCAN").
    name = pick("attack") or next(
        (
            token
            for token in re.findall(r"[\w-]+", words)
            if GENERIC_WORDS.search(token)
        ),
        found.group(0),
    )
    sev = pick("severity")
    return event(
        "Firewall",
        time=pick("time"),
        device=pick("device"),
        kind="attack",
        severity=level(
            sev,
            "high"
            if re.search(r"ddos|flood|exploit|botnet|malware", words, re.I)
            else "medium",
        ),
        src_ip=src,
        dst_ip=dst if dst and ip_ok(dst) else None,
        src_port=number(sport),
        dst_port=number(dport),
        src_country=pick("country"),
        attack=name,
        proto=proto_number(pick("proto")),
        action=pick("action"),
        message=pick("message") or "",
    )


def ip_ok(value: str) -> bool:
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


PARSERS = (fortigate, palo_alto, cisco, sophos, suricata, cef, generic)


def attack(message: str) -> dict | None:
    """An attack event out of one firewall/IDS log line of any supported vendor, or None."""
    for parser in PARSERS:
        try:
            found = parser(message)
        except (ValueError, IndexError, KeyError, TypeError):
            found = None
        if found and found["src_ip"]:
            return found
    return None


# ---------- IP reputation ----------

BLOCK = {0: "residential", 1: "hosting", 2: "mixed"}


def reputation(ip: str, opener=urlopen) -> dict | None:
    """{'kind': residential|hosting|mixed, 'isp', 'country'} from IPHub, cached; None when not available."""
    address = public_ip(ip)
    key = os.getenv("IPHUB_API_KEY", "").strip()
    if not address or not key:
        return None
    cache_key = f"nazar:iphub:{address}"
    try:
        with connect_redis() as client:
            cached = client.get(cache_key)
        if cached:
            return json.loads(cached)
    except (RedisError, ValueError):
        pass
    request = Request(f"https://v2.api.iphub.info/ip/{address}", headers={"X-Key": key})
    try:
        with opener(request, timeout=4) as response:  # noqa: S310 - fixed https host
            body = json.loads(response.read())
    except (HTTPError, URLError, TimeoutError, OSError, ValueError):
        return None
    result = {
        "kind": BLOCK.get(body.get("block"), "mixed"),
        "isp": str(body.get("isp") or "")[:120] or None,
        "country": str(body.get("countryCode") or "")[:4] or None,
    }
    try:
        with connect_redis() as client:
            client.set(cache_key, json.dumps(result), ex=86400)
    except RedisError:
        pass
    return result
