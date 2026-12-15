"""Syslog parsing (RFC 3164 / RFC 5424) with vendor-aware field extraction.

Supported vendor formats: FortiGate key=value, Palo Alto CSV, Check Point
Log Exporter and CEF, Cisco IOS/ASA mnemonics, MikroTik topics, generic CEF and
Linux/Windows programs. Unknown formats are still stored as plain messages.
"""

import re
from dataclasses import dataclass, field

MAX_MESSAGE = 8192
MAX_FIELDS = 64
MAX_VALUE = 256

MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
PRI = re.compile(r"^<(\d{1,3})>")
RFC5424 = re.compile(
    r"^1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<proc>\S+) (?P<msgid>\S+) "
    r"(?P<sd>-|(?:\[.*?\])+) ?(?P<msg>.*)$",
    re.S,
)
BSD_TIME = re.compile(
    rf"^(?:\d+: )?\*?(?:(?:{MONTHS}) +\d{{1,2}} (?:\d{{4}} )?\d\d:\d\d:\d\d(?:\.\d+)?"
    r"(?: [A-Z]{3,4})?:?|\d{4}-\d\d-\d\dT\S+) "
)
TAG = re.compile(r"^(?P<app>[\w./-]{1,48})(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$", re.S)
HOSTLIKE = re.compile(r"^[A-Za-z0-9][\w.:-]{0,254}$")
CISCO = re.compile(r"%(?P<fac>[A-Z0-9_-]+)-(?P<sev>[0-7])-(?P<mn>[A-Z0-9_]+):")
KEYVALUE = re.compile(r'(\w[\w-]{0,40})=("(?:[^"\\]|\\.)*"|\S*)')
CEF_PAIR = re.compile(r"(\w[\w.-]{0,40})=((?:[^\\]|\\.)*?)(?=\s+\w[\w.-]{0,40}=|$)")
CHECKPOINT_PAIR = re.compile(r'(\w[\w-]{0,40}):"((?:[^"\\]|\\.)*)"')
MIKROTIK_TOPICS = re.compile(
    r"^(?P<topics>(?:system|interface|firewall|dhcp|wireless|info|warning|error|"
    r"critical|account|script|ppp|pppoe|ipsec|ovpn|l2tp|dns|ntp|bgp|ospf|route|"
    r"hotspot|web-proxy|caps|lte|debug|e-mail|certificate|bridge|vrrp|ups|"
    r"health|radius|packet|calc|event|manager|async|isdn|gsm|smb|pptp|sstp)"
    r"(?:,[a-z-]+)*) (?P<msg>.*)$",
    re.S,
)
PALO_ALTO_TYPES = {
    "TRAFFIC",
    "THREAT",
    "SYSTEM",
    "CONFIG",
    "HIPMATCH",
    "GLOBALPROTECT",
    "USERID",
    "AUTHENTICATION",
    "DECRYPTION",
    "TUNNEL",
}
FORTI_LEVELS = {
    "emergency": 0,
    "alert": 1,
    "critical": 2,
    "error": 3,
    "warning": 4,
    "notice": 5,
    "information": 6,
    "debug": 7,
}
CEF_SEVERITY = {0: 6, 1: 6, 2: 6, 3: 6, 4: 5, 5: 4, 6: 4, 7: 3, 8: 3, 9: 2, 10: 2}


@dataclass
class SyslogMessage:
    facility: int | None = None
    severity: int | None = None
    hostname: str | None = None
    app: str | None = None
    message: str = ""
    vendor: str | None = None
    event_type: str | None = None
    fields: dict[str, str] = field(default_factory=dict)


def _limit_fields(pairs) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in pairs:
        if len(result) >= MAX_FIELDS:
            break
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1].replace('\\"', '"')
        result[key[:48]] = value[:MAX_VALUE]
    return result


def _clean(text: str) -> str:
    return "".join(
        character if character in "\t" or ord(character) >= 32 else " "
        for character in text
    ).strip()


def parse(data: bytes) -> SyslogMessage:
    text = data[:MAX_MESSAGE].decode("utf-8", errors="replace")
    text = text.lstrip("\ufeff").rstrip("\r\n\x00")
    result = SyslogMessage()
    match = PRI.match(text)
    if match and int(match.group(1)) <= 191:
        pri = int(match.group(1))
        result.facility, result.severity = pri >> 3, pri & 7
        text = text[match.end() :]

    structured = None
    rfc5424 = RFC5424.match(text)
    if rfc5424:
        result.hostname = None if rfc5424["host"] == "-" else rfc5424["host"]
        result.app = None if rfc5424["app"] == "-" else rfc5424["app"]
        structured = None if rfc5424["sd"] == "-" else rfc5424["sd"]
        text = rfc5424["msg"].lstrip("\ufeff")
    else:
        stamp = BSD_TIME.match(text)
        if stamp:
            text = text[stamp.end() :]
            first, _, rest = text.partition(" ")
            # "host tag: msg" or "tag: msg" or "host message"
            if rest and HOSTLIKE.match(first) and not first.endswith(":"):
                if not TAG.match(text) or TAG.match(rest):
                    result.hostname, text = first, rest
        tag = TAG.match(text)
        if (
            tag
            and tag["app"] != "CEF"
            and not tag["app"].isdigit()
            and not KEYVALUE.match(text)
            and not CISCO.match(text)
        ):
            result.app, text = tag["app"], tag["msg"]

    result.message = (
        _clean(text)[:MAX_MESSAGE] or _clean(structured or "")[:MAX_MESSAGE]
    )
    _enrich(result, structured)
    if result.hostname and not HOSTLIKE.match(result.hostname):
        result.hostname = None
    return result


def _enrich(result: SyslogMessage, structured: str | None) -> None:
    message = result.message
    app = (result.app or "").lower()

    if structured and ("checkpoint" in app or "product:" in structured):
        result.vendor = "checkpoint"
        result.fields = _limit_fields(CHECKPOINT_PAIR.findall(structured))
        result.event_type = result.fields.get("action") or result.fields.get("product")
        return

    if "CEF:" in message:
        _cef(result, message[message.index("CEF:") :])
        return

    if "devname=" in message and ("logid=" in message or "type=" in message):
        result.vendor = "fortinet"
        result.fields = _limit_fields(KEYVALUE.findall(message))
        kind = result.fields.get("type")
        subtype = result.fields.get("subtype")
        result.event_type = (
            "/".join(value for value in (kind, subtype) if value) or None
        )
        level = FORTI_LEVELS.get(result.fields.get("level", ""))
        if level is not None:
            result.severity = level
        result.hostname = result.hostname or result.fields.get("devname")
        return

    columns = message.split(",")
    if len(columns) > 6 and columns[3] in PALO_ALTO_TYPES:
        result.vendor = "paloalto"
        result.event_type = "/".join(value for value in columns[3:5] if value)
        names = ("future", "receive_time", "serial", "type", "subtype")
        result.fields = _limit_fields(zip(names, columns[:5], strict=False))
        if columns[3] in {"TRAFFIC", "THREAT"} and len(columns) > 30:
            extra = {
                "src": columns[7],
                "dst": columns[8],
                "rule": columns[11],
                "app": columns[14],
                "from_zone": columns[16],
                "to_zone": columns[17],
                "sport": columns[24],
                "dport": columns[25],
                "proto": columns[29],
                "action": columns[30],
            }
            if columns[3] == "THREAT" and len(columns) > 32:
                extra["threat"] = columns[32]
            result.fields.update(_limit_fields(extra.items()))
        return

    if "checkpoint" in app or ("product:" in message and 'origin:"' in message):
        result.vendor = "checkpoint"
        result.fields = _limit_fields(CHECKPOINT_PAIR.findall(message))
        result.event_type = result.fields.get("action") or result.fields.get("product")
        return

    cisco = CISCO.search(message)
    if cisco:
        result.vendor = "cisco"
        result.event_type = f"{cisco['fac']}-{cisco['mn']}"
        result.severity = int(cisco["sev"])
        return

    topics = MIKROTIK_TOPICS.match(message)
    if topics and "," in topics["topics"] or app in {"mikrotik", "routeros"}:
        result.vendor = "mikrotik"
        if topics:
            result.event_type = topics["topics"]
        return

    if app in {"sshd", "sudo", "su", "systemd", "kernel", "cron", "crond", "auditd"}:
        result.vendor = "linux"
        result.event_type = app
    elif app in {"microsoft-windows-security-auditing", "eventlog", "nxlog"}:
        result.vendor = "microsoft"
        result.event_type = app


def _cef(result: SyslogMessage, text: str) -> None:
    parts = re.split(r"(?<!\\)\|", text, maxsplit=7)
    if len(parts) < 7:
        return
    vendor = parts[1].strip().lower()
    result.vendor = {
        "check point": "checkpoint",
        "fortinet": "fortinet",
        "palo alto networks": "paloalto",
        "cisco": "cisco",
        "microsoft": "microsoft",
    }.get(vendor, re.sub(r"[^a-z0-9]+", "", vendor)[:40] or None)
    result.event_type = parts[5].strip()[:120] or None
    severity = parts[6].strip()
    if severity.isdigit() and int(severity) in CEF_SEVERITY:
        result.severity = CEF_SEVERITY[int(severity)]
    extension = parts[7] if len(parts) > 7 else ""
    pairs = [
        (key, value.replace("\\=", "=").replace("\\\\", "\\"))
        for key, value in CEF_PAIR.findall(extension)
    ]
    result.fields = _limit_fields(pairs)
    result.fields.setdefault("product", parts[2].strip()[:MAX_VALUE])


def frames(buffer: bytearray) -> list[bytes]:
    """Split a TCP stream into syslog frames (octet counting or LF framing).

    Consumed bytes are removed from the buffer. Incomplete frames stay.
    """
    output = []
    while buffer:
        match = re.match(rb"(\d{1,5}) ", bytes(buffer[:6]))
        if match and buffer[0:1] != b"<":
            length = int(match.group(1))
            start = match.end()
            if length > MAX_MESSAGE * 2:
                buffer.clear()  # broken framing; drop the stream content
                break
            if len(buffer) < start + length:
                break
            output.append(bytes(buffer[start : start + length]))
            del buffer[: start + length]
            continue
        newline = buffer.find(b"\n")
        if newline < 0:
            if len(buffer) > MAX_MESSAGE * 2:
                output.append(bytes(buffer[:MAX_MESSAGE]))
                buffer.clear()
            break
        frame = bytes(buffer[:newline]).rstrip(b"\r")
        del buffer[: newline + 1]
        if frame.strip(b"\x00 "):
            output.append(frame)
    return output
