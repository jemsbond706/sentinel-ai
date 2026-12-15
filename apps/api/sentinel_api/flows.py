"""Extract network flows (source, destination, action) from parsed firewall logs."""

import re
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal

from .geoip import Place, is_public, lookup
from .syslog_parse import SyslogMessage

Action = Literal["allow", "deny", "threat"]

DENY_WORDS = {
    "deny",
    "denied",
    "drop",
    "dropped",
    "block",
    "blocked",
    "reject",
    "rejected",
    "reset-both",
    "reset-client",
    "reset-server",
    "prevent",
}
ALLOW_WORDS = {
    "accept",
    "accepted",
    "allow",
    "allowed",
    "close",
    "permit",
    "permitted",
    "server-rst",
    "client-rst",
    "timeout",
    "start",
    "built",
    "detect",
}
THREAT_SUBTYPES = {
    "ips",
    "virus",
    "anomaly",
    "webfilter",
    "app-ctrl",
    "dlp",
    "botnet",
    "malware",
}
MIKROTIK_FLOW = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})->(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})"
)
ASA_FLOW = re.compile(
    r"(?:src|for) \S+?:(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,5}).*?(?:dst|to) \S+?:(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,5})"
)


@dataclass
class Flow:
    src: str
    dst: str
    action: Action
    dst_port: int | None = None
    src_place: Place | None = None
    dst_place: Place | None = None


def _ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ip_address(value.strip()))
    except ValueError:
        return None


def _port(value: str | None) -> int | None:
    if value and value.isdigit() and 0 < int(value) < 65536:
        return int(value)
    return None


def _action(word: str | None, default: Action = "allow") -> Action:
    text = (word or "").strip().lower()
    if text in DENY_WORDS:
        return "deny"
    if text in ALLOW_WORDS:
        return "allow"
    return default


def extract(message: SyslogMessage) -> Flow | None:
    fields = message.fields
    vendor = message.vendor
    src = dst = None
    port = None
    action: Action = "allow"
    if vendor == "fortinet":
        src, dst, port = (
            _ip(fields.get("srcip")),
            _ip(fields.get("dstip")),
            _port(fields.get("dstport")),
        )
        action = _action(fields.get("action"))
        if fields.get("type") == "utm" or fields.get("subtype") in THREAT_SUBTYPES:
            action = "threat"
    elif vendor == "paloalto":
        src, dst, port = (
            _ip(fields.get("src")),
            _ip(fields.get("dst")),
            _port(fields.get("dport")),
        )
        action = (
            "threat"
            if fields.get("type") == "THREAT"
            else _action(fields.get("action"))
        )
    elif vendor == "checkpoint" or "act" in fields or "dpt" in fields:
        src, dst = _ip(fields.get("src")), _ip(fields.get("dst"))
        port = _port(fields.get("service") or fields.get("dpt"))
        action = _action(fields.get("action") or fields.get("act"))
        product = (fields.get("product") or "").lower()
        if any(word in product for word in ("ips", "threat", "anti-bot", "anti-virus")):
            action = "threat"
    elif vendor == "mikrotik":
        match = MIKROTIK_FLOW.search(message.message)
        if match:
            src, dst, port = _ip(match[1]), _ip(match[3]), _port(match[4])
            lowered = message.message.lower()
            action = (
                "deny"
                if any(word in lowered for word in ("drop", "reject", "deny"))
                else "allow"
            )
    elif vendor == "cisco":
        match = ASA_FLOW.search(message.message)
        if match:
            src, dst, port = _ip(match[1]), _ip(match[3]), _port(match[4])
            action = (
                "deny"
                if re.search(r"\b(Deny|denied|Drop)", message.message)
                else "allow"
            )
    if not src or not dst or not (is_public(src) or is_public(dst)):
        return None
    return Flow(src, dst, action, port, lookup(src), lookup(dst))
