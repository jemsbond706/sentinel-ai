"""Syslog parsing, framing, source matching and rate limiting: pure code with no I/O, so every rule here is
unit-tested. Messages are data: nothing in a message is ever executed, interpreted as markup or used as a
query. The receiver stores the cleaned text and the web page renders it as plain text."""

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

MAX_MESSAGE_BYTES = 8192
FACILITIES = (
    "kern",
    "user",
    "mail",
    "daemon",
    "auth",
    "syslog",
    "lpr",
    "news",
    "uucp",
    "cron",
    "authpriv",
    "ftp",
    "ntp",
    "security",
    "console",
    "solaris-cron",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
)
SEVERITIES = (
    "emergency",
    "alert",
    "critical",
    "error",
    "warning",
    "notice",
    "info",
    "debug",
)

PRI = re.compile(rb"^<(\d{1,3})>")
# Control characters other than tab are removed: they can corrupt terminals and log viewers downstream.
CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f\u0080-\u009f  ‪-‮⁦-⁩]")
RFC5424 = re.compile(
    r"^1 (?P<ts>\S{1,64}) (?P<host>\S{1,255}) (?P<app>\S{1,48}) (?P<procid>\S{1,128}) (?P<msgid>\S{1,32}) "
    r"(?P<rest>.*)$",
    re.S,
)
SD_ELEMENT = re.compile(r'\[(?:[^\]"\\]|\\.|"(?:[^"\\]|\\.)*")*\]')
RFC3164_TS = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (?P<day>[ 0-3]?\d) "
    r"(?P<time>[0-2]\d:[0-5]\d:[0-5]\d)(?:\.\d{1,6})? "
)
TAG = re.compile(
    r"^(?P<app>[A-Za-z0-9_./%-]{1,48})(?:\[(?P<procid>[^\]\s]{1,128})\])?:(?: |$)"
)
HOSTNAME = re.compile(r"^[A-Za-z0-9_.:%-]{1,255}$")
MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)
DEFAULT_PRI = 13  # user.notice, RFC 3164 section 4.3.3


@dataclass(frozen=True)
class Parsed:
    format: str
    facility: int
    severity: int
    event_time: datetime | None
    hostname: str | None
    app: str | None
    procid: str | None
    msgid: str | None
    message: str


def clean(text: str) -> str:
    return CONTROL.sub(" ", text).strip()


def decode(raw: bytes) -> str:
    """UTF-8 with replacement (devices send Latin-1 and garbage too), BOM removed, size bounded."""
    raw = raw[:MAX_MESSAGE_BYTES].rstrip(b"\r\n\x00")
    text = raw.decode("utf-8", errors="replace")
    return text.replace("﻿", "")


def field(value: str) -> str | None:
    return None if value == "-" else clean(value) or None


def sane_time(value: datetime, now: datetime) -> datetime | None:
    """Device clocks are often wrong; a timestamp far in the future or before 2000 is ignored, not trusted."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    if value > now + timedelta(days=1) or value.year < 2000:
        return None
    return value


def parse_5424_time(value: str, now: datetime) -> datetime | None:
    if value == "-":
        return None
    try:
        return sane_time(datetime.fromisoformat(value), now)
    except ValueError:
        return None


def parse_3164_time(match: re.Match, now: datetime) -> datetime | None:
    """RFC 3164 has no year or zone: assume UTC and the most recent year that is not in the future."""
    try:
        hour, minute, second = (int(part) for part in match["time"].split(":"))
        moment = datetime(
            now.year,
            MONTHS.index(match["mon"]) + 1,
            int(match["day"]),
            hour,
            minute,
            second,
            tzinfo=UTC,
        )
    except ValueError:
        return None
    if moment > now + timedelta(days=1):
        try:
            moment = moment.replace(year=now.year - 1)
        except ValueError:  # 29 February
            return None
    return sane_time(moment, now)


def bounded(text: str) -> str:
    encoded = text.encode()
    if len(encoded) <= MAX_MESSAGE_BYTES:
        return text
    return encoded[:MAX_MESSAGE_BYTES].decode("utf-8", errors="ignore")


def parse(raw: bytes, now: datetime | None = None) -> Parsed:
    now = now or datetime.now(UTC)
    pri = DEFAULT_PRI
    match = PRI.match(raw)
    if (
        match
        and int(match[1]) <= 191
        and not (len(match[1]) > 1 and match[1].startswith(b"0"))
    ):
        pri = int(match[1])
        raw = raw[match.end() :]
    else:
        match = None
    facility, severity = divmod(pri, 8)
    text = decode(raw)

    if match and (m := RFC5424.match(text)):
        rest = m["rest"]
        structured = ""
        if rest.startswith("-"):
            rest = rest[1:]
        else:
            position = 0
            while sd := SD_ELEMENT.match(rest, position):
                position = sd.end()
            structured, rest = rest[:position], rest[position:]
        message = clean(rest.removeprefix(" "))
        if structured:
            message = f"{clean(structured)} {message}".strip()
        hostname = field(m["host"])
        return Parsed(
            "rfc5424",
            facility,
            severity,
            parse_5424_time(m["ts"], now),
            hostname if hostname and HOSTNAME.match(hostname) else None,
            field(m["app"]),
            field(m["procid"]),
            field(m["msgid"]),
            bounded(message),
        )

    if match and (m := RFC3164_TS.match(text)):
        event_time = parse_3164_time(m, now)
        rest = text[m.end() :]
        hostname = None
        first, _, remainder = rest.partition(" ")
        if not TAG.match(rest) and HOSTNAME.match(first) and remainder:
            hostname, rest = first, remainder
        app = procid = None
        if tag := TAG.match(rest):
            app, procid = tag["app"], tag["procid"]
            rest = rest[tag.end() :]
        return Parsed(
            "rfc3164",
            facility,
            severity,
            event_time,
            hostname,
            app,
            procid,
            None,
            bounded(clean(rest)),
        )

    return Parsed(
        "raw", facility, severity, None, None, None, None, None, bounded(clean(text))
    )


class FrameError(ValueError):
    pass


class Framer:
    """RFC 6587 TCP framing: octet counting ("LEN SP MSG") or newline-terminated, detected per frame.
    An oversized newline frame is cut at MAX_MESSAGE_BYTES and the rest of that line is discarded."""

    def __init__(self, limit: int = MAX_MESSAGE_BYTES):
        self.limit = limit
        self.buffer = bytearray()
        self.skipping = False

    def feed(self, data: bytes) -> list[bytes]:
        self.buffer.extend(data)
        frames: list[bytes] = []
        while self.buffer:
            if self.skipping:
                end = self.buffer.find(b"\n")
                if end < 0:
                    self.buffer.clear()
                    break
                del self.buffer[: end + 1]
                self.skipping = False
                continue
            if self.buffer[:1].isdigit():
                space = self.buffer.find(b" ", 0, 8)
                if space < 0:
                    if len(self.buffer) >= 8:
                        raise FrameError("invalid octet count")
                    break
                digits = bytes(self.buffer[:space])
                if not digits.isdigit() or digits.startswith(b"0"):
                    raise FrameError("invalid octet count")
                length = int(digits)
                if length > self.limit:
                    raise FrameError("frame too large")
                if len(self.buffer) < space + 1 + length:
                    break
                frames.append(bytes(self.buffer[space + 1 : space + 1 + length]))
                del self.buffer[: space + 1 + length]
                continue
            end = self.buffer.find(b"\n")
            if end < 0:
                if len(self.buffer) > self.limit:
                    frames.append(bytes(self.buffer[: self.limit]))
                    self.buffer.clear()
                    self.skipping = True
                break
            frame = bytes(self.buffer[:end])
            del self.buffer[: end + 1]
            if frame.strip(b"\r\x00 "):
                frames.append(frame[: self.limit])
        return [frame for frame in frames if frame.strip()]


@dataclass(frozen=True)
class Source:
    org_id: UUID
    id: UUID
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    # The least this source must use: any < tcp < tls.
    transport: str = "any"

    def takes(self, transport: str) -> bool:
        """UDP carries whatever sender address its author likes; TCP needs an answer from it; TLS needs a certificate."""
        order = ("udp", "tcp", "tls")
        least = {"any": "udp"}.get(self.transport, self.transport)
        return order.index(transport) >= order.index(least)


def sender_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    address = ipaddress.ip_address(value.split("%", 1)[0])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


class SourceMap:
    """Registered networks never overlap (database exclusion constraint), so the first hit is the only hit.
    Lookup is one dictionary probe per distinct prefix length."""

    def __init__(self, sources: list[Source]):
        self.by_prefix: dict[tuple[int, int], dict] = {}
        for source in sources:
            key = (source.network.version, source.network.prefixlen)
            self.by_prefix.setdefault(key, {})[source.network] = source
        self.count = len(sources)

    def match(self, sender: str) -> Source | None:
        try:
            address = sender_address(sender)
        except ValueError:
            return None
        for (version, prefixlen), networks in self.by_prefix.items():
            if version != address.version:
                continue
            network = ipaddress.ip_network(f"{address}/{prefixlen}", strict=False)
            if found := networks.get(network):
                return found
        return None


class TokenBucket:
    """Per-source rate limit: `rate` messages per second on average, short bursts up to `burst`."""

    def __init__(self, rate: float, burst: int, now: float):
        self.rate = rate
        self.burst = float(burst)
        self.tokens = float(burst)
        self.updated = now

    def allow(self, now: float) -> bool:
        self.tokens = min(self.burst, self.tokens + (now - self.updated) * self.rate)
        self.updated = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


def validate_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """A source network: host bits must be zero, at most /16 (IPv4) or /48 (IPv6), and not a range that
    could never carry a real device (unspecified, multicast, broadcast)."""
    network = ipaddress.ip_network(value.strip(), strict=True)
    if network.version == 4 and network.prefixlen < 16:
        raise ValueError("network_too_large")
    if network.version == 6 and network.prefixlen < 48:
        raise ValueError("network_too_large")
    address = network.network_address
    if (
        address.is_unspecified
        or address.is_multicast
        or (
            network.version == 4 and address == ipaddress.IPv4Address("255.255.255.255")
        )
    ):
        raise ValueError("network_not_allowed")
    return network
