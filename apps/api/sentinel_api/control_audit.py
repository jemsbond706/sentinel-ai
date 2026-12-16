"""Firewall / security-control rule audit ("expertise").

An analyst provides a configuration -- a firewall policy, a router ACL, a host firewall, a cloud security group,
a WAF or proxy rule set -- by pasting it or uploading the file. Nazar parses the rules into one normal shape and
checks whether they are set correctly: permissive any-any rules, insecure services exposed to the whole world,
a missing default-deny, management reachable from anywhere, unrestricted egress, dead (shadowed) rules, duplicates
and missing logging. The result is an evidence report: every finding points at the exact rule line, says what is
wrong at which OSI layer, how to fix it, and how to prove it.

Nothing here connects to a device or applies a rule. The raw text is parsed and dropped; only the parsed rules and
the findings are stored. Reading a configuration is not an attack, so no scope authorization is needed to audit one.
"""

import csv
import io
import ipaddress
import re
from dataclasses import dataclass, field
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

MAX_BYTES = 2 * 1024 * 1024
MAX_LINES = 20000
MAX_RULES = 5000
MAX_PER_DAY = 200
CRITICAL_AT = 60
WEAK_AT = 20

# code: (weight, OSI layer, "")
CHECKS: dict[str, tuple[int, str]] = {
    "any_any_allow": (40, "L3-L4"),
    "insecure_service_critical": (35, "L4-L7"),
    "insecure_service_high": (20, "L4-L7"),
    "insecure_service_medium": (10, "L4"),
    "cleartext_service": (15, "L7"),
    "mgmt_from_any": (20, "L4"),
    "no_default_deny": (25, "L3"),
    "egress_unrestricted": (10, "L3-L4"),
    "broad_source": (8, "L3"),
    "any_service_allow": (8, "L4"),
    "broad_port_range": (3, "L4"),
    "no_logging": (3, "L7"),
    "shadowed_rule": (8, "L3-L4"),
    "never_matches": (10, "L3-L4"),
    "duplicate_rule": (2, "L3-L4"),
    "disabled_rule": (0, ""),
}

# port -> (code suffix, service label, cleartext?)
RISKY = {
    23: ("critical", "Telnet", True),
    2375: ("critical", "Docker API", True),
    445: ("high", "SMB", False),
    135: ("high", "RPC", False),
    139: ("high", "NetBIOS", False),
    3389: ("high", "RDP", False),
    5900: ("high", "VNC", False),
    1433: ("high", "MSSQL", False),
    3306: ("high", "MySQL", False),
    5432: ("high", "PostgreSQL", False),
    27017: ("high", "MongoDB", False),
    6379: ("high", "Redis", False),
    9200: ("high", "Elasticsearch", False),
    11211: ("high", "Memcached", False),
    513: ("critical", "rlogin", True),
    514: ("high", "rsh/syslog", True),
    21: ("high", "FTP", True),
    69: ("high", "TFTP", True),
    161: ("medium", "SNMP", True),
    162: ("medium", "SNMP trap", True),
    389: ("medium", "LDAP", True),
    1900: ("medium", "UPnP", False),
    5984: ("high", "CouchDB", False),
    2379: ("high", "etcd", False),
    8020: ("medium", "Hadoop", False),
    512: ("critical", "rexec", True),
}
MGMT_PORTS = {22, 23, 3389, 5985, 5986, 8443, 10000}
PORT_NAMES = {
    "telnet": 23,
    "ssh": 22,
    "ftp": 21,
    "ftp-data": 20,
    "tftp": 69,
    "smtp": 25,
    "domain": 53,
    "dns": 53,
    "http": 80,
    "www": 80,
    "https": 443,
    "pop3": 110,
    "imap": 143,
    "snmp": 161,
    "ldap": 389,
    "smb": 445,
    "microsoft-ds": 445,
    "ms-wbt-server": 3389,
    "rdp": 3389,
    "mysql": 3306,
    "ms-sql-s": 1433,
    "vnc": 5900,
    "rlogin": 513,
    "shell": 514,
    "exec": 512,
    "ntp": 123,
    "sip": 5060,
    "rtsp": 554,
}
# FortiGate / common service name -> port
SERVICE_PORTS = {
    "HTTPS": 443,
    "HTTP": 80,
    "SSH": 22,
    "TELNET": 23,
    "FTP": 21,
    "FTP_GET": 21,
    "FTP_PUT": 21,
    "DNS": 53,
    "SMTP": 25,
    "POP3": 110,
    "IMAP": 143,
    "RDP": 3389,
    "MS-SQL": 1433,
    "MYSQL": 3306,
    "VNC": 5900,
    "SNMP": 161,
    "LDAP": 389,
    "SMB": 445,
    "NTP": 123,
    "SIP": 5060,
    "RADIUS": 1812,
    "WINS": 1512,
    "TFTP": 69,
    "PING": 0,
    "ALL_ICMP": 0,
    "SAMBA": 445,
}
INTERNET = ipaddress.ip_network("0.0.0.0/0")


@dataclass
class Rule:
    index: int
    raw: str
    chain: str = ""
    direction: str = "any"  # in | out | any
    action: str = "allow"  # allow | deny | other
    proto: set[str] = field(default_factory=lambda: {"any"})
    src_nets: list = field(default_factory=list)  # empty = any
    dst_nets: list = field(default_factory=list)
    ports: list = field(default_factory=list)  # list[(lo, hi)]; empty = any
    service: str = ""
    log: bool | None = None
    disabled: bool = False


@dataclass
class Config:
    fmt: str
    rules: list = field(default_factory=list)
    default_allow: dict = field(default_factory=dict)  # chain -> True if default ACCEPT
    terminal_deny: set = field(default_factory=set)  # chains that end in a deny-all


def nets(text: str) -> list:
    """Normalise a source/destination into a list of networks; empty list means 'any'."""
    text = (text or "").strip().lower()
    if text in (
        "",
        "any",
        "all",
        "0.0.0.0/0",
        "0.0.0.0/0.0.0.0",
        "::/0",
        "*",
        "anywhere",
    ):
        return []
    out = []
    for token in re.split(r"[,\s]+", text):
        token = token.strip()
        if not token or token in ("any", "all"):
            return []
        try:
            out.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            try:
                out.append(ipaddress.ip_network(token + "/32", strict=False))
            except ValueError:
                return []  # a name we cannot resolve -> treat as any, the safe (louder) reading
    return out


def port_token(token: str) -> tuple[int, int] | None:
    token = token.strip().lower()
    if token in PORT_NAMES:
        return (PORT_NAMES[token], PORT_NAMES[token])
    if re.fullmatch(r"\d{1,5}", token):
        return (int(token), int(token))
    match = re.fullmatch(r"(\d{1,5})[:\-](\d{1,5})", token)
    if match:
        lo, hi = int(match.group(1)), int(match.group(2))
        return (min(lo, hi), max(lo, hi))
    return None


def ports_of(text: str) -> list:
    out = []
    for token in re.split(r"[,\s]+", (text or "").strip()):
        parsed = port_token(token)
        if parsed:
            out.append(parsed)
    return out


def is_any(items: list) -> bool:
    return not items or any(n == INTERNET for n in items)


# ---------- containment (for shadow / duplicate detection) ----------


def net_covers(a: list, b: list) -> bool:
    if is_any(a):
        return True
    if is_any(b):
        return False
    return all(
        any(nb.version == na.version and nb.subnet_of(na) for na in a) for nb in b
    )


def port_covers(a: list, b: list) -> bool:
    if not a:
        return True
    if not b:
        return False
    return all(any(alo <= blo and bhi <= ahi for alo, ahi in a) for blo, bhi in b)


def proto_covers(a: set, b: set) -> bool:
    return "any" in a or b <= a


def covers(a: Rule, b: Rule) -> bool:
    return (
        a.direction in (b.direction, "any")
        and proto_covers(a.proto, b.proto)
        and net_covers(a.src_nets, b.src_nets)
        and net_covers(a.dst_nets, b.dst_nets)
        and port_covers(a.ports, b.ports)
    )


def same(a: Rule, b: Rule) -> bool:
    return a.action == b.action and covers(a, b) and covers(b, a)


# ---------- parsers ----------

DIRECTION = {
    "input": "in",
    "in": "in",
    "output": "out",
    "out": "out",
    "forward": "any",
    "fwd": "any",
}


def detect(text: str) -> str:
    head = text[:4000].lower()
    if (
        "config firewall policy" in head
        or re.search(r"^\s*edit\s+\d", head, re.M)
        and "set " in head
    ):
        return "fortigate"
    if "access-list" in head or re.search(
        r"^\s*(permit|deny)\s+(ip|tcp|udp)", head, re.M
    ):
        return "cisco"
    if re.search(
        r"(^|\n)\s*(iptables|ip6tables)\s|-A\s+(INPUT|OUTPUT|FORWARD)|^:(INPUT|OUTPUT|FORWARD)",
        text[:4000],
        re.M,
    ):
        return "iptables"
    if re.search(r"(^|\n)\s*ufw\s+(allow|deny|reject|default)", text, re.I):
        return "ufw"
    first = next(
        (
            ln
            for ln in text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ),
        "",
    )
    if "," in first and re.search(r"action|allow|deny|permit", first, re.I):
        return "table"
    return "unknown"


ACTION = {
    "accept": "allow",
    "allow": "allow",
    "permit": "allow",
    "pass": "allow",
    "drop": "deny",
    "deny": "deny",
    "reject": "deny",
    "block": "deny",
}


def parse_iptables(text: str) -> Config:
    cfg = Config(fmt="iptables")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        policy = re.match(
            r"(?::|iptables\s+-P\s+|ip6tables\s+-P\s+)(\w+)\s+(\w+)", line
        )
        if policy:
            cfg.default_allow[policy.group(1).upper()] = (
                policy.group(2).upper() == "ACCEPT"
            )
            continue
        add = re.search(r"-A\s+(\w+)\s", line)
        if not add:
            continue
        chain = add.group(1).upper()
        target = re.search(r"-j\s+(\w+)", line)
        action = ACTION.get((target.group(1) if target else "").lower(), "other")
        src = re.search(r"-s\s+(\S+)", line)
        dst = re.search(r"-d\s+(\S+)", line)
        proto = re.search(r"-p\s+(\w+)", line)
        dports = re.search(r"--dports?\s+(\S+)", line)
        rule = Rule(
            index=len(cfg.rules) + 1,
            raw=line,
            chain=chain,
            direction=DIRECTION.get(chain.lower(), "any"),
            action=action,
            proto={proto.group(1).lower()} if proto else {"any"},
            src_nets=nets(src.group(1)) if src else [],
            dst_nets=nets(dst.group(1)) if dst else [],
            ports=ports_of(dports.group(1).replace(":", "-")) if dports else [],
            log=True if (target and target.group(1).upper() == "LOG") else None,
        )
        if (
            action == "deny"
            and is_any(rule.src_nets)
            and is_any(rule.dst_nets)
            and "any" in rule.proto
            and not rule.ports
        ):
            cfg.terminal_deny.add(chain)
        if action != "other":
            cfg.rules.append(rule)
    return cfg


def convert_wildcard(address: str, mask: str) -> str:
    try:
        host = ipaddress.ip_address(address)
        bits = bin(int(ipaddress.ip_address(mask)))[2:].zfill(32)
        if "01" in bits:  # non-contiguous wildcard: fall back to a host
            return f"{address}/32"
        prefix = 32 - bits.count("1")
        return f"{host}/{prefix}"
    except ValueError:
        return "any"


def parse_cisco(text: str) -> Config:
    cfg = Config(fmt="cisco")
    for raw in text.splitlines():
        line = raw.strip()
        low = line.lower()
        if not line or low.startswith(("!", "#", "remark")):
            continue
        body = re.sub(r"^access-list\s+\S+\s+(extended\s+)?", "", line, flags=re.I)
        match = re.match(r"(permit|deny)\s+(\S+)\s+(.*)", body, re.I)
        if not match:
            continue
        action = ACTION[match.group(1).lower()]
        proto = match.group(2).lower()
        rest = match.group(3)
        tokens = rest.split()

        def take_endpoint(toks: list) -> tuple[str, list]:
            if not toks:
                return "any", toks
            head = toks[0].lower()
            if head == "any":
                return "any", toks[1:]
            if head == "host" and len(toks) > 1:
                return toks[1] + "/32", toks[2:]
            if (
                re.match(r"\d+\.\d+\.\d+\.\d+", head)
                and len(toks) > 1
                and re.match(r"\d+\.\d+\.\d+\.\d+", toks[1])
            ):
                return convert_wildcard(toks[0], toks[1]), toks[2:]
            if re.search(r"/\d+", head):
                return toks[0], toks[1:]
            return "any", toks[1:]

        src, tokens = take_endpoint(tokens)
        # an optional source port operator can sit here; skip eq/gt/lt/range before the destination
        while tokens and tokens[0].lower() in ("eq", "gt", "lt", "neq"):
            tokens = tokens[2:]
        if tokens and tokens[0].lower() == "range":
            tokens = tokens[3:]
        dst, tokens = take_endpoint(tokens)
        ports = []
        if tokens and tokens[0].lower() == "eq":
            ports = ports_of(" ".join(tokens[1:]).split("log")[0])
        elif tokens and tokens[0].lower() == "range" and len(tokens) >= 3:
            ports = ports_of(f"{tokens[1]}-{tokens[2]}")
        rule = Rule(
            index=len(cfg.rules) + 1,
            raw=line,
            action=action,
            proto={"any"} if proto == "ip" else {proto},
            src_nets=nets(src),
            dst_nets=nets(dst),
            ports=ports,
            log="log" in low,
        )
        if (
            action == "deny"
            and proto == "ip"
            and is_any(rule.src_nets)
            and is_any(rule.dst_nets)
        ):
            cfg.terminal_deny.add(rule.chain)
        cfg.rules.append(rule)
    return cfg


def parse_fortigate(text: str) -> Config:
    cfg = Config(fmt="fortigate")
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if re.match(r"edit\s+\d", line):
            current = Rule(index=len(cfg.rules) + 1, raw=line, action="allow")
        elif line == "next" and current:
            cfg.rules.append(current)
            current = None
        elif current:
            value = re.match(r"set\s+(\S+)\s+(.*)", line)
            if not value:
                continue
            key, val = value.group(1), value.group(2).replace('"', "").strip()
            low = val.lower()
            if key == "action":
                current.action = ACTION.get(low, "deny")
            elif key == "status" and low == "disable":
                current.disabled = True
            elif key == "srcaddr":
                current.src_nets = nets(val) if low not in ("all", "") else []
            elif key == "dstaddr":
                current.dst_nets = nets(val) if low not in ("all", "") else []
            elif key == "srcintf":
                current.direction = (
                    "out"
                    if "wan" in low or "internet" in low
                    else "in"
                    if low
                    else "any"
                )
            elif key == "service":
                current.service = val
                if low in ("all", "any", "all_tcp", "all_udp"):
                    current.proto = {"any"}
                else:
                    names = re.split(r"[\s]+", val)
                    pts = [
                        SERVICE_PORTS[n.upper()]
                        for n in names
                        if n.upper() in SERVICE_PORTS
                    ]
                    current.ports = [(p, p) for p in pts if p]
                    if any(
                        n.upper() in ("TELNET", "FTP", "SSH", "HTTP", "HTTPS", "RDP")
                        for n in names
                    ):
                        current.proto = {"tcp"}
            elif key == "logtraffic":
                current.log = low in ("all", "utm")
    return cfg


def parse_ufw(text: str) -> Config:
    cfg = Config(fmt="ufw")
    for raw in text.splitlines():
        line = raw.strip()
        low = line.lower()
        default = re.match(
            r"ufw\s+default\s+(allow|deny|reject)\s+(incoming|outgoing|routed)", low
        )
        if default:
            chain = {"incoming": "INPUT", "outgoing": "OUTPUT", "routed": "FORWARD"}[
                default.group(2)
            ]
            cfg.default_allow[chain] = default.group(1) == "allow"
            if default.group(1) != "allow":
                cfg.terminal_deny.add(DIRECTION.get(chain.lower(), "any"))
            continue
        match = re.match(r"ufw\s+(allow|deny|reject)\s+(.*)", low)
        if not match:
            continue
        action, rest = ACTION[match.group(1)], match.group(2)
        src = re.search(r"from\s+(\S+)", rest)
        dport = re.search(r"port\s+(\S+)", rest) or re.match(
            r"(\d{1,5}(?:[:/]\w+)?)", rest
        )
        proto = re.search(r"proto\s+(\w+)", rest) or re.search(r"/(tcp|udp)\b", rest)
        direction = "out" if " out " in f" {rest} " else "in"
        port_text = ""
        if dport:
            port_text = dport.group(1).split("/")[0].replace(":", "-")
        cfg.rules.append(
            Rule(
                index=len(cfg.rules) + 1,
                raw=line,
                action=action,
                direction=direction,
                proto={proto.group(1)} if proto else {"any"},
                src_nets=nets(src.group(1)) if src else [],
                ports=ports_of(port_text),
            )
        )
    return cfg


def parse_table(text: str) -> Config:
    cfg = Config(fmt="table")
    try:
        reader = list(csv.DictReader(io.StringIO(text)))
    except csv.Error:
        return cfg
    for row in reader:
        low = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        action = ACTION.get(low.get("action", "").lower())
        if not action:
            continue
        rule = Rule(
            index=len(cfg.rules) + 1,
            raw=", ".join(f"{k}={v}" for k, v in low.items() if v),
            action=action,
            direction=DIRECTION.get(low.get("direction", "").lower(), "any"),
            proto={low["proto"].lower()}
            if low.get("proto") and low["proto"].lower() not in ("any", "all", "ip")
            else {"any"},
            src_nets=nets(low.get("src") or low.get("source") or ""),
            dst_nets=nets(low.get("dst") or low.get("destination") or ""),
            ports=ports_of(
                low.get("port") or low.get("ports") or low.get("dport") or ""
            ),
            log={"yes": True, "true": True, "no": False, "false": False}.get(
                low.get("log", "").lower()
            ),
        )
        if (
            action == "deny"
            and is_any(rule.src_nets)
            and is_any(rule.dst_nets)
            and "any" in rule.proto
            and not rule.ports
        ):
            cfg.terminal_deny.add(rule.direction)
        cfg.rules.append(rule)
    return cfg


PARSERS = {
    "iptables": parse_iptables,
    "cisco": parse_cisco,
    "fortigate": parse_fortigate,
    "ufw": parse_ufw,
    "table": parse_table,
}


def parse(text: str, fmt: str | None = None) -> Config:
    fmt = fmt or detect(text)
    cfg = PARSERS.get(fmt, lambda _t: Config(fmt="unknown"))(text)
    cfg.fmt = fmt
    cfg.rules = cfg.rules[:MAX_RULES]
    return cfg


# ---------- the audit ----------


def risky_ports(rule: Rule) -> list[tuple[int, str, bool]]:
    """Which risky services this allow-rule exposes (its port set, or all of them when the rule is any-port)."""
    hits = []
    for port, (sev, label, clear) in RISKY.items():
        if not rule.ports or any(lo <= port <= hi for lo, hi in rule.ports):
            hits.append((port, label, clear))
    return hits


def audit(cfg: Config) -> list[dict]:
    findings = []

    def add(code: str, rule: Rule | None, evidence: str = ""):
        findings.append(
            {
                "code": code,
                "severity": severity_of(code),
                "osi": CHECKS[code][1] or None,
                "rule_index": rule.index if rule else None,
                "rule": (rule.raw[:240] if rule else ""),
                "evidence": evidence[:200],
            }
        )

    allows = [r for r in cfg.rules if r.action == "allow" and not r.disabled]
    for rule in cfg.rules:
        if rule.disabled:
            continue
        if rule.action != "allow":
            continue
        any_src, any_dst = is_any(rule.src_nets), is_any(rule.dst_nets)
        any_proto, any_port = "any" in rule.proto, not rule.ports
        if any_src and any_dst and any_proto and any_port:
            add("any_any_allow", rule, "allow any → any, all services")
            continue
        if rule.direction == "out" and any_dst and any_port:
            add("egress_unrestricted", rule, "outbound to any, all ports")
        inbound = rule.direction in ("in", "any")
        if inbound and any_src:
            for port, label, clear in risky_ports(rule):
                sev = RISKY[port][0]
                add(
                    f"insecure_service_{sev}",
                    rule,
                    f"{label} ({port}) open to the internet",
                )
                if clear:
                    add("cleartext_service", rule, f"{label} sends data in clear text")
            mgmt = [
                p
                for p in MGMT_PORTS
                if not rule.ports or any(lo <= p <= hi for lo, hi in rule.ports)
            ]
            if mgmt and not any_port:
                add(
                    "mgmt_from_any",
                    rule,
                    "management reachable from any source: "
                    + ", ".join(map(str, sorted(mgmt))),
                )
            if any_proto and any_port and not any_dst:
                add(
                    "any_service_allow",
                    rule,
                    "all services allowed to this destination",
                )
            elif not any_dst:
                add("broad_source", rule, "allowed from any source")
        for lo, hi in rule.ports:
            if hi - lo > 1000:
                add(
                    "broad_port_range",
                    rule,
                    f"port range {lo}-{hi} ({hi - lo + 1} ports)",
                )
        if rule.log is False and (not any_src or risky_ports(rule)):
            add("no_logging", rule, "allow rule without logging")

    # Dead / duplicate rules: an earlier rule that fully covers this one.
    for i, rule in enumerate(cfg.rules):
        if rule.disabled:
            add("disabled_rule", rule, "rule is disabled")
            continue
        for earlier in cfg.rules[:i]:
            if earlier.disabled:
                continue
            if same(earlier, rule):
                add("duplicate_rule", rule, f"same as rule #{earlier.index}")
                break
            if covers(earlier, rule):
                add(
                    "shadowed_rule"
                    if earlier.action == rule.action
                    else "never_matches",
                    rule,
                    f"covered by rule #{earlier.index} ({earlier.action})",
                )
                break

    # Default-deny: the ruleset must end by dropping what is not explicitly allowed.
    if cfg.fmt in ("iptables", "ufw"):
        for chain in ("INPUT", "FORWARD") if cfg.fmt == "iptables" else ("INPUT",):
            direction = DIRECTION.get(chain.lower(), "any")
            if cfg.default_allow.get(chain) and direction not in cfg.terminal_deny:
                add("no_default_deny", None, f"{chain} default policy is ACCEPT")
    elif cfg.fmt == "cisco":
        if allows and "" not in cfg.terminal_deny:
            add(
                "no_default_deny",
                None,
                "no explicit 'deny ip any any' at the end (implicit deny is not logged)",
            )
    return findings


def severity_of(code: str) -> str:
    if code in ("any_any_allow", "insecure_service_critical"):
        return "critical"
    if code in (
        "insecure_service_high",
        "mgmt_from_any",
        "no_default_deny",
        "cleartext_service",
        "never_matches",
    ):
        return "high"
    if code in (
        "insecure_service_medium",
        "egress_unrestricted",
        "broad_source",
        "any_service_allow",
        "shadowed_rule",
    ):
        return "medium"
    return "low"


def score_of(findings: list[dict]) -> tuple[int, str]:
    total = min(100, sum(CHECKS[f["code"]][0] for f in findings if f["code"] in CHECKS))
    if any(f["severity"] == "critical" for f in findings):
        total = max(total, CRITICAL_AT)
    verdict = (
        "critical" if total >= CRITICAL_AT else "weak" if total >= WEAK_AT else "solid"
    )
    return total, verdict


def shaped_rules(cfg: Config) -> list[dict]:
    def text_nets(items):
        return "any" if is_any(items) else ", ".join(str(n) for n in items)

    def text_ports(items):
        return (
            "any"
            if not items
            else ", ".join(f"{lo}" if lo == hi else f"{lo}-{hi}" for lo, hi in items)
        )

    return [
        {
            "index": r.index,
            "action": r.action,
            "direction": r.direction,
            "proto": "any" if "any" in r.proto else "/".join(sorted(r.proto)),
            "src": text_nets(r.src_nets),
            "dst": text_nets(r.dst_nets),
            "ports": text_ports(r.ports),
            "service": r.service,
            "log": r.log,
            "disabled": r.disabled,
            "raw": r.raw[:240],
        }
        for r in cfg.rules[:500]
    ]


def analyse(text: str, name: str, fmt: str | None = None) -> dict:
    cfg = parse(text, fmt)
    findings = audit(cfg)
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (severity_rank[f["severity"]], f["rule_index"] or 0))
    points, verdict = score_of(findings)
    counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }
    return {
        "name": name,
        "format": cfg.fmt,
        "rule_count": len(cfg.rules),
        "verdict": verdict,
        "score": points,
        "counts": counts,
        "findings": findings,
        "rules": shaped_rules(cfg),
        "allow_rules": sum(1 for r in cfg.rules if r.action == "allow"),
        "deny_rules": sum(1 for r in cfg.rules if r.action == "deny"),
    }


# ---------- API ----------

router = APIRouter(
    prefix="/control-audit",
    tags=["control audit"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
upload_router = APIRouter(
    prefix="/control-audit", tags=["control audit"], dependencies=[Depends(no_cache)]
)
KINDS = (
    "firewall",
    "waf",
    "ids",
    "proxy",
    "cloud_sg",
    "router_acl",
    "host_firewall",
    "other",
)
SAFE_NAME = re.compile(r"[^\w.\- ()\[\]]+", re.UNICODE)


def problem(status: int, code: str):
    return HTTPException(status, {"code": code})


@upload_router.post("/analyze", status_code=201)
async def analyze(
    request: Request,
    member: Admin,
    name: str = Query(min_length=1, max_length=160),
    control_kind: str = Query(default="firewall"),
    fmt: str | None = Query(default=None),
    asset_id: UUID | None = Query(default=None),
) -> dict:
    if control_kind not in KINDS:
        raise problem(422, "bad_kind")
    declared = request.headers.get("content-length")
    if declared and (not declared.isdigit() or int(declared) > MAX_BYTES):
        raise problem(413, "too_large")
    body = bytearray()
    async for part in request.stream():
        body += part
        if len(body) > MAX_BYTES:
            raise problem(413, "too_large")
    text = bytes(body).decode("utf-8", "replace")
    if len(text.splitlines()) > MAX_LINES:
        raise problem(413, "too_large")
    if not text.strip():
        raise problem(422, "empty")
    clean_name = SAFE_NAME.sub("_", name).strip()[:160] or "config"
    result = analyse(text, clean_name, fmt if fmt in PARSERS else None)
    del text, body
    if result["format"] == "unknown" or result["rule_count"] == 0:
        raise problem(422, "unrecognised")
    audit_id = uuid4()
    try:
        with connect_postgres() as connection:
            used = connection.execute(
                "SELECT count(*) FROM control_audits WHERE org_id = %s AND created_at > now() - interval '1 day'",
                (member.org_id,),
            ).fetchone()[0]
            if used >= MAX_PER_DAY:
                raise problem(429, "daily_limit")
            if (
                asset_id
                and not connection.execute(
                    "SELECT 1 FROM assets WHERE org_id = %s AND id = %s",
                    (member.org_id, asset_id),
                ).fetchone()
            ):
                asset_id = None
            connection.execute(
                """INSERT INTO control_audits (org_id, id, created_by, name, control_kind, format, asset_id,
                                               rule_count, verdict, score, report)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    member.org_id,
                    audit_id,
                    member.actor_id,
                    clean_name,
                    control_kind,
                    result["format"],
                    asset_id,
                    result["rule_count"],
                    result["verdict"],
                    result["score"],
                    Jsonb(result),
                ),
            )
            connection.commit()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    write_event(
        member.org_id,
        "security",
        "control.audited",
        f"Control audit: {clean_name} ({result['format']}, {result['rule_count']} rules) → {result['verdict']}",
        actor=member.username,
        level="security" if result["verdict"] != "solid" else "info",
    )
    return {
        "id": str(audit_id),
        "verdict": result["verdict"],
        "score": result["score"],
        "format": result["format"],
    }


@router.get("")
def history(member: Member, limit: int = Query(default=40, ge=1, le=100)) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            rows = cursor.execute(
                """SELECT a.id, a.seq, a.created_at, a.name, a.control_kind, a.format, a.rule_count, a.verdict, a.score,
                          acc.username AS created_by, ast.name AS asset_name
                   FROM control_audits a LEFT JOIN local_accounts acc ON acc.id = a.created_by
                   LEFT JOIN assets ast ON ast.org_id = a.org_id AND ast.id = a.asset_id
                   WHERE a.org_id = %s ORDER BY a.created_at DESC LIMIT %s""",
                (member.org_id, limit),
            ).fetchall()
            stats = cursor.execute(
                """SELECT count(*) FILTER (WHERE created_at > now() - interval '30 days') AS total_30d,
                          count(*) FILTER (WHERE verdict = 'critical' AND created_at > now() - interval '30 days') AS critical_30d
                   FROM control_audits WHERE org_id = %s""",
                (member.org_id,),
            ).fetchone()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    for row in rows:
        row["id"] = str(row["id"])
    return {
        "audits": rows,
        "stats": stats,
        "max_bytes": MAX_BYTES,
        "kinds": list(KINDS),
        "formats": list(PARSERS),
        "role": member.role,
    }


@router.get("/{audit_id}")
def one(audit_id: UUID, member: Member) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            row = cursor.execute(
                """SELECT a.id, a.seq, a.created_at, a.name, a.control_kind, a.verdict, a.score, a.report,
                          acc.username AS created_by, ast.name AS asset_name
                   FROM control_audits a LEFT JOIN local_accounts acc ON acc.id = a.created_by
                   LEFT JOIN assets ast ON ast.org_id = a.org_id AND ast.id = a.asset_id
                   WHERE a.org_id = %s AND a.id = %s""",
                (member.org_id, audit_id),
            ).fetchone()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    if not row:
        raise problem(404, "not_found")
    row["id"] = str(row["id"])
    return row
