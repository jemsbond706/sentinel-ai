"""Readers that turn other tools' records into one event shape for the Purple Team lab and the rule centre.

Supported inputs, each read only from text handed to us (a fixture file, an uploaded report); nothing is collected
from a live sensor here:
- Suricata EVE JSON lines (`alert`, `flow`, `dns`, `http`, `tls`);
- Wazuh alerts (`alerts.json` lines);
- Linux audit records (`SYSCALL`, `EXECVE`, `PATH`, `CWD`, `PROCTITLE`) grouped by their `audit(time:serial)` stamp;
- Windows Sysmon events (XML as written by the Windows event log, or the same fields as JSON) for event IDs
  1 process creation, 3 network connection, 11 file creation, 12/13/14 registry.

Every event keeps the platform and tool it came from. A Windows Sysmon event is never given the name of the Linux web
server: the host is read from the record itself. Every event gets an evidence ID derived from the original record,
so the same record always gets the same ID and two different records never share one in practice.

`data_state` says what the event is worth: `synthetic` (made for an exercise), `real`, `stale` (older than the
reader was told to accept) or `unknown` (no usable time).
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta

FIELDS = (
    "event_id", "exercise_id", "organization_id", "branch_id", "event_origin", "platform", "host", "kind",
    "source_timestamp", "ingestion_timestamp", "src_ip", "dest_ip", "dest_port", "protocol", "process_name",
    "cmdline", "file_hash", "rule_id", "severity", "evidence_id", "synthetic", "data_state",
)  # fmt: skip
ORIGINS = ("suricata", "wazuh", "auditd", "sysmon", "nmap", "caldera", "metasploit")
MAX_LINES = 20_000
MAX_LINE = 64 * 1024


class TelemetryError(ValueError):
    """`code`: json | xml | doctype | too_large | format; `where` points at the line."""

    def __init__(self, code: str, where: str = ""):
        super().__init__(f"{code}: {where}")
        self.code, self.where = code, where[:200]


def evidence_id(origin: str, raw: str) -> str:
    return "EV-" + hashlib.sha256(f"{origin}\n{raw}".encode()).hexdigest()[:16].upper()


def iso(value) -> str | None:
    """A time in ISO 8601 UTC, or None when it cannot be read. Times without a zone are refused, not guessed."""
    if value is None or value == "":
        return None
    if isinstance(value, int | float):
        try:
            return (
                datetime.fromtimestamp(float(value), UTC)
                .isoformat()
                .replace("+00:00", "Z")
            )
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    # Suricata writes +0000, Sysmon UtcTime has a space and no zone but is UTC by definition (handled by the caller).
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text).replace(" ", "T", 1)
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def state_of(
    event: dict, synthetic: bool, now: datetime | None, stale_after: timedelta | None
) -> str:
    if synthetic:
        return "synthetic"
    if not event.get("source_timestamp"):
        return "unknown"
    if now and stale_after:
        at = datetime.fromisoformat(event["source_timestamp"].replace("Z", "+00:00"))
        if now - at > stale_after:
            return "stale"
    return "real"


def blank(origin: str, platform: str, raw: str) -> dict:
    event = dict.fromkeys(FIELDS)
    event.update(
        event_origin=origin,
        platform=platform,
        evidence_id=evidence_id(origin, raw),
        fields={},
        raw=raw,
    )
    return event


def lines_of(text: str) -> list[str]:
    if len(text) > MAX_LINES * 2048:
        raise TelemetryError("too_large")
    out = [line for line in text.splitlines() if line.strip()]
    if len(out) > MAX_LINES:
        raise TelemetryError("too_large", f"{len(out)} lines")
    for n, line in enumerate(out, 1):
        if len(line) > MAX_LINE:
            raise TelemetryError("too_large", f"line {n}")
    return out


def json_lines(text: str) -> list[tuple[str, dict]]:
    out = []
    for n, line in enumerate(lines_of(text), 1):
        try:
            item = json.loads(line)
        except json.JSONDecodeError as error:
            raise TelemetryError("json", f"line {n}") from error
        if not isinstance(item, dict):
            raise TelemetryError("format", f"line {n}")
        out.append((line, item))
    return out


def port(value) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 0 <= number <= 65535 else None


# ---------- Suricata EVE ----------

SURICATA_SEVERITY = {1: "high", 2: "medium", 3: "low", 4: "information"}


def suricata(text: str) -> list[dict]:
    events = []
    for raw, item in json_lines(text):
        kind = str(item.get("event_type") or "")
        if kind not in ("alert", "flow", "dns", "http", "tls"):
            continue
        e = blank("suricata", "network", raw)
        alert, http, dns, tls = (item.get(k) if isinstance(item.get(k), dict) else {} for k in ("alert", "http", "dns", "tls"))  # fmt: skip
        e.update(
            kind=kind, host=item.get("host") or item.get("in_iface"), source_timestamp=iso(item.get("timestamp")),
            src_ip=item.get("src_ip"), dest_ip=item.get("dest_ip"), dest_port=port(item.get("dest_port")),
            protocol=(item.get("app_proto") or item.get("proto") or "").lower() or None,
            rule_id=str(alert["signature_id"]) if alert.get("signature_id") is not None else None,
            severity=SURICATA_SEVERITY.get(alert.get("severity"), "information") if kind == "alert" else "information",
        )  # fmt: skip
        e["fields"] = {k: v for k, v in {
            "signature": alert.get("signature"), "category": alert.get("category"), "rev": alert.get("rev"),
            "http.hostname": http.get("hostname"), "http.url": http.get("url"), "http.method": http.get("http_method"),
            "http.user_agent": http.get("http_user_agent"), "http.status": http.get("status"),
            "dns.rrname": dns.get("rrname"), "dns.type": dns.get("type"), "tls.sni": tls.get("sni"), "tls.version": tls.get("version"),
            "flow_id": item.get("flow_id"), "src_port": port(item.get("src_port")),
        }.items() if v is not None}  # fmt: skip
        events.append(e)
    return events


# ---------- Wazuh ----------


def wazuh_severity(level) -> str:
    try:
        n = int(level)
    except (TypeError, ValueError):
        return "information"
    return "critical" if n >= 13 else "high" if n >= 10 else "medium" if n >= 7 else "low" if n >= 4 else "information"  # fmt: skip


def wazuh(text: str) -> list[dict]:
    events = []
    for raw, item in json_lines(text):
        rule = item.get("rule") if isinstance(item.get("rule"), dict) else {}
        agent = item.get("agent") if isinstance(item.get("agent"), dict) else {}
        data = item.get("data") if isinstance(item.get("data"), dict) else {}
        decoder = item.get("decoder") if isinstance(item.get("decoder"), dict) else {}
        mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
        audit = data.get("audit") if isinstance(data.get("audit"), dict) else {}
        e = blank(
            "wazuh",
            "linux"
            if decoder.get("name") in ("auditd", "sshd", "web-accesslog")
            else "unknown",
            raw,
        )
        e.update(
            kind="alert", host=agent.get("name"), source_timestamp=iso(item.get("timestamp")),
            src_ip=data.get("srcip"), dest_ip=data.get("dstip") or agent.get("ip"), dest_port=port(data.get("dstport")),
            protocol=data.get("protocol"), process_name=audit.get("exe") or data.get("program_name"),
            cmdline=audit.get("command"), rule_id=str(rule["id"]) if rule.get("id") is not None else None,
            severity=wazuh_severity(rule.get("level")),
        )  # fmt: skip
        e["fields"] = {k: v for k, v in {
            "alert_id": item.get("id"), "rule.level": rule.get("level"), "rule.description": rule.get("description"),
            "rule.groups": rule.get("groups"), "mitre": mitre.get("id"), "agent.id": agent.get("id"),
            "decoder": decoder.get("name"), "location": item.get("location"), "full_log": item.get("full_log"),
            "original_event": f"{item.get('location') or ''}#{item.get('id') or ''}" if item.get("id") else None,
        }.items() if v not in (None, "", [])}  # fmt: skip
        events.append(e)
    return events


# ---------- Linux audit ----------

STAMP = re.compile(r"^(?:node=(?P<node>\S+) )?type=(?P<type>[A-Z_]+) msg=audit\((?P<time>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s?(?P<rest>.*)$")  # fmt: skip
PAIR = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')


def unhex(key: str, value: str) -> str:
    """auditd writes an argument that holds a space, quote or control character in hex, without quotes. Only the
    arguments and the process title are ever written that way, and only such a decoded text is taken as hex."""
    if value.startswith('"'):
        return value[1:-1]
    if re.fullmatch(r"a\d+|proctitle|cmd", key) and re.fullmatch(
        r"(?:[0-9A-F]{2})+", value
    ):
        decoded = bytes.fromhex(value).decode("utf-8", "replace")
        if re.search(r"[\s\"'\x00-\x1f]", decoded):
            return decoded.replace("\x00", " ").strip()
    return value


def auditd(text: str) -> list[dict]:
    groups: dict[tuple, dict] = {}
    for n, line in enumerate(lines_of(text), 1):
        m = STAMP.match(line.strip())
        if not m:
            raise TelemetryError("format", f"line {n}")
        key = (m["node"], m["time"], m["serial"])
        group = groups.setdefault(
            key,
            {"lines": [], "records": [], "node": m["node"], "time": float(m["time"])},
        )
        group["lines"].append(line.strip())
        group["records"].append(
            (m["type"], {k: unhex(k, v) for k, v in PAIR.findall(m["rest"])})
        )
    events = []
    for (node, _, serial), group in groups.items():
        raw = "\n".join(group["lines"])
        syscall = next((r for t, r in group["records"] if t == "SYSCALL"), {})
        execve = next((r for t, r in group["records"] if t == "EXECVE"), {})
        paths = [
            r.get("name") for t, r in group["records"] if t == "PATH" and r.get("name")
        ]
        cwd = next((r.get("cwd") for t, r in group["records"] if t == "CWD"), None)
        args = (
            [
                execve[f"a{i}"]
                for i in range(int(execve.get("argc", 0) or 0))
                if f"a{i}" in execve
            ]
            if execve
            else []
        )
        e = blank("auditd", "linux", raw)
        kind = (
            "process"
            if execve or syscall.get("syscall") in ("59", "execve")
            else "file"
            if paths
            else "syscall"
        )
        e.update(
            kind=kind, host=node, source_timestamp=iso(group["time"]),
            process_name=(syscall.get("exe") or "").rsplit("/", 1)[-1] or syscall.get("comm"), cmdline=" ".join(args) or None,
            severity="information",
        )  # fmt: skip
        e["fields"] = {k: v for k, v in {
            "audit.serial": serial, "audit.types": sorted({t for t, _ in group["records"]}), "audit.syscall": syscall.get("syscall"),
            "audit.success": syscall.get("success"), "audit.exit": syscall.get("exit"), "audit.uid": syscall.get("uid"),
            "audit.euid": syscall.get("euid"), "audit.auid": syscall.get("auid"), "audit.pid": syscall.get("pid"),
            "audit.ppid": syscall.get("ppid"), "audit.comm": syscall.get("comm"), "audit.exe": syscall.get("exe"),
            "audit.key": syscall.get("key") if syscall.get("key") not in (None, "(null)") else None, "audit.cwd": cwd,
            "audit.file.name": paths[-1] if paths else None, "audit.paths": paths or None,
            "result": "success" if syscall.get("success") == "yes" else "failed" if syscall.get("success") == "no" else None,
            **{f"audit.execve.a{i}": a for i, a in enumerate(args[:8])},
        }.items() if v not in (None, "", [])}  # fmt: skip
        events.append(e)
    return events


# ---------- Windows Sysmon ----------

SYSMON_KIND = {
    1: "process",
    3: "network",
    11: "file",
    12: "registry",
    13: "registry",
    14: "registry",
}
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def refuse_entities(text: str) -> None:
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
        raise TelemetryError("doctype")


def sysmon_record(
    event_id: int, data: dict, computer: str | None, raw: str
) -> dict | None:
    kind = SYSMON_KIND.get(event_id)
    if not kind:
        return None
    e = blank("sysmon", "windows", raw)
    hashes = dict(
        part.split("=", 1)
        for part in str(data.get("Hashes") or "").split(",")
        if "=" in part
    )
    utc = data.get("UtcTime")
    e.update(
        kind=kind, host=computer, source_timestamp=iso(f"{utc}Z") if utc else None,
        src_ip=data.get("SourceIp"), dest_ip=data.get("DestinationIp"), dest_port=port(data.get("DestinationPort")),
        protocol=(data.get("Protocol") or "").lower() or None, process_name=(data.get("Image") or "").rsplit("\\", 1)[-1] or None,
        cmdline=data.get("CommandLine"), file_hash=hashes.get("SHA256"), rule_id=f"sysmon-{event_id}", severity="information",
    )  # fmt: skip
    e["fields"] = {k: v for k, v in {
        "sysmon.event_id": event_id, "image": data.get("Image"), "parent_image": data.get("ParentImage"),
        "user": data.get("User"), "target_filename": data.get("TargetFilename"), "target_object": data.get("TargetObject"),
        "registry.event_type": data.get("EventType"), "registry.details": data.get("Details"),
        "rule_name": data.get("RuleName"), "process_guid": data.get("ProcessGuid"),
    }.items() if v not in (None, "", "-")}  # fmt: skip
    return e


def sysmon(text: str) -> list[dict]:
    text = text.strip()
    events = []
    if text.startswith("<"):
        refuse_entities(text)
        body = re.sub(r"^<\?xml[^>]*\?>", "", text)
        try:
            root = ET.fromstring(f"<Events>{body}</Events>")
        except ET.ParseError as error:
            raise TelemetryError("xml", str(error)) from error
        for item in root.iter(f"{NS}Event"):
            system = item.find(f"{NS}System")
            if system is None:
                continue
            try:
                event_id = int((system.findtext(f"{NS}EventID") or "").strip())
            except ValueError:
                continue
            data = {
                d.get("Name"): (d.text or "")
                for d in item.iter(f"{NS}Data")
                if d.get("Name")
            }
            raw = ET.tostring(item, encoding="unicode")
            got = sysmon_record(event_id, data, system.findtext(f"{NS}Computer"), raw)
            if got:
                events.append(got)
        return events
    for raw, item in json_lines(text):
        data = item.get("EventData") if isinstance(item.get("EventData"), dict) else {}
        try:
            event_id = int(item.get("EventID"))
        except (TypeError, ValueError):
            continue
        got = sysmon_record(event_id, data, item.get("Computer"), raw)
        if got:
            events.append(got)
    return events


READERS = {"suricata": suricata, "wazuh": wazuh, "auditd": auditd, "sysmon": sysmon}


def normalize(origin: str, text: str, *, synthetic: bool, exercise_id: str | None = None, organization_id: str | None = None,
              branch_id: str | None = None, received: datetime | None = None, stale_after: timedelta | None = None) -> list[dict]:  # fmt: skip
    if origin not in READERS:
        raise TelemetryError("format", origin)
    received = received or datetime.now(UTC)
    out = []
    for e in READERS[origin](text):
        e.update(exercise_id=exercise_id, organization_id=organization_id, branch_id=branch_id, synthetic=synthetic,
                 ingestion_timestamp=received.isoformat().replace("+00:00", "Z"))  # fmt: skip
        e["data_state"] = state_of(e, synthetic, received, stale_after)
        e["event_id"] = e["evidence_id"].replace("EV-", "E-", 1)
        out.append(e)
    return out


def flat(event: dict) -> dict:
    """The event with its extra fields at the top level, the way rules look at it."""
    return {
        **{k: v for k, v in event.items() if k not in ("fields", "raw")},
        **event.get("fields", {}),
    }
