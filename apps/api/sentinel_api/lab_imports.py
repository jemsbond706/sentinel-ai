"""Readers for reports that a Red Team already produced under an authorization: Nmap XML, MITRE Caldera operation
reports (JSON) and Metasploit `db_export -f xml` workspaces.

Nazar never runs these tools and never connects to the hosts named in a report. A report is text that is read once;
commands found in a Caldera report are kept only as a hash and a length, so the platform does not become a place to
copy attack commands from. The result says which ATT&CK techniques the exercise covered and when, which is what the
Blue Team needs to check its detections against.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET

from .telemetry import TelemetryError, evidence_id, iso, port

MAX_TEXT = 1024 * 1024
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")


def safe_xml(text: str) -> ET.Element:
    if len(text) > MAX_TEXT:
        raise TelemetryError("too_large")
    if re.search(r"<!ENTITY|<!DOCTYPE[^>]*\[", text, re.I):
        raise TelemetryError("doctype")
    # Nmap writes a bare `<!DOCTYPE nmaprun>` without an internal subset; it declares nothing and is dropped.
    text = re.sub(r"<!DOCTYPE\s+\w+\s*>", "", text, count=1)
    text = re.sub(r"<\?xml-stylesheet[^>]*\?>", "", text)
    try:
        return ET.fromstring(text)
    except ET.ParseError as error:
        raise TelemetryError("xml", str(error)) from error


def event(origin: str, raw: str, **values) -> dict:
    out = {
        "event_origin": origin,
        "evidence_id": evidence_id(origin, raw),
        "kind": values.pop("kind"),
    }
    out.update({k: v for k, v in values.items() if v not in (None, "", [])})
    return out


def nmap(text: str) -> dict:
    root = safe_xml(text)
    if root.tag != "nmaprun":
        raise TelemetryError("format", "not an nmaprun document")
    started = (
        iso(int(root.get("start"))) if (root.get("start") or "").isdigit() else None
    )
    events = []
    for host in root.iter("host"):
        address = next(
            (
                a.get("addr")
                for a in host.findall("address")
                if a.get("addrtype") in ("ipv4", "ipv6")
            ),
            None,
        )
        at = (
            iso(int(host.get("starttime")))
            if (host.get("starttime") or "").isdigit()
            else started
        )
        for p in host.iter("port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = p.find("service")
            raw = ET.tostring(p, encoding="unicode")
            events.append(event("nmap", f"{address}|{raw}", kind="discovery", dest_ip=address, dest_port=port(p.get("portid")),
                                protocol=p.get("protocol"), source_timestamp=at,
                                service=service.get("name") if service is not None else None,
                                product=" ".join(filter(None, [service.get("product"), service.get("version")])) if service is not None else None))  # fmt: skip
    return {"format": "nmap", "tool_version": root.get("version"), "started": started, "events": events,
            "techniques": ["T1046"] if events else [], "hosts": len({e.get("dest_ip") for e in events})}  # fmt: skip


def caldera(text: str) -> dict:
    if len(text) > MAX_TEXT:
        raise TelemetryError("too_large")
    try:
        report = json.loads(text)
    except json.JSONDecodeError as error:
        raise TelemetryError("json", f"line {error.lineno}") from error
    if not isinstance(report, dict) or not isinstance(report.get("steps"), dict):
        raise TelemetryError("format", "expected a Caldera operation report with steps")
    hosts = {
        h.get("paw"): h.get("host")
        for h in report.get("host_group") or []
        if isinstance(h, dict) and isinstance(h.get("paw"), str)
    }
    events = []
    for paw, agent in report["steps"].items():
        steps = agent.get("steps") if isinstance(agent, dict) else None
        for step in steps or []:
            if not isinstance(step, dict):
                continue
            attack = step.get("attack") if isinstance(step.get("attack"), dict) else {}
            technique = (
                attack.get("technique_id")
                if TECHNIQUE.fullmatch(str(attack.get("technique_id") or ""))
                else None
            )
            command = str(step.get("command") or "")
            raw = (
                json.dumps(
                    {k: step.get(k) for k in ("ability_id", "run", "status", "pid")},
                    sort_keys=True,
                )
                + paw
            )
            events.append(event("caldera", raw, kind="exercise_step", host=hosts.get(paw) or paw, source_timestamp=iso(step.get("run") or step.get("delegated")),
                                technique=technique, tactic=attack.get("tactic"), technique_name=attack.get("technique_name"),
                                ability=step.get("name") or step.get("ability_id"), status=step.get("status"), platform=step.get("platform"),
                                command_sha256=hashlib.sha256(command.encode()).hexdigest() if command else None, command_length=len(command) or None))  # fmt: skip
    return {"format": "caldera", "operation": str(report.get("name") or "")[:200], "started": iso(report.get("start")),
            "finished": iso(report.get("finish")), "events": events, "techniques": sorted({e["technique"] for e in events if e.get("technique")}),
            "hosts": len({e.get("host") for e in events})}  # fmt: skip


def metasploit(text: str) -> dict:
    root = safe_xml(text)
    if not root.tag.startswith("MetasploitV"):
        raise TelemetryError("format", "not a Metasploit db_export XML")
    events = []
    for host in root.iter("host"):
        address = host.findtext("address")
        for service in host.iter("service"):
            if (service.findtext("state") or "") != "open":
                continue
            raw = ET.tostring(service, encoding="unicode")
            events.append(event("metasploit", f"{address}|{raw}", kind="discovery", dest_ip=address, dest_port=port(service.findtext("port")),
                                protocol=service.findtext("proto"), service=service.findtext("name"), source_timestamp=iso(service.findtext("created-at"))))  # fmt: skip
        for vuln in host.iter("vuln"):
            name = (vuln.findtext("name") or "")[:200]
            refs = [r.text for r in vuln.iter("ref") if r.text]
            raw = ET.tostring(vuln, encoding="unicode")
            events.append(event("metasploit", f"{address}|{raw}", kind="finding", dest_ip=address, name=name, references=refs[:10],
                                source_timestamp=iso(vuln.findtext("created-at"))))  # fmt: skip
    return {"format": "metasploit", "events": events, "techniques": ["T1046"] if any(e["kind"] == "discovery" for e in events) else [],
            "hosts": len({e.get("dest_ip") for e in events})}  # fmt: skip


READERS = {"nmap": nmap, "caldera": caldera, "metasploit": metasploit}


def read(kind: str, text: str) -> dict:
    if kind not in READERS:
        raise TelemetryError("format", kind)
    if "\x00" in text:
        raise TelemetryError("format", "NUL byte")
    return READERS[kind](text)


def handoff(techniques: list[str], rules: list[dict]) -> list[dict]:
    """For each technique the Red Team exercised: which Blue Team rules claim it and whether any is published."""
    out = []
    for technique in techniques:
        mine = [r for r in rules if technique in (r.get("techniques") or []) or any(t.startswith(technique + ".") for t in r.get("techniques") or [])]  # fmt: skip
        published = [r for r in mine if r.get("state") == "published"]
        out.append({"technique": technique, "rules": [r["name"] for r in mine], "published": len(published),
                    "state": "covered" if published else "draft_only" if mine else "gap"})  # fmt: skip
    return out
