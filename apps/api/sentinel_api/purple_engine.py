"""The offline Purple Team exercise: replay prepared records through a set of rules and score what was seen.

Everything here is a pure function of the scenario file and the rules handed in. No packet is sent, no program is
started, no sensor is changed, and the live event tables are neither read nor written. The figures describe this
synthetic set only; they are not a measure of how well a real network is defended.

Three kinds of statements are kept apart in every result:
- `indicator`: a record in the scenario says something happened (what the exercise claims);
- `detection`: a rule matched that record offline (what the rules would have said);
- `confirmed`: a monitoring alert from a real sensor says so. Offline replays never produce this kind.
"""

from __future__ import annotations

import json
from datetime import datetime
from functools import cache
from pathlib import Path

from . import rule_formats as R
from . import telemetry as T

HERE = Path(__file__).parent / "purple"
SEVERITY_RANK = {
    "informational": 0,
    "information": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
EVIDENCE_FIELDS = ("at", "host", "origin", "evidence_id")
STAGE_FIELDS = {"process": ("process_name", "cmdline"), "file": ("audit.file.name",), "http": ("src_ip", "dest_ip", "http.url"), "dns": ("dns.rrname",)}  # fmt: skip


@cache
def scenarios() -> dict[str, dict]:
    out = {}
    for file in sorted(HERE.glob("*.json")):
        s = json.loads(file.read_text("utf-8"))
        out[s["id"]] = s
    return out


def yara_corpus() -> dict:
    """The inert sample files YARA rules are regressed against: {"samples": [{"file", "label", "data"}...]}."""
    folder = HERE / "yara-corpus"
    manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
    for sample in manifest["samples"]:
        sample["data"] = (folder / sample["file"]).read_bytes()
    return manifest


def record_text(item: dict) -> str:
    return (
        item["record"] if isinstance(item["record"], str) else "\n".join(item["record"])
    )


def events_of(
    scenario: dict, org_id: str | None = None, received: datetime | None = None
) -> list[dict]:
    """Every record of the scenario as normalized events, each carrying its label from the scenario."""
    out = []
    for n, item in enumerate(scenario["telemetry"]):
        for e in T.normalize(item["source"], record_text(item), synthetic=True, exercise_id=scenario["id"], organization_id=org_id, received=received):  # fmt: skip
            e["label"] = {
                "index": n,
                "stage": item["stage"],
                "bad": item["bad"],
                "context": bool(item.get("context")),
            }
            out.append(e)
    return out


def at(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def ratio(part: int, whole: int) -> float | None:
    return None if whole == 0 else round(part / whole, 3)


def rule_pack(scenario: dict, extra: list[dict] | None = None) -> list[dict]:
    """The scenario's own rules plus any handed in (from the rule centre), each read and checked once."""
    pack = []
    for n, r in enumerate([*scenario["rules"], *(extra or [])]):
        checked = R.check(r["format"], r["body"])
        pack.append({"key": r.get("key") or f"{r['format']}:{r.get('file') or n}", "format": r["format"], "file": r.get("file"),
                     "origin": r.get("origin", "scenario"), "version": r.get("version"), "checked": checked})  # fmt: skip
    return pack


def run(scenario: dict, extra_rules: list[dict] | None = None, *, skip_sources: tuple[str, ...] = (), exclude: tuple[str, ...] = (),
        org_id: str | None = None, received: datetime | None = None) -> dict:  # fmt: skip
    """Replay the scenario. `skip_sources` hides a telemetry source the way a missing sensor would: its records still
    happened (and count as missed when they were attacker activity) but no rule sees them. `exclude` leaves rules out."""
    events = events_of(scenario, org_id, received)
    observed = [e for e in events if e["event_origin"] not in skip_sources]
    flat_seen = [T.flat(e) for e in observed]
    pack = [p for p in rule_pack(scenario, extra_rules) if p["key"] not in exclude]
    hits: dict[str, list[str]] = {e["evidence_id"]: [] for e in events}
    by_rule: dict[str, list[str]] = {}
    for rule in pack:
        c = rule["checked"]
        if not c.ok or c.format == "yara":
            continue
        if c.format == "correlation":
            for chain in R.correlate(c.parsed, flat_seen):
                for e in chain:
                    hits[e["evidence_id"]].append(rule["key"])
                    by_rule.setdefault(rule["key"], []).append(e["evidence_id"])
            continue
        for e in flat_seen:
            if R.matches(c, e):
                hits[e["evidence_id"]].append(rule["key"])
                by_rule.setdefault(rule["key"], []).append(e["evidence_id"])
    timeline = []
    for e in events:
        f, label = T.flat(e), e["label"]
        fired = hits[e["evidence_id"]]
        outcome = ("context" if label["context"] else "tp" if label["bad"] and fired else "fn" if label["bad"] else "fp" if fired else "tn")  # fmt: skip
        timeline.append({
            "evidence_id": e["evidence_id"], "event_id": e["event_id"], "at": e["source_timestamp"], "stage": label["stage"],
            "origin": e["event_origin"], "platform": e["platform"], "host": e["host"], "kind": e["kind"], "synthetic": True,
            "data_state": e["data_state"], "src_ip": e["src_ip"], "dest_ip": e["dest_ip"], "dest_port": e["dest_port"],
            "process_name": e["process_name"], "cmdline": e["cmdline"], "summary": summary(f), "rules": fired,
            "outcome": outcome, "claim": "detection" if fired else "indicator", "observed": e["event_origin"] not in skip_sources,
        })  # fmt: skip
    timeline.sort(key=lambda r: (r["at"] or "", r["evidence_id"]))
    stages = [
        stage_result(s, timeline, pack, by_rule, skip_sources)
        for s in scenario["stages"]
    ]
    score = scorecard(timeline, stages, scenario, skip_sources, pack)
    return {
        "scenario": scenario["id"], "version": scenario["version"], "synthetic": True,
        "statement": "Results of an offline replay of synthetic records. Not a guarantee of real-world detection.",
        "skipped_sources": list(skip_sources), "timeline": timeline, "stages": stages, "scorecard": score,
        "rules": [rule_public(r, by_rule) for r in pack], "coverage": coverage(scenario, stages),
    }  # fmt: skip


def summary(e: dict) -> str:
    if e.get("kind") == "http":
        return f"{e.get('http.method') or ''} {e.get('http.url') or ''} → {e.get('http.status') or '?'} · {e.get('http.user_agent') or ''}".strip()  # fmt: skip
    if e.get("kind") == "dns":
        return f"DNS {e.get('dns.rrname')}"
    if e.get("event_origin") == "auditd":
        what = e.get("cmdline") or e.get("audit.file.name") or e.get("audit.exe")
        return f"{e.get('audit.exe')} (euid {e.get('audit.euid')}, key {e.get('audit.key') or '—'}): {what}"
    if e.get("event_origin") == "sysmon":
        return f"Sysmon {e.get('sysmon.event_id')}: {e.get('cmdline') or e.get('target_object') or e.get('dest_ip') or e.get('image')}"
    return str(e.get("kind"))


def rule_public(rule: dict, by_rule: dict) -> dict:
    c = rule["checked"]
    return {"key": rule["key"], "format": rule["format"], "file": rule["file"], "origin": rule["origin"], "version": rule["version"],
            "valid": c.ok, "name": c.name, "techniques": c.techniques, "level": c.level, "errors": c.errors, "warnings": c.warnings,
            "unsupported": c.unsupported, "assumptions": c.assumptions, "matched": len(set(by_rule.get(rule["key"], [])))}  # fmt: skip


def stage_result(
    stage: dict, timeline: list[dict], pack: list[dict], by_rule: dict, skipped: tuple
) -> dict:
    mine = [
        r for r in timeline if r["stage"] == stage["id"] and r["outcome"] != "context"
    ]
    detected = [r for r in mine if r["outcome"] == "tp"]
    first = min((r["at"] for r in detected if r["at"]), default=None)
    start, end = at(stage["start"]), at(stage["end"])
    mttd = (at(first) - start).total_seconds() if first and start else None
    fired = sorted({k for r in detected for k in r["rules"]})
    levels = [
        p["checked"].level for p in pack if p["key"] in fired and p["checked"].level
    ]
    expected = stage["expected_alert"]
    best = max(levels, key=lambda x: SEVERITY_RANK.get(x, 0), default=None)
    severity_match = (
        None
        if best is None
        else SEVERITY_RANK.get(best, 0) >= SEVERITY_RANK.get(expected["severity"], 0)
    )
    missing_sources = [s for s in stage["telemetry"] if s in skipped]
    complete = [all(r.get(f) for f in EVIDENCE_FIELDS) for r in detected]
    state = (
        "detected"
        if detected and len(detected) == len(mine)
        else "partly"
        if detected
        else "missed"
    )
    return {
        "id": stage["id"], "order": stage["order"], "phase": stage["phase"], "technique": stage["technique"], "also": stage.get("also", []),
        "technique_name": stage["technique_name"], "objective": stage["objective"], "start": stage["start"], "end": stage["end"],
        "source": stage["source"], "target": stage["target"], "expected_events": stage["expected_events"], "expected_alert": expected,
        "events": len(mine), "detected_events": len(detected), "state": state, "first_detection": first, "mttd_seconds": mttd,
        "in_window": bool(first and start and end and start <= at(first) <= end), "rules": fired, "severity": best,
        "severity_match": severity_match, "evidence": [r["evidence_id"] for r in mine], "missing_telemetry": missing_sources,
        "evidence_completeness": ratio(sum(complete), len(complete)) if complete else None,
        "expected_rule_fired": expected["rule_id"] in identifiers(pack, fired),
        "conclusion": conclusion(stage, state, fired, first, mttd, missing_sources),
        "checklist": checklist(stage, state, pack, skipped, mine) if state != "detected" else [],
    }  # fmt: skip


def identifiers(pack: list[dict], keys: list[str]) -> set[str]:
    """The IDs a sensor would print for these rules: every rule ID in a Wazuh file, the sid of a signature."""
    out = set()
    for p in pack:
        if p["key"] in keys and p["checked"].ok:
            parsed = p["checked"].parsed
            out |= (
                {str(w.id) for w in parsed}
                if p["format"] == "wazuh"
                else {p["checked"].identifier}
            )
    return out


def conclusion(
    stage: dict,
    state: str,
    fired: list[str],
    first: str | None,
    mttd,
    missing: list[str],
) -> dict:
    """A short statement tied to evidence, with its kind stated. Written by rules, not by a language model."""
    if state == "detected":
        text = f"All {stage['technique']} records of this stage were matched offline by {', '.join(fired)}; first at {first} ({mttd:.0f}s after the stage began)."  # fmt: skip
    elif state == "partly":
        text = f"Some {stage['technique']} records were matched ({', '.join(fired)}); others were not. See the checklist."
    else:
        text = f"No rule matched the {stage['technique']} records of this stage."
        if missing:
            text += f" Telemetry missing in this run: {', '.join(missing)}."
    return {
        "kind": "detection" if fired else "indicator",
        "text": text,
        "by": "rules",
        "confirmed": False,
    }


def checklist(
    stage: dict, state: str, pack: list[dict], skipped: tuple, events: list[dict]
) -> list[dict]:
    """Why might nothing have fired? Each item answered from this replay where possible, otherwise left to a person."""
    present = {r["origin"] for r in events}
    valid = [p for p in pack if p["checked"].ok]
    relevant = [p for p in valid if stage["technique"] in p["checked"].techniques or any(t in p["checked"].techniques for t in stage.get("also", []))]  # fmt: skip
    timed = all(r["at"] for r in events)
    fields_ok = all(all(r.get(f) for f in ("host", "origin")) for r in events)
    item = lambda key, ok, note: {"key": key, "ok": ok, "note": note}  # noqa: E731
    return [
        item("log_source", not any(s in skipped for s in stage["telemetry"]) and bool(present), f"expected {', '.join(stage['telemetry'])}; present {', '.join(sorted(present)) or 'none'}"),
        item("collector_agent", None, "offline replay: check agent status on the lab host (systemctl status wazuh-agent auditd)"),
        item("timestamp_timezone", timed, "every record has a UTC time" if timed else "a record has no usable time"),
        item("decoder", None, "confirm with wazuh-logtest that the auditd decoder reads the line"),
        item("field_mapping", fields_ok, "host and origin present on every record" if fields_ok else "missing host or origin"),
        item("rule_loaded", bool(relevant), f"{len(relevant)} valid rule(s) map to {stage['technique']}"),
        item("rule_syntax", all(p["checked"].ok for p in pack), "every rule in the pack parsed" if all(p["checked"].ok for p in pack) else "a rule did not parse"),
        item("event_filtering", None, "check that the sensor or agent does not drop these events (audit rules, suricata.yaml outputs)"),
        item("sensor_coverage", None, f"the target {stage['target']} must be inside the sensor's HOME_NET and monitored interface"),
        item("synthetic_replay", state != "missed", f"offline replay result: {state}"),
    ]  # fmt: skip


def scorecard(
    timeline: list[dict],
    stages: list[dict],
    scenario: dict,
    skipped: tuple,
    pack: list[dict],
) -> dict:
    counted = [r for r in timeline if r["outcome"] != "context"]
    n = {
        k: sum(1 for r in counted if r["outcome"] == k)
        for k in ("tp", "fp", "fn", "tn")
    }
    detected = [s for s in stages if s["state"] != "missed"]
    mttds = [s["mttd_seconds"] for s in stages if s["mttd_seconds"] is not None]
    matched = [s["severity_match"] for s in stages if s["severity_match"] is not None]
    complete = [
        s["evidence_completeness"]
        for s in stages
        if s["evidence_completeness"] is not None
    ]
    wanted = sorted({t for s in scenario["stages"] for t in s["telemetry"]})
    return {
        **n, "precision": ratio(n["tp"], n["tp"] + n["fp"]), "recall": ratio(n["tp"], n["tp"] + n["fn"]),
        "detection_coverage": ratio(len(detected), len(stages)), "stages_detected": len(detected), "stages": len(stages),
        "mttd_seconds": round(sum(mttds) / len(mttds), 1) if mttds else None,
        "severity_match": ratio(sum(matched), len(matched)) if matched else None,
        "evidence_completeness": round(sum(complete) / len(complete), 3) if complete else None,
        "telemetry_availability": ratio(len([w for w in wanted if w not in skipped]), len(wanted)),
        "rule_validation": ratio(sum(1 for p in pack if p["checked"].ok), len(pack)),
        "retest": None,
        "basis": "synthetic",
    }  # fmt: skip


def compare(now: dict, before: dict | None) -> dict | None:
    """A retest: what changed since the previous run of the same scenario."""
    if not before:
        return None
    keys = (
        "tp",
        "fp",
        "fn",
        "tn",
        "precision",
        "recall",
        "detection_coverage",
        "mttd_seconds",
    )
    change = {
        k: {"before": before.get(k), "now": now.get(k)}
        for k in keys
        if before.get(k) != now.get(k)
    }
    detect = ("recall", "detection_coverage", "tp")
    lost = any((now.get(k) or 0) < (before.get(k) or 0) for k in detect) or now.get(
        "fn", 0
    ) > before.get("fn", 0)
    won = any((now.get(k) or 0) > (before.get(k) or 0) for k in detect) or now.get(
        "fn", 0
    ) < before.get("fn", 0)
    noisier, quieter = (
        now.get("fp", 0) > before.get("fp", 0),
        now.get("fp", 0) < before.get("fp", 0),
    )
    # Detection decides first; a change in false positives only tips a run whose detection did not move.
    # More detections bought with one more false positive is for the analyst to judge: "mixed".
    if lost and not won:
        result = "regressed"
    elif won and not lost:
        result = "mixed" if noisier else "improved"
    elif lost and won:
        result = "mixed"
    else:
        result = "regressed" if noisier else "improved" if quieter else "unchanged"
    return {"result": result, "changes": change}


def coverage(scenario: dict, stages: list[dict]) -> list[dict]:
    """ATT&CK cells of this exercise: tested and detected, tested and missed."""
    out = []
    for s in stages:
        for t in [s["technique"], *s["also"]]:
            out.append(
                {
                    "technique": t,
                    "stage": s["id"],
                    "phase": s["phase"],
                    "state": s["state"],
                    "rules": s["rules"],
                }
            )
    return out


# ---------- AI Detection Engineer (rules-based, local) ----------

SIGMA_TEMPLATE = """title: "{title}"
id: {id}
status: experimental
description: Draft proposed by the Nazar detection assistant from missed records of the exercise {scenario}. Review before use.
author: NAZAR assistant (draft)
date: {date}
logsource:
{logsource}
detection:
  selection:
{selection}
  condition: selection
falsepositives:
  - "Unknown; confirm with the negative samples before publishing"
level: medium
tags:
  - attack.{technique}
"""


def explain(result: dict, evidence_id: str) -> dict | None:
    """Why did this record fire, or why not? Only the replay's own facts are used."""
    row = next((r for r in result["timeline"] if r["evidence_id"] == evidence_id), None)
    if not row:
        return None
    rules = {r["key"]: r for r in result["rules"]}
    if row["rules"]:
        why = [f"{k}: {rules[k]['name']} ({rules[k]['format']})" for k in row["rules"]]
        return {"evidence_id": evidence_id, "fired": True, "kind": "detection", "reasons": why, "confirmed": False,
                "note": "Matched offline. A live alert from the sensor is still needed to call it confirmed."}  # fmt: skip
    stage = next((s for s in result["stages"] if s["id"] == row["stage"]), None)
    reasons = []
    if stage:
        reasons += [
            f"{c['key']}: {c['note']}"
            for c in stage.get("checklist", [])
            if c["ok"] is False
        ]
        mapped = [
            r
            for r in result["rules"]
            if stage["technique"] in r["techniques"] and r["valid"]
        ]
        if not mapped:
            reasons.append(f"no valid rule maps to {stage['technique']}")
        else:
            reasons.append(
                f"{len(mapped)} rule(s) map to {stage['technique']} but their conditions did not match this record's fields"
            )
    if row["origin"] in result["skipped_sources"]:
        reasons.append(f"telemetry source {row['origin']} was not available")
    if not reasons:
        reasons.append(
            "no rule in the pack looks at this kind of record"
            if row["outcome"] == "tn"
            else "unknown"
        )
    return {
        "evidence_id": evidence_id,
        "fired": False,
        "kind": "indicator",
        "reasons": reasons,
        "confirmed": False,
    }


def propose(result: dict, scenario: dict, today: str) -> list[dict]:
    """Draft Sigma rules for stages with missed records, built from the fields those records share. Drafts only:
    the rule centre keeps them in draft until a second person approves and a regression passes."""
    import uuid

    drafts = []
    events = {e["evidence_id"]: T.flat(e) for e in events_of(scenario)}
    for stage in result["stages"]:
        # Only records a sensor did deliver: a rule cannot fix missing telemetry.
        missed = [events[r["evidence_id"]] for r in result["timeline"] if r["stage"] == stage["id"] and r["outcome"] == "fn" and r["observed"] and r["evidence_id"] in events]  # fmt: skip
        if not missed:
            continue
        first = missed[0]
        common = {}
        for key in (
            "audit.key",
            "audit.euid",
            "http.user_agent",
            "audit.exe",
            "process_name",
            "dest_port",
        ):
            values = {str(m.get(key)) for m in missed if m.get(key) is not None}
            if len(values) == 1 and all(m.get(key) is not None for m in missed):
                common[key] = values.pop()
        if not common:
            continue
        logsource = ("  product: linux\n  category: process_creation" if first.get("kind") == "process" else
                     "  product: linux\n  category: file_event" if first.get("kind") == "file" else "  category: webserver")  # fmt: skip
        selection = "\n".join(f"    {k}: '{v}'" for k, v in common.items())
        body = SIGMA_TEMPLATE.format(title=f"Draft: {stage['technique_name']} in {scenario['id']}", id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"nazar:{scenario['id']}:{stage['id']}")),
                                     scenario=scenario["id"], date=today, logsource=logsource, selection=selection, technique=stage["technique"].lower())  # fmt: skip
        checked = R.check("sigma", body)
        fp = sum(1 for e in events.values() if checked.ok and R.matches(checked, e) and next((r for r in result["timeline"] if r["evidence_id"] == e["evidence_id"]), {}).get("outcome") in ("tn", "fp"))  # fmt: skip
        drafts.append({"stage": stage["id"], "technique": stage["technique"], "format": "sigma", "body": body, "valid": checked.ok,
                       "based_on": [m["evidence_id"] for m in missed], "false_positive_estimate": {"benign_matches": fp, "benign_total": result["scorecard"]["tn"] + result["scorecard"]["fp"]},
                       "state": "draft", "kind": "ai_suggestion", "note": "Defensive draft. Not active until approved by another person and a regression passes."})  # fmt: skip
    return drafts


def duplicates(rules: list[dict]) -> list[dict]:
    """Rules that say the same thing: identical normalized bodies, or the same technique and format with the same fields."""
    out, seen = [], {}
    for r in rules:
        key = R.body_hash(r["body"])
        if key in seen:
            out.append({"rules": [seen[key], r["key"]], "reason": "identical body"})
        seen.setdefault(key, r["key"])
    by = {}
    for r in rules:
        c = R.check(r["format"], r["body"])
        if c.ok and c.format == "sigma":
            sig = (
                tuple(c.techniques),
                tuple(sorted(c.parsed.fields)),
                json.dumps(c.parsed.source, sort_keys=True),
            )
            if sig in by:
                out.append(
                    {
                        "rules": [by[sig], r["key"]],
                        "reason": "same technique, log source and fields",
                    }
                )
            by.setdefault(sig, r["key"])
    return out


def telemetry_advice(result: dict) -> list[str]:
    advice = []
    for stage in result["stages"]:
        if stage["missing_telemetry"]:
            advice.append(
                f"{stage['id']}: restore {', '.join(stage['missing_telemetry'])} on {stage['target']}"
            )
    if not any(
        r["origin"] == "sysmon" and r["outcome"] in ("tp", "fn")
        for r in result["timeline"]
    ):
        advice.append(
            "Windows hosts: this exercise has only benign Sysmon records; add a Windows stage before judging Windows coverage"
        )
    if any(s["mttd_seconds"] is None for s in result["stages"]):
        advice.append("a stage without a detection has no MTTD; it is shown as N/A")
    return advice


def retest_plan(result: dict) -> list[dict]:
    """Defensive retests: replay again after a specific change. Never an instruction to attack anything."""
    out = []
    for s in result["stages"]:
        if s["state"] != "detected":
            out.append({"stage": s["id"], "do": "fix the rule or telemetry named in the checklist, then run the replay again", "expect": "every record of the stage detected"})  # fmt: skip
    if result["scorecard"]["fp"]:
        out.append(
            {
                "stage": None,
                "do": "add an exclusion for the benign record and replay",
                "expect": "FP 0 with recall unchanged",
            }
        )
    return out
