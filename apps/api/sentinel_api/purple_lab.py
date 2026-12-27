"""Purple Team Labs (`/purple-lab`): offline replay of prepared lab scenarios, scorecards, retests, the detection
assistant, reports, and the hand-off of Red Team reports to the Blue Team.

Nothing on this router reaches a network, a sensor or a lab machine. A run replays the scenario's synthetic records
through its own rules and, if asked, the organization's published rules from the rule centre; the result is stored
as a synthetic run and never enters the statistics of real events. Imports read reports of tools the Red Team ran
earlier under its own authorization; Nazar does not start those tools.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Response
from psycopg.types.json import Jsonb
from pydantic import Field

from . import documents, lab_imports, purple_engine, rule_center
from .auth import BoundedBodyRoute, no_cache
from .common import Strict, Text, database, fail, log
from .documents import plain_json
from .inventory import Member
from .telemetry import TelemetryError


class LabRoute(BoundedBodyRoute):
    limit = 2 * 1024 * 1024  # an imported report of up to 1 MiB, JSON-escaped


router = APIRouter(
    prefix="/purple-lab",
    tags=["purple-lab"],
    route_class=LabRoute,
    dependencies=[Depends(no_cache)],
)
SOURCES = ("suricata", "wazuh", "auditd", "sysmon")

# What each piece of the lab can honestly claim today. "tested_synthetic": exercised by the tests with fixtures;
# "real_verification_required": the format is read, but nobody has checked it against that product on a live host.
INTEGRATIONS = [
    {"id": "suricata-eve", "name": "Suricata EVE JSON (alert, flow, dns, http, tls)", "status": "tested_synthetic", "mode": "file / offline replay"},
    {"id": "wazuh-alerts", "name": "Wazuh alerts.json", "status": "tested_synthetic", "mode": "file / offline replay"},
    {"id": "auditd", "name": "Linux auditd (SYSCALL, EXECVE, PATH, PROCTITLE, CWD)", "status": "tested_synthetic", "mode": "file / offline replay"},
    {"id": "sysmon", "name": "Windows Sysmon (1, 3, 11, 13; XML or JSON)", "status": "tested_synthetic", "mode": "file / offline replay"},
    {"id": "sigma", "name": "Sigma rules (offline evaluator)", "status": "tested_synthetic", "mode": "Nazar engine"},
    {"id": "sigma-backends", "name": "Sigma conversion to SIEM back ends", "status": "pending", "mode": "sigma-cli on the lab host"},
    {"id": "yara", "name": "YARA (subset: text, hex, nocase, wide, ascii, conditions)", "status": "tested_synthetic", "mode": "Nazar engine"},
    {"id": "wazuh-rules", "name": "Wazuh XML rules (offline subset)", "status": "real_verification_required", "mode": "wazuh-logtest on the lab host"},
    {"id": "suricata-rules", "name": "Suricata rules over EVE metadata", "status": "real_verification_required", "mode": "suricata -T / -r on the lab host"},
    {"id": "nmap", "name": "Nmap XML report import", "status": "tested_synthetic", "mode": "import only"},
    {"id": "caldera", "name": "MITRE Caldera operation report import", "status": "tested_synthetic", "mode": "import only"},
    {"id": "metasploit", "name": "Metasploit db_export XML import", "status": "tested_synthetic", "mode": "import only"},
    {"id": "nuclei", "name": "Nuclei JSONL import", "status": "implemented", "mode": "existing pentest import"},
    {"id": "live-wazuh-api", "name": "Live Wazuh manager connection", "status": "unavailable", "mode": "not part of the lab; no rules are pushed"},
    {"id": "live-suricata", "name": "Live Suricata sensor control", "status": "unavailable", "mode": "Nazar never changes a sensor"},
    {"id": "external-intel", "name": "External threat-intel lookups", "status": "unavailable", "mode": "off by default; no file leaves Nazar"},
]  # fmt: skip


class Replay(Strict):
    skip_sources: list[Literal["suricata", "wazuh", "auditd", "sysmon"]] = Field(
        default_factory=list, max_length=4
    )
    exclude_rules: list[Text(200, 1)] = Field(default_factory=list, max_length=50)
    library: bool = True


class Report(Strict):
    format: Literal["nmap", "caldera", "metasploit"]
    name: Text(200, 1)
    text: Text(lab_imports.MAX_TEXT, 1)
    synthetic: bool = True


class Proposal(Strict):
    stage: Text(80, 1)


def scenario_of(key: str) -> dict:
    s = purple_engine.scenarios().get(key)
    if not s:
        raise fail(404, "not_found")
    return s


def fixture_hash(s: dict) -> str:
    return hashlib.sha256(json.dumps(s, sort_keys=True).encode()).hexdigest()


def brief(s: dict) -> dict:
    return {"id": s["id"], "version": s["version"], "title": s["title"], "summary": s["summary"], "synthetic": s["synthetic"],
            "stages": [{k: st[k] for k in ("id", "order", "phase", "technique", "technique_name", "start", "end")} for st in s["stages"]],
            "records": len(s["telemetry"]), "rules": len(s["rules"])}  # fmt: skip


@router.get("")
def overview(member: Member) -> dict:
    def work(c):
        last = c.execute(
            """SELECT DISTINCT ON (scenario) id, scenario, scorecard, retest, at FROM purple_runs WHERE org_id = %s
               ORDER BY scenario, seq DESC""",
            (member.org_id,),
        ).fetchall()
        imports = c.execute(
            "SELECT count(*) AS n FROM purple_imports WHERE org_id = %s",
            (member.org_id,),
        ).fetchone()["n"]
        runs = c.execute(
            "SELECT count(*) AS n FROM purple_runs WHERE org_id = %s", (member.org_id,)
        ).fetchone()["n"]
        return {"scenarios": [brief(s) for s in purple_engine.scenarios().values()], "last_runs": last, "runs": runs, "imports": imports,
                "integrations": INTEGRATIONS, "can_run": member.can("siem", "execute"), "can_import": member.can("redteam", "import"),
                "can_draft": member.can("automation", "configure"),
                "isolation": {"network": "isolated lab only", "live_sensors_changed": False, "external_calls": False,
                              "statement": "Every figure here comes from synthetic records replayed offline."}}  # fmt: skip

    return database(work)


@router.get("/integrations")
def integrations(member: Member) -> dict:
    return {"integrations": INTEGRATIONS}


@router.get("/scenarios/{key}")
def scenario(key: str, member: Member) -> dict:
    s = scenario_of(key)
    # The commands name the copy in the repository, infra/lab/rules/, without the "#2" that picks a line of a file.
    rules = [{"format": r["format"], "file": r["file"], "body": r["body"], "offline_commands": purple_engine.R.offline_commands(r["format"], "infra/lab/rules/" + r["file"].partition("#")[0])} for r in s["rules"]]  # fmt: skip
    records = [{"index": n, "stage": t["stage"], "source": t["source"], "bad": t["bad"], "context": bool(t.get("context")), "record": purple_engine.record_text(t)[:4000]}
               for n, t in enumerate(s["telemetry"])]  # fmt: skip
    return {
        **brief(s),
        "hosts": s["hosts"],
        "stages": s["stages"],
        "expected_alerts": s["expected_alerts"],
        "rules": rules,
        "telemetry": records,
    }


def stored(
    c, member, s: dict, result: dict, skip: list[str], extra: list[dict]
) -> dict:
    # One replay of a scenario at a time per organization, so each run compares with the one really before it.
    c.execute(
        "SELECT pg_advisory_xact_lock(hashtext(%s))",
        (f"purple:{member.org_id}:{s['id']}",),
    )
    before = c.execute("SELECT id, scorecard FROM purple_runs WHERE org_id = %s AND scenario = %s ORDER BY seq DESC LIMIT 1", (member.org_id, s["id"])).fetchone()  # fmt: skip
    retest = purple_engine.compare(
        result["scorecard"], before["scorecard"] if before else None
    )
    result["scorecard"]["retest"] = retest["result"] if retest else None
    new = uuid4()
    rules = [
        {
            "key": r["key"],
            "format": r["format"],
            "version": r.get("version"),
            "origin": r["origin"],
        }
        for r in result["rules"]
    ]
    c.execute(
        """INSERT INTO purple_runs (org_id, id, scenario, scenario_version, fixture_sha256, rules, skipped, scorecard, result, retest, previous_id, actor_id)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (member.org_id, new, s["id"], s["version"], fixture_hash(s), Jsonb(rules), skip, Jsonb(plain_json(result["scorecard"])),
         Jsonb(plain_json(result)), Jsonb(retest) if retest else None, before["id"] if before else None, member.actor_id),
    )  # fmt: skip
    return {
        "id": str(new),
        "previous_id": str(before["id"]) if before else None,
        "retest": retest,
        **result,
    }


@router.post("/scenarios/{key}/runs", status_code=201)
def replay(key: str, payload: Replay, member: Member) -> dict:
    s = scenario_of(key)

    def work(c):
        extra = rule_center.published(c, member.org_id) if payload.library else []
        result = purple_engine.run(s, extra, skip_sources=tuple(payload.skip_sources), exclude=tuple(payload.exclude_rules), org_id=str(member.org_id))  # fmt: skip
        return stored(c, member, s, result, payload.skip_sources, extra)

    got = database(work)
    log(
        member,
        "detections",
        "purple.replayed",
        f"Purple lab replay of {key} (synthetic)",
        run=got["id"],
        scenario=key,
    )
    return got


@router.get("/runs")
def runs(member: Member, scenario: str | None = Query(None, max_length=80), page: int = Query(1, ge=1, le=1000), size: int = Query(20, ge=5, le=100)) -> dict:  # fmt: skip
    def work(c):
        rows = c.execute(
            """SELECT r.id, r.scenario, r.scenario_version, r.skipped, r.scorecard, r.retest, r.at, a.username AS actor
               FROM purple_runs r LEFT JOIN local_accounts a ON a.id = r.actor_id
               WHERE r.org_id = %s AND (%s::text IS NULL OR r.scenario = %s) ORDER BY r.seq DESC LIMIT %s OFFSET %s""",
            (member.org_id, scenario, scenario, size, (page - 1) * size),
        ).fetchall()
        total = c.execute("SELECT count(*) AS n FROM purple_runs WHERE org_id = %s AND (%s::text IS NULL OR scenario = %s)", (member.org_id, scenario, scenario)).fetchone()["n"]  # fmt: skip
        return {"runs": rows, "total": total, "page": page, "size": size}

    return database(work)


def run_of(c, org_id, run_id: UUID) -> dict:
    row = c.execute(
        "SELECT * FROM purple_runs WHERE org_id = %s AND id = %s", (org_id, run_id)
    ).fetchone()
    if not row:
        raise fail(404, "not_found")
    return row


@router.get("/runs/{run_id}")
def run_detail(run_id: UUID, member: Member) -> dict:
    row = database(lambda c: run_of(c, member.org_id, run_id))
    return {
        "id": str(row["id"]),
        "at": row["at"],
        "previous_id": row["previous_id"],
        "retest": row["retest"],
        **row["result"],
    }


@router.get("/runs/{run_id}/explain")
def explain(
    run_id: UUID, member: Member, evidence_id: str = Query(min_length=4, max_length=40)
) -> dict:
    row = database(lambda c: run_of(c, member.org_id, run_id))
    got = purple_engine.explain(row["result"], evidence_id)
    if not got:
        raise fail(404, "not_found")
    return {**got, "by": "rules"}


@router.get("/runs/{run_id}/assistant")
def assistant(run_id: UUID, member: Member) -> dict:
    """The detection assistant over one run: draft rules for missed records, telemetry to restore, defensive retests
    and duplicate rules. Local and rules-based; it never suggests how to avoid detection."""
    row = database(lambda c: run_of(c, member.org_id, run_id))
    result, s = row["result"], scenario_of(row["scenario"])
    pack = [
        {"key": f"{r['format']}:{r['file']}", "format": r["format"], "body": r["body"]}
        for r in s["rules"]
    ]
    return {"proposals": purple_engine.propose(result, s, datetime.now(UTC).date().isoformat()), "telemetry": purple_engine.telemetry_advice(result),
            "retest": purple_engine.retest_plan(result), "duplicates": purple_engine.duplicates(pack), "by": "rules",
            "note": "Suggestions only. A drafted rule stays inactive until another person approves it and its regression passes."}  # fmt: skip


@router.post("/runs/{run_id}/drafts", status_code=201)
def save_draft(run_id: UUID, payload: Proposal, member: Member) -> dict:
    """A proposal of the assistant becomes a draft in the rule centre, marked as written by the assistant."""

    def work(c):
        row = run_of(c, member.org_id, run_id)
        s = scenario_of(row["scenario"])
        got = next(
            (
                p
                for p in purple_engine.propose(
                    row["result"], s, datetime.now(UTC).date().isoformat()
                )
                if p["stage"] == payload.stage
            ),
            None,
        )
        if not got or not got["valid"]:
            raise fail(404, "no_proposal")
        return rule_center.create(c, member, rule_center.Draft(format="sigma", body=got["body"], origin="ai", fp_notes=f"Estimated from synthetic negatives: {got['false_positive_estimate']['benign_matches']} of {got['false_positive_estimate']['benign_total']} matched."))  # fmt: skip

    got = database(work)
    log(
        member,
        "detections",
        "purple.draft_saved",
        "Assistant rule proposal saved as a draft",
        rule=got["id"],
        run=str(run_id),
    )
    return got


def report_doc(row: dict) -> dict:
    r = row["result"]
    sc = r["scorecard"]
    na = lambda v: "N/A" if v is None else v  # noqa: E731
    return {
        "title": f"Purple Team exercise: {r['scenario']}",
        "subtitle": f"Run {row['id']} · {row['at']:%Y-%m-%d %H:%M} UTC · synthetic data only",
        "sections": [
            {"heading": "Statement", "text": [r["statement"], "Offline replay: no traffic was sent, no program was run, no sensor was changed."]},
            {"heading": "Scorecard", "columns": ["Measure", "Value"],
             "rows": [[k, na(sc.get(k))] for k in ("tp", "fp", "fn", "tn", "precision", "recall", "detection_coverage", "mttd_seconds", "severity_match",
                                                     "evidence_completeness", "telemetry_availability", "rule_validation", "retest", "basis")]},
            {"heading": "Stages", "columns": ["Stage", "Technique", "State", "MTTD s", "Rules", "Conclusion"],
             "rows": [[s["id"], s["technique"], s["state"], na(s["mttd_seconds"]), ", ".join(s["rules"]), s["conclusion"]["text"]] for s in r["stages"]]},
            {"heading": "Timeline", "columns": ["Time", "Stage", "Source", "Host", "Outcome", "Evidence", "Summary"],
             "rows": [[t["at"], t["stage"] or "", t["origin"], t["host"], t["outcome"], t["evidence_id"], t["summary"]] for t in r["timeline"]]},
            {"heading": "Rules", "columns": ["Rule", "Format", "Valid", "Matched", "Techniques"],
             "rows": [[x["name"] or x["key"], x["format"], x["valid"], x["matched"], ", ".join(x["techniques"])] for x in r["rules"]]},
        ],
    }  # fmt: skip


@router.get("/runs/{run_id}/report")
def report(
    run_id: UUID, member: Member, format: Literal["json", "csv", "pdf", "html"] = "json"
) -> Response:
    row = database(lambda c: run_of(c, member.org_id, run_id))
    doc = report_doc(row)
    body = documents.render(doc, format)
    log(
        member,
        "detections",
        "purple.report",
        f"Purple lab report exported ({format})",
        run=str(run_id),
    )
    return Response(body, media_type=documents.MEDIA[format], headers={"Content-Disposition": f'attachment; filename="purple-{row["scenario"]}.{format}"', "Cache-Control": "no-store"})  # fmt: skip


@router.get("/coverage")
def coverage(member: Member) -> dict:
    """The ATT&CK cells of every scenario, from its latest run, and the published rules that claim each technique."""

    def work(c):
        latest = {r["scenario"]: r["result"] for r in c.execute("SELECT DISTINCT ON (scenario) scenario, result FROM purple_runs WHERE org_id = %s ORDER BY scenario, seq DESC", (member.org_id,))}  # fmt: skip
        library = c.execute("SELECT name, techniques, state FROM rule_library WHERE org_id = %s AND state = 'published'", (member.org_id,)).fetchall()  # fmt: skip
        cells = []
        for key, s in purple_engine.scenarios().items():
            run = latest.get(key)
            for st in s["stages"]:
                state = (
                    next(
                        (x["state"] for x in run["stages"] if x["id"] == st["id"]),
                        "not_run",
                    )
                    if run
                    else "not_run"
                )
                for t in [st["technique"], *st.get("also", [])]:
                    cells.append({"technique": t, "phase": st["phase"], "scenario": key, "stage": st["id"], "state": state,
                                  "published_rules": [r["name"] for r in library if t in r["techniques"]]})  # fmt: skip
        return {"cells": cells, "basis": "synthetic"}

    return database(work)


# ---------- Red Team → Blue Team ----------


@router.post("/imports", status_code=201)
def import_report(payload: Report, member: Member) -> dict:
    try:
        got = lab_imports.read(payload.format, payload.text)
    except TelemetryError as error:
        raise fail(422, "import_invalid", reason=error.code) from error
    sha = hashlib.sha256(payload.text.encode()).hexdigest()
    summary = {k: v for k, v in got.items() if k != "events"}

    def work(c):
        new = uuid4()
        row = c.execute(
            """INSERT INTO purple_imports (org_id, id, format, name, synthetic, summary, events, techniques, sha256, actor_id)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (org_id, sha256) DO NOTHING RETURNING id""",
            (member.org_id, new, payload.format, payload.name, payload.synthetic, Jsonb(summary), Jsonb(got["events"][:5000]), got["techniques"], sha, member.actor_id),
        ).fetchone()  # fmt: skip
        if not row:
            raise fail(409, "already_imported")
        return {
            "id": str(new),
            "events": len(got["events"]),
            "techniques": got["techniques"],
            "summary": summary,
        }

    out = database(work)
    log(
        member,
        "lab",
        "lab_import.saved",
        f"Red Team report imported ({payload.format})",
        report=out["id"],
    )
    return out


@router.get("/imports")
def imports(member: Member) -> dict:
    rows = database(lambda c: c.execute(
        "SELECT i.id, i.format, i.name, i.synthetic, i.summary, i.techniques, i.at, a.username AS actor FROM purple_imports i LEFT JOIN local_accounts a ON a.id = i.actor_id WHERE i.org_id = %s ORDER BY i.seq DESC LIMIT 100",
        (member.org_id,)).fetchall())  # fmt: skip
    return {"imports": rows}


@router.get("/imports/{import_id}/handoff")
def handoff(import_id: UUID, member: Member) -> dict:
    """What the Blue Team should check after the Red Team's exercise: for every technique in the report, whether a
    published rule claims it. A gap is a task, not a verdict: only a replay or live alert shows detection."""

    def work(c):
        row = c.execute(
            "SELECT * FROM purple_imports WHERE org_id = %s AND id = %s",
            (member.org_id, import_id),
        ).fetchone()
        if not row:
            raise fail(404, "not_found")
        rules = c.execute("SELECT name, techniques, state FROM rule_library WHERE org_id = %s AND state <> 'disabled'", (member.org_id,)).fetchall()  # fmt: skip
        return {"import": {k: row[k] for k in ("id", "format", "name", "synthetic", "summary", "at")}, "events": row["events"][:500],
                "techniques": lab_imports.handoff(row["techniques"], rules)}  # fmt: skip

    return database(work)


@router.get("/imports/{import_id}/events.csv")
def import_csv(import_id: UUID, member: Member) -> Response:
    def work(c):
        row = c.execute(
            "SELECT events, format FROM purple_imports WHERE org_id = %s AND id = %s",
            (member.org_id, import_id),
        ).fetchone()
        if not row:
            raise fail(404, "not_found")
        return row

    row = database(work)
    buffer = io.StringIO()
    keys = [
        "evidence_id",
        "kind",
        "source_timestamp",
        "host",
        "dest_ip",
        "dest_port",
        "protocol",
        "service",
        "technique",
        "status",
        "name",
    ]
    w = csv.writer(buffer)
    w.writerow(keys)
    for e in row["events"]:
        w.writerow([documents.guarded(e.get(k)) for k in keys])
    return Response(("\ufeff" + buffer.getvalue()).encode(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{row["format"]}-events.csv"', "Cache-Control": "no-store"})  # fmt: skip
