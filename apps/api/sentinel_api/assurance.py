"""Assessment against published requirements (`/assurance`) and offline replays of samples (`/exercises`).

Nothing here touches a target. A requirement is met only when a stored piece of evidence or a passed replay says so and
a person has approved it; when the rule behind a replay changes, the approval no longer counts. An assessment is taken
only under an authorization that is valid now and covers the device. Replays run in this process on invented samples:
their figures live in their own table and never enter the statistics of real events.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date
from functools import cache
from pathlib import Path
from statistics import median
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Response
from psycopg.types.json import Jsonb
from pydantic import Field

from . import detections, documents, scope, scope_policy
from .assurance_queue import queue_page
from .auth import BoundedBodyRoute, no_cache
from .common import Strict, Text, database, fail, log, now, one, person
from .inventory import Member
from .sigma import Rule
from .storage import connect_postgres

HERE = Path(__file__).parent
make = lambda prefix: APIRouter(prefix=prefix, tags=["assurance"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # noqa: E731  # fmt: skip
router, exercises = make("/assurance"), make("/exercises")
NAVIGATOR = "5.2.0"


@cache
def standards() -> dict[str, dict]:
    out = {}
    for file in sorted((HERE / "standards").glob("*.json")):
        if file.stem != "references":
            out[file.stem] = json.loads(file.read_text("utf-8"))
    return out


@cache
def references() -> list[dict]:
    return json.loads((HERE / "standards" / "references.json").read_text("utf-8"))


@cache
def practice() -> dict:
    return json.loads((HERE / "practice.json").read_text("utf-8"))


@cache
def scenarios() -> dict[str, dict]:
    return {s["id"]: {**s, "sha256": fingerprint(s)} for s in json.loads((HERE / "scenarios.json").read_text("utf-8"))}  # fmt: skip


def fingerprint(s: dict) -> str:
    return hashlib.sha256(json.dumps({"samples": s["samples"], "needs": s["needs"]}, sort_keys=True).encode()).hexdigest()  # fmt: skip


# ---------- requirements ----------

RECORD = """SELECT r.*, a.name AS asset, w.username AS owner, p.username AS approver, s.title AS authorization_title FROM control_records r LEFT JOIN assets a ON a.org_id = r.org_id AND a.id = r.asset_id
    LEFT JOIN local_accounts w ON w.id = r.owner_id LEFT JOIN local_accounts p ON p.id = r.approved_by LEFT JOIN scope_authorizations s ON s.org_id = r.org_id AND s.id = r.authorization_id WHERE r.org_id = %(o)s"""


def runs_now(c, org_id) -> dict[UUID, dict]:
    """Every replay with whether it still speaks for today's rule and samples."""
    rules = {r["id"]: r for r in c.execute("SELECT id, version, state FROM detection_rules WHERE org_id = %s", (org_id,))}  # fmt: skip
    out: dict = {}
    newest: dict = {}
    for r in c.execute("SELECT x.*, u.username AS actor, p.username AS approver FROM exercise_runs x LEFT JOIN local_accounts u ON u.id = x.actor_id LEFT JOIN local_accounts p ON p.id = x.approved_by WHERE x.org_id = %s ORDER BY x.seq DESC LIMIT 2000", (org_id,)):  # fmt: skip
        rule, s = rules.get(r["rule_id"]), scenarios().get(r["scenario"])
        r["stale"] = "rule_gone" if not rule else "rule_changed" if rule["version"] != r["rule_version"] else "samples_changed" if not s or s["sha256"] != r["fixture_sha256"] else "newer_run" if r["scenario"] in newest else None  # fmt: skip
        r["rule_state"] = rule and rule["state"]
        newest.setdefault(r["scenario"], r["id"])
        out[r["id"]] = r
    return out


def standing(r: dict, runs: dict) -> str:
    """What the record is worth today."""
    if r["status"] in ("met", "partly", "exception") and r["state"] != "approved":
        return "waiting_approval"
    if r["status"] == "met":
        mine = [runs.get(x) for x in r["runs"]]
        if any(x is None or x["stale"] or not x["passed"] for x in mine):
            return "outdated"
    if r["retest_on"] and r["retest_on"] < now().date() and r["retest_result"] is None:
        return "retest_due" if r["status"] == "met" else r["status"]
    return r["status"]


def records(c, org_id, standard: str | None = None) -> list[dict]:
    runs = runs_now(c, org_id)
    rows = c.execute(RECORD + " AND (%(s)s::text IS NULL OR r.standard = %(s)s) ORDER BY r.seq", {"o": org_id, "s": standard}).fetchall()  # fmt: skip
    for r in rows:
        r["standing"] = standing(r, runs)
        for key in ("org_id", "approved_by", "created_by"):
            r.pop(key)
    return rows


ORDER = (
    "not_met",
    "outdated",
    "retest_due",
    "partly",
    "waiting_approval",
    "exception",
    "met",
)


def worst(rows: list[dict]) -> str:
    """A requirement is as good as its weakest subject; without a record nobody has looked."""
    return min((r["standing"] for r in rows), key=ORDER.index, default="not_assessed")


def tally(standard: dict, rows: list[dict]) -> dict:
    by: dict = {}
    for r in rows:
        by.setdefault(r["control_id"], []).append(r)
    states = [worst(by.get(x["id"], [])) for x in standard["controls"]]
    count = {s: states.count(s) for s in ("not_assessed", *ORDER)}
    total = len(states)
    return {**count, "total": total, "assessed": total - count["not_assessed"], "coverage": round(100 * count["met"] / total)}  # fmt: skip


@router.get("")
def overview(member: Member) -> dict:
    def work(c):
        rows = records(c, member.org_id)
        runs = [r for r in runs_now(c, member.org_id).values() if not r["stale"]]
        today = now().date()
        return {
            "standards": [{**{k: v for k, v in s.items() if k != "controls"}, **tally(s, [r for r in rows if r["standard"] == key])} for key, s in standards().items()],
            "references": references(),
            "due": [{k: r[k] for k in ("id", "standard", "control_id", "subject", "asset", "owner", "due_on", "retest_on", "standing", "risk")} for r in rows
                    if (r["due_on"] and r["due_on"] < today and r["standing"] not in ("met", "exception")) or r["standing"] in ("outdated", "retest_due")][:50],
            "exercises": {"scenarios": len(scenarios()), "tested": len(runs), "passed": sum(r["passed"] for r in runs), "approved": sum(r["passed"] and r["approved_at"] is not None for r in runs)},
            "can_edit": member.can("redteam", "edit"), "can_approve": member.can("redteam", "approve"),
        }  # fmt: skip

    return database(work)


@router.get("/queue")
def assessment_queue(
    member: Member,
    page: Annotated[int, Query(ge=1, le=100000)] = 1,
    size: Annotated[int, Query(ge=1, le=50)] = 12,
    risk: Literal["all", "critical", "high", "medium", "low"] = "all",
    state: Literal[
        "all", "not_met", "outdated", "retest_due", "partly", "waiting_approval"
    ] = "all",
    q: Annotated[str, Query(max_length=150)] = "",
) -> dict:
    return database(
        lambda c: queue_page(
            records(c, member.org_id), now().date(), page, size, risk, state, q
        )
    )


def standard_of(key: str) -> dict:
    s = standards().get(key)
    if not s:
        raise fail(404, "not_found")
    return s


@router.get("/standards/{key}")
def catalogue(key: str, member: Member) -> dict:
    s = standard_of(key)

    def work(c):
        rows = records(c, member.org_id, key)
        by: dict = {}
        for r in rows:
            by.setdefault(r["control_id"], []).append(r)
        controls = [{**x, "standing": worst(by.get(x["id"], [])), "records": by.get(x["id"], [])} for x in s["controls"]]  # fmt: skip
        can = member.can
        # What a form needs to choose from, and only what this person may see.
        choose = {
            "authorizations": c.execute("SELECT id, title FROM scope_authorizations WHERE org_id = %s AND state = 'approved' AND now() >= valid_from AND now() < valid_to ORDER BY title", (member.org_id,)).fetchall(),
            "evidence": c.execute("SELECT id, seq, name FROM evidence_items WHERE org_id = %s ORDER BY seq DESC LIMIT 200", (member.org_id,)).fetchall() if can("incidents", "view") else [],
            "runs": [{"id": r["id"], "seq": r["seq"], "scenario": r["scenario"]} for r in runs_now(c, member.org_id).values() if r["passed"] and not r["stale"]],
            "assets": c.execute("SELECT id, name FROM assets WHERE org_id = %s AND NOT simulated ORDER BY name LIMIT 1000", (member.org_id,)).fetchall() if can("assets", "view") else [],
            "people": c.execute("SELECT m.account_id AS id, u.username AS name FROM memberships m JOIN local_accounts u ON u.id = m.account_id WHERE m.org_id = %s AND NOT u.disabled ORDER BY 2 LIMIT 500", (member.org_id,)).fetchall(),
        } if can("redteam", "edit") else None  # fmt: skip
        return {**s, "controls": controls, "summary": tally(s, rows), "choose": choose, "can_edit": can("redteam", "edit"), "can_approve": can("redteam", "approve")}  # fmt: skip

    return database(work)


class RecordInput(Strict):
    standard: Text(40, 1)
    control_id: Text(40, 1)
    subject: Text(200) = ""
    asset_id: UUID | None = None
    authorization_id: UUID
    status: Literal["partly", "met", "not_met", "exception"]
    protection: Text(2000) = ""
    risk: Literal["critical", "high", "medium", "low"]
    impact: Text(2000) = ""
    remediation: Text(4000) = ""
    source: Text(200) = ""
    evidence: Annotated[list[UUID], Field(max_length=20)] = []
    runs: Annotated[list[UUID], Field(max_length=20)] = []
    owner_id: UUID | None = None
    due_on: date | None = None
    retest_on: date | None = None


def permitted(org_id, authorization_id: UUID, asset: dict | None) -> None:
    """The authorization must be valid at this moment and cover the device."""
    with connect_postgres() as connection:
        found = scope.load(connection, org_id, authorization_id)
    if not found:
        raise fail(404, "authorization_not_found")
    if found[0]["status"] != "active":
        raise fail(409, "authorization_inactive", state=found[0]["status"])
    if asset:
        got = scope_policy.decide(str(asset["address"]), [scope.policy_view(found[0])], now())  # fmt: skip
        if not got.allowed:
            raise fail(422, "out_of_scope", reason=got.reason)


def save(member, record_id: UUID, payload: RecordInput, create: bool) -> dict:
    s = standard_of(payload.standard)
    if payload.control_id not in {x["id"] for x in s["controls"]}:
        raise fail(422, "unknown_control")
    if payload.status == "met" and not payload.evidence and not payload.runs:
        raise fail(422, "evidence_needed")
    if payload.status == "exception" and len(payload.impact) < 10:
        raise fail(422, "reason_needed")

    def work(c):
        asset = one(c, "assets", member.org_id, payload.asset_id) if payload.asset_id else None  # fmt: skip
        permitted(member.org_id, payload.authorization_id, asset)
        person(c, member.org_id, payload.owner_id)
        if payload.evidence:
            have = c.execute("SELECT count(*) AS n FROM evidence_items WHERE org_id = %s AND id = ANY(%s)", (member.org_id, payload.evidence)).fetchone()["n"]  # fmt: skip
            if have != len(set(payload.evidence)):
                raise fail(422, "evidence_not_found")
        runs = runs_now(c, member.org_id) if payload.runs else {}
        for x in payload.runs:
            if x not in runs:
                raise fail(422, "run_not_found")
            if payload.status == "met" and (runs[x]["stale"] or not runs[x]["passed"]):
                raise fail(422, "run_not_valid")
        values = {**payload.model_dump(), "edition": s["edition"]}
        version = 1
        if create:
            if c.execute("SELECT 1 FROM control_records WHERE org_id = %s AND standard = %s AND control_id = %s AND lower(subject) = lower(%s) AND asset_id IS NOT DISTINCT FROM %s", (member.org_id, payload.standard, payload.control_id, payload.subject, payload.asset_id)).fetchone():  # fmt: skip
                raise fail(409, "record_exists")
            c.execute(f"INSERT INTO control_records (org_id, id, created_by, {', '.join(values)}) VALUES (%(o)s, %(i)s, %(u)s, {', '.join(f'%({k})s' for k in values)})", {**values, "o": member.org_id, "i": record_id, "u": member.actor_id})  # fmt: skip
        else:
            old = one(c, "control_records", member.org_id, record_id, lock=True)
            if (old["standard"], old["control_id"]) != (payload.standard, payload.control_id):  # fmt: skip
                raise fail(409, "control_fixed")
            version = old["version"] + 1
            # Any change needs a new approval: what was approved is no longer what is written.
            c.execute(f"UPDATE control_records SET {', '.join(f'{k} = %({k})s' for k in values)}, version = version + 1, state = 'draft', approved_by = NULL, approved_at = NULL, retest_result = NULL, updated_at = now() WHERE org_id = %(o)s AND id = %(i)s", {**values, "o": member.org_id, "i": record_id})  # fmt: skip
        keep(c, member, record_id, version, "saved", values)
        return version

    version = database(work)
    log(member, "security", "assurance.saved", f"{payload.standard} {payload.control_id}", status=payload.status)  # fmt: skip
    return {"id": record_id, "version": version}


def keep(c, member, record_id: UUID, version: int, action: str, body: dict) -> None:
    c.execute("INSERT INTO control_history (org_id, record_id, version, actor_id, action, body) VALUES (%s, %s, %s, %s, %s, %s)", (member.org_id, record_id, version, member.actor_id, action, Jsonb(documents.plain_json(body))))  # fmt: skip


@router.post("/records", status_code=201)
def add_record(payload: RecordInput, member: Member) -> dict:
    return save(member, uuid4(), payload, True)


@router.put("/records/{record_id}")
def change_record(record_id: UUID, payload: RecordInput, member: Member) -> dict:
    return save(member, record_id, payload, False)


class Note(Strict):
    note: Text(1000) = ""


@router.post("/records/{record_id}/approve", status_code=204)
def approve_record(record_id: UUID, payload: Note, member: Member) -> None:
    """The person who wrote an assessment does not approve it."""

    def work(c):
        r = one(c, "control_records", member.org_id, record_id, lock=True)
        if r["state"] == "approved":
            raise fail(409, "already_approved")
        last = c.execute("SELECT actor_id FROM control_history WHERE org_id = %s AND record_id = %s AND action = 'saved' ORDER BY at DESC LIMIT 1", (member.org_id, record_id)).fetchone()  # fmt: skip
        if last and last["actor_id"] == member.actor_id:
            raise fail(409, "own_work")
        r["state"] = "approved"
        if standing({**r, "retest_on": None}, runs_now(c, member.org_id)) == "outdated":
            raise fail(409, "run_not_valid")
        c.execute("UPDATE control_records SET state = 'approved', approved_by = %s, approved_at = now() WHERE org_id = %s AND id = %s", (member.actor_id, member.org_id, record_id))  # fmt: skip
        keep(c, member, record_id, r["version"], "approved", {"note": payload.note})
        return r["control_id"]

    log(member, "security", "assurance.approved", database(work), level="security")


class Retest(Strict):
    result: Literal["passed", "failed"]
    evidence: Annotated[list[UUID], Field(max_length=20)] = []
    note: Text(1000) = ""


@router.post("/records/{record_id}/retest", status_code=204)
def retest(record_id: UUID, payload: Retest, member: Member) -> None:
    """A passed retest needs its own evidence; a failed one makes the requirement not met again."""
    if payload.result == "passed" and not payload.evidence:
        raise fail(422, "evidence_needed")

    def work(c):
        r = one(c, "control_records", member.org_id, record_id, lock=True)
        have = c.execute("SELECT count(*) AS n FROM evidence_items WHERE org_id = %s AND id = ANY(%s)", (member.org_id, payload.evidence)).fetchone()["n"]  # fmt: skip
        if have != len(set(payload.evidence)):
            raise fail(422, "evidence_not_found")
        c.execute(
            """UPDATE control_records SET retest_result = %s, evidence = evidence || %s::uuid[], status = CASE WHEN %s = 'failed' THEN 'not_met' ELSE status END,
                 version = version + 1, state = 'draft', approved_by = NULL, approved_at = NULL, updated_at = now() WHERE org_id = %s AND id = %s""",
            (payload.result, payload.evidence, payload.result, member.org_id, record_id),
        )  # fmt: skip
        keep(c, member, record_id, r["version"] + 1, "saved", {"retest": payload.result, "evidence": payload.evidence, "note": payload.note, "status": "not_met" if payload.result == "failed" else r["status"]})  # fmt: skip

    database(work)
    log(member, "security", "assurance.retest", payload.result)


@router.get("/records/{record_id}/history")
def record_history(record_id: UUID, member: Member) -> dict:
    def work(c):
        one(c, "control_records", member.org_id, record_id)
        return c.execute("SELECT h.version, h.at, h.action, h.body, u.username AS actor FROM control_history h LEFT JOIN local_accounts u ON u.id = h.actor_id WHERE h.org_id = %s AND h.record_id = %s ORDER BY h.at DESC", (member.org_id, record_id)).fetchall()  # fmt: skip

    return {"history": database(work)}


# ---------- offline replays ----------


def replay(rule: Rule, scenario: dict) -> dict:
    """Each sample through the rule. A sample whose fields Nazar does not store is missing telemetry, not a miss."""
    blind = [f for f in scenario["needs"] if f not in detections.FIELDS]
    blind += [f for f in rule.fields if f not in detections.FIELDS and f not in blind]
    seen = detections.source_known(rule) and not blind
    rows, first = [], None
    for i, s in enumerate(scenario["samples"]):
        got = rule.matches(s["event"]) if seen else None
        outcome = "no_telemetry" if got is None else ("detected" if got else "missed") if s["bad"] else ("false_alarm" if got else "quiet")  # fmt: skip
        rows.append({"index": i, "at": s["at"], "bad": s["bad"], "outcome": outcome})
        if outcome == "detected":
            first = s["at"] if first is None else min(first, s["at"])
    n = {k: sum(r["outcome"] == k for r in rows) for k in ("detected", "false_alarm", "missed", "quiet", "no_telemetry")}  # fmt: skip
    start = min((s["at"] for s in scenario["samples"] if s["bad"]), default=0)
    return {
        "results": rows, "tp": n["detected"], "fp": n["false_alarm"], "fn": n["missed"], "tn": n["quiet"], "no_telemetry": n["no_telemetry"], "missing_fields": blind,
        "delay_seconds": None if first is None else first - start, "passed": bool(n["detected"] and n["quiet"]) and not n["missed"] and not n["false_alarm"] and not n["no_telemetry"],
    }  # fmt: skip


def quality(runs: list[dict]) -> dict:
    """Precision and recall over the newest replay of each scenario. An empty denominator has no answer."""
    tp, fp, fn, tn = (sum(r[k] for r in runs) for k in ("tp", "fp", "fn", "tn"))
    part = lambda a, b: round(100 * a / b, 1) if b else None  # noqa: E731
    delays = [r["delay_seconds"] for r in runs if r["delay_seconds"] is not None]
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "no_telemetry": sum(r["no_telemetry"] for r in runs), "precision": part(tp, tp + fp), "recall": part(tp, tp + fn), "delay_seconds": median(delays) if delays else None}  # fmt: skip


def shown(r: dict | None) -> dict | None:
    return r and {k: r[k] for k in ("id", "seq", "rule_version", "scenario_version", "tp", "fp", "fn", "tn", "no_telemetry", "delay_seconds", "passed", "at", "actor", "approver", "approved_at", "note", "stale", "results")}  # fmt: skip


def board(c, org_id) -> list[dict]:
    rules = {r["scenario"]: r for r in c.execute("SELECT id, title, version, state, scenario, body FROM detection_rules WHERE org_id = %s AND scenario IS NOT NULL ORDER BY updated_at", (org_id,))}  # fmt: skip
    past: dict = {}
    for r in runs_now(c, org_id).values():
        past.setdefault(r["scenario"], []).append(r)
    out = []
    for key, s in scenarios().items():
        rule, runs = rules.get(key), past.get(key, [])
        last = runs[0] if runs else None
        # Before and after are compared only on the very same samples.
        before = next((r for r in runs[1:] if r["fixture_sha256"] == last["fixture_sha256"] and r["rule_version"] != last["rule_version"]), None) if last else None  # fmt: skip
        state = "no_rule" if not rule else "not_tested" if not last else "outdated" if last["stale"] else "no_telemetry" if last["no_telemetry"] else "passed" if last["passed"] else "failed"  # fmt: skip
        body = s["rule"] if not rule else rule.pop("body")
        parsed = detections.parsed(body)
        out.append({
            **{k: s[k] for k in ("id", "version", "title", "techniques", "telemetry", "needs", "advice", "categories", "sha256")}, "samples": len(s["samples"]), "state": state,
            "rule": rule and {k: rule[k] for k in ("id", "title", "version", "state")}, "read": parsed is not None, "missing_fields": [f for f in s["needs"] if f not in detections.FIELDS],
            "last": shown(last), "before": shown(before), "approved": state == "passed" and last["approved_at"] is not None,
        })  # fmt: skip
    return out


@exercises.get("")
def listing(member: Member) -> dict:
    def work(c):
        rows = board(c, member.org_id)
        fresh = [r["last"] for r in rows if r["last"] and not r["last"]["stale"]]
        return {
            "scenarios": rows, "quality": quality(fresh), "synthetic": True,
            "summary": {k: sum(r["state"] == k for r in rows) for k in ("passed", "failed", "no_telemetry", "outdated", "not_tested", "no_rule")},
            "can_run": member.can("siem", "execute"), "can_install": member.can("automation", "configure"), "can_approve": member.can("incidents", "resolve"),
        }  # fmt: skip

    return database(work)


def scenario_of(key: str) -> dict:
    s = scenarios().get(key)
    if not s:
        raise fail(404, "not_found")
    return s


@exercises.get("/scenarios/{key}")
def scenario(key: str, member: Member) -> dict:
    s = scenario_of(key)
    return {**s, "runs": database(lambda c: [shown(r) for r in runs_now(c, member.org_id).values() if r["scenario"] == key][:50])}  # fmt: skip


@exercises.post("/scenarios/{key}/rule", status_code=201)
def install(key: str, member: Member) -> dict:
    """Adds the scenario's own rule to the organization's detection rules as a draft."""
    s = scenario_of(key)
    if database(lambda c: c.execute("SELECT 1 FROM detection_rules WHERE org_id = %s AND scenario = %s", (member.org_id, key)).fetchone()):  # fmt: skip
        raise fail(409, "rule_exists")
    pick = lambda bad: [x["event"] for x in s["samples"] if x["bad"] == bad]  # noqa: E731
    got = detections.create(detections.RuleInput(body=s["rule"], fixtures={"positive": pick(True), "negative": pick(False)}), member)  # fmt: skip
    database(lambda c: c.execute("UPDATE detection_rules SET scenario = %s WHERE org_id = %s AND id = %s", (key, member.org_id, got["id"])))  # fmt: skip
    return got


@exercises.post("/scenarios/{key}/run")
def run(key: str, member: Member) -> dict:
    s, new = scenario_of(key), uuid4()

    def work(c):
        rule = c.execute("SELECT id, version, body FROM detection_rules WHERE org_id = %s AND scenario = %s ORDER BY updated_at DESC LIMIT 1", (member.org_id, key)).fetchone()  # fmt: skip
        if not rule:
            raise fail(409, "no_rule")
        got = replay(detections.understood(rule["body"]), s)
        values = {**{k: got[k] for k in ("tp", "fp", "fn", "tn", "no_telemetry", "delay_seconds", "passed")}, "results": Jsonb(got["results"]), "scenario": key, "scenario_version": s["version"], "fixture_sha256": s["sha256"], "rule_id": rule["id"], "rule_version": rule["version"], "actor_id": member.actor_id}  # fmt: skip
        c.execute(f"INSERT INTO exercise_runs (org_id, id, {', '.join(values)}) VALUES (%(o)s, %(i)s, {', '.join(f'%({k})s' for k in values)})", {**values, "o": member.org_id, "i": new})  # fmt: skip
        return {"id": new, **got}

    got = database(work)
    log(member, "automation", "exercise.run", key, passed=got["passed"])
    return got


@exercises.post("/runs/{run_id}/approve", status_code=204)
def approve_run(run_id: UUID, payload: Note, member: Member) -> None:
    """A person confirms that the replay is what it says. Not for an outdated or failed one."""

    def work(c):
        r = runs_now(c, member.org_id).get(run_id)
        if not r:
            raise fail(404, "not_found")
        if r["stale"] or not r["passed"]:
            raise fail(409, "run_not_valid")
        if r["approved_at"]:
            raise fail(409, "already_approved")
        c.execute("UPDATE exercise_runs SET approved_by = %s, approved_at = now(), note = %s WHERE org_id = %s AND id = %s", (member.actor_id, payload.note, member.org_id, run_id))  # fmt: skip
        return r["scenario"]

    log(member, "automation", "exercise.approved", database(work), level="security")


# ---------- ATT&CK ----------


def techniques(c, org_id) -> dict:
    """Which techniques a proven rule covers. A rule that has not passed its test is listed and does not count."""
    rank = {"proven": 4, "failed": 3, "untested": 2, "no_telemetry": 1}
    best: dict = {}

    def note(t: str, state: str, by: str):
        if t not in best or rank[state] > rank[best[t]["state"]]:
            best[t] = {"id": t, "state": state, "by": by}

    names = {"passed": "proven", "failed": "failed", "missing_source": "no_telemetry"}
    for r in detections.inventory(c, org_id):
        if r["state"] == "active":
            for t in r["techniques"]:
                note(t, names.get(r["status"], "untested"), r["title"])
    known = {r["id"]: r for r in c.execute("SELECT id, name, tactics FROM attack_techniques")}  # fmt: skip
    gone = {
        r["old"]: r["new"] for r in c.execute("SELECT old, new FROM attack_revoked")
    }
    meta = c.execute("SELECT version FROM kb_meta WHERE feed = 'attack'").fetchone()
    for t, x in best.items():
        x |= {"name": known.get(t, {}).get("name"), "tactics": known.get(t, {}).get("tactics") or [], "replaced_by": gone.get(t),
              "outdated": bool(known) and t not in known}  # fmt: skip
    return {"version": meta and meta["version"], "known": len(known), "techniques": sorted(best.values(), key=lambda x: x["id"]), "proven": sum(x["state"] == "proven" and not x["outdated"] for x in best.values())}  # fmt: skip


@router.get("/practice")
def practice_catalogue(member: Member) -> dict:
    """A public list of learning projects, names only. Nazar holds no code of them and runs none."""
    c = practice()
    return {
        **{k: c[k] for k in ("name", "source", "note")}, "total": len(c["projects"]), "offensive": sum(p["offensive"] for p in c["projects"]),
        "levels": [{**lv, "projects": [p for p in c["projects"] if p["level"] == lv["level"]]} for lv in c["levels"]],
    }  # fmt: skip


@exercises.get("/attack")
def attack(member: Member) -> dict:
    return database(lambda c: techniques(c, member.org_id))


def layer(got: dict, name: str) -> dict:
    """An ATT&CK Navigator layer (format 4.5), to be opened by hand in one's own Navigator."""
    look = {"proven": (100, "#2e7d32"), "failed": (40, "#c62828"), "untested": (20, "#f9a825"), "no_telemetry": (0, "#757575")}  # fmt: skip
    return {
        "name": name, "versions": {"attack": (got["version"] or "20").split(".")[0], "navigator": NAVIGATOR, "layer": "4.5"}, "domain": "enterprise-attack",
        "description": "Made by NAZAR. Only 'proven' techniques have a rule that passed its test.", "hideDisabled": False,
        "techniques": [{"techniqueID": x["id"], "score": look[x["state"]][0], "color": look[x["state"]][1], "comment": f"{x['state']}: {x['by']}"[:300], "enabled": not x["outdated"], "showSubtechniques": "." in x["id"]} for x in got["techniques"]],
        "gradient": {"colors": ["#ffffff", "#2e7d32"], "minValue": 0, "maxValue": 100}, "legendItems": [{"label": k, "color": v[1]} for k, v in look.items()],
    }  # fmt: skip


@exercises.get("/navigator")
def navigator(member: Member) -> Response:
    body = layer(
        database(lambda c: techniques(c, member.org_id)), "NAZAR detection coverage"
    )
    log(member, "automation", "navigator.exported", "ATT&CK layer")
    return Response(json.dumps(body, ensure_ascii=False, indent=1), media_type="application/json", headers={"Content-Disposition": 'attachment; filename="nazar-attack-layer.json"', "Cache-Control": "no-store"})  # fmt: skip
