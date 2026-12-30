"""Attached SOCs and continuous control assessment (`/command-center/grc`): the work of agents C01-C12.

What is checked is a list of built-in, read-only checks (grc_checks.py); a profile can only name them. The rules are in
grc_policy.py and have no I/O. Here they meet the database:

  - the engine reads inside a read-only transaction, then writes its results in another one: results are added, never
    changed, so the standing of a control is its newest result and everything before it is history;
  - every decision that turns a claim into a fact (a profile approved, a statement verified, "not applicable", a risk
    accepted) is taken by a person other than the one who asked;
  - a person limited to parts of the organization sees the units of those parts only;
  - a number shown anywhere is counted from the same picture (grc_store.snapshot) the export is made of.

Nothing here reaches a device, and nothing here is a certificate or a legal opinion.
"""

from __future__ import annotations

import json
import logging
import secrets
from datetime import datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, Query, Response
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import Field

from . import grc_checks, grc_policy, vault
from . import grc_store as store
from .agent_words import say
from .auth import BoundedBodyRoute, no_cache
from .command_center import audit, control
from .common import Strict, Text, database, fail, log, now
from .grc_policy import Refused
from .inventory import Member
from .storage import connect_postgres

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/command-center/grc", tags=["grc"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
Lang = Annotated[Literal["uz", "ru", "en"], Query()]
ControlId = Annotated[str, Field(pattern=r"^[A-Z0-9][A-Z0-9.-]{1,23}$")]
SAMPLE = Path(__file__).parent / "grc_profiles" / "nazar-baseline-demo.json"
# Whose records a piece of evidence names: its label is shown only to those who may open that module.
EVIDENCE = {"asset": "assets", "vulnerability": "vulnerabilities", "incident": "incidents", "syslog_source": "logs", "dc_alarm": "datacenter", "detection_rule": "siem",
            "exercise_run": "siem", "control_audit": "assets", "assessment_finding": "assets", "attestation": "agents"}  # fmt: skip
PARENT = {"soc": None, "site": "soc", "zone": "site"}
DESCENDANTS = """WITH RECURSIVE t AS (SELECT id FROM org_units WHERE org_id = %(o)s AND id = %(u)s
                 UNION SELECT c.id FROM org_units c JOIN t ON c.parent_id = t.id WHERE c.org_id = %(o)s) SELECT id FROM t"""
REFUSED = {"own_request": 403}


def key() -> bytes:
    """The key approvals are sealed with. Without NAZAR_SECRET_KEY nothing can be approved, so nothing passes unsealed."""
    found = store.seal_key()
    if found is None:
        raise fail(409, "secret_key_missing")
    return found


def refuse(error: Refused, status: int = 409):
    return fail(REFUSED.get(error.code, status), error.code)


def catalogue() -> dict[str, dict]:
    return {
        name: {"params": spec["params"], "levels": spec["levels"]}
        for name, spec in grc_checks.CHECKS.items()
    }


@cache
def sample() -> dict:
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def whole(member) -> bool:
    return member.units is None


def only_whole(member) -> None:
    """Changes and decisions belong to those who answer for the whole organization."""
    if not whole(member):
        raise fail(403, "scope_not_supported")


# ---------- the engine ----------


def scope_of(c, org_id, assignment: dict, cache_: dict) -> dict | None:
    if assignment["unit_id"] is None:
        return {"whole": True}
    part = assignment["org_unit_id"]
    if part is None:
        return None
    if part not in cache_:
        cache_[part] = [
            r["id"] for r in c.execute(DESCENDANTS, {"o": org_id, "u": part})
        ]
    return {"whole": False, "units": cache_[part]}


def evaluate(c, org_id, at: datetime) -> list[dict]:
    """Every instance in scope, judged now. Reads only; a check that breaks is an ERROR of that one control."""
    attested: dict = {}
    for a in c.execute("SELECT id, assignment_id, control, state, valid_until, submitter, reviewer FROM grc_attestations WHERE org_id = %s ORDER BY created_at DESC", (org_id,)):  # fmt: skip
        attested.setdefault((a["assignment_id"], a["control"]), []).append(a)
    exempt = {(r["assignment_id"], r["control"]) for r in c.execute("SELECT assignment_id, control FROM grc_applicability WHERE org_id = %s AND state = 'approved'", (org_id,))}  # fmt: skip
    scopes: dict = {}
    secret = store.seal_key()
    whole_: dict = {}
    out = []
    for a in c.execute(store.ASSIGNMENTS, (org_id,)).fetchall():
        # A remote unit is not judged here: only what it signed and handed over is known.
        if not store.in_scope(a) or a["unit_mode"] == "remote":
            continue
        if a["profile_id"] not in whole_:
            # Judged only by what was approved: content that no longer fits its seal is not assessed at all.
            whole_[a["profile_id"]] = bool(secret) and grc_policy.sealed(secret, a["controls"], a["digest"], a["seal"])  # fmt: skip
        for item in store.instances(a["controls"], a["unit_id"] is None):
            mine = (a["id"], item["id"])
            if not whole_[a["profile_id"]]:
                found = grc_policy.result("ERROR", "profile_seal_broken")
            elif mine in exempt:
                found = grc_policy.result("NOT_APPLICABLE", "approved_not_applicable")
            elif item["method"] == "MANUAL":
                found = grc_policy.manual_verdict(attested.get(mine, []), at)
            else:
                try:
                    with c.connection.transaction():
                        found = grc_checks.run(
                            c, org_id, scope_of(c, org_id, a, scopes), item, at
                        )
                except psycopg.errors.QueryCanceled:
                    found = grc_policy.result("ERROR", "timeout")
                except psycopg.errors.InsufficientPrivilege:
                    # The timetable's database role may not read every table (second-factor records are kept from
                    # it). What it cannot read it does not judge: the last result stands until it grows old.
                    continue
                except Exception as error:  # noqa: BLE001 - one check's failure is one control's ERROR
                    logger.error(
                        "Control check %s failed: %s",
                        item["check"],
                        type(error).__name__,
                    )
                    found = grc_policy.result("ERROR", "check_failed")
                if item["method"] == "HYBRID" and found["verdict"] == "PASS":
                    # The machine's half passed; the person's half must stand too.
                    person = grc_policy.manual_verdict(attested.get(mine, []), at)
                    if person["verdict"] != "PASS":
                        found = {
                            **person,
                            "expected": found["expected"],
                            "observed": found["observed"],
                            "population": found["population"],
                            "sample": found["sample"],
                        }
            out.append({"assignment": a, "control": item, "result": found})
    return out


def settle(
    c, org_id, assignment_id, unit_id, item: dict, verdict: str, at: datetime
) -> None:
    """Open, keep, reopen or close the control's one corrective action."""
    existing = c.execute("SELECT id, state, kind, verdict, severity, due_at, recurrence FROM grc_findings WHERE org_id = %s AND assignment_id = %s AND control = %s FOR UPDATE", (org_id, assignment_id, item["id"])).fetchone()  # fmt: skip
    after = grc_policy.finding_after(existing, verdict, item["severity"], at)
    if after is None:
        return
    if existing is None:
        c.execute("INSERT INTO grc_findings (org_id, id, assignment_id, unit_id, control, kind, verdict, severity, state, due_at, opened_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'OPEN', %s, %s)",
                  (org_id, uuid4(), assignment_id, unit_id, item["id"], after["kind"], after["verdict"], after["severity"], after["due_at"], at))  # fmt: skip
        return
    reopened = existing["state"] == "CLOSED_VERIFIED" and after["state"] == "OPEN"
    c.execute("UPDATE grc_findings SET state = %s, kind = %s, verdict = %s, severity = %s, due_at = %s, closed_at = %s, recurrence = %s, opened_at = CASE WHEN %s THEN %s ELSE opened_at END, updated_at = %s WHERE org_id = %s AND id = %s",
              (after["state"], after["kind"], after["verdict"], after["severity"], after["due_at"], after["closed_at"], after["recurrence"], reopened, at, at, org_id, existing["id"]))  # fmt: skip


def keep(
    c,
    org_id,
    run_id,
    a: dict,
    item: dict,
    found: dict,
    source: str,
    checked_at: datetime,
    expires_at: datetime,
) -> None:
    c.execute(
        """INSERT INTO grc_results (org_id, run_id, assignment_id, unit_id, control, verdict, reason, method, check_key, expected, observed, evidence, population, sample,
                                    source, engine_version, profile_digest, checked_at, expires_at)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (org_id, run_id, a["id"], a["unit_id"], item["id"], found["verdict"], found["reason"], item["method"], item["check"], Jsonb(found["expected"]), Jsonb(found["observed"]),
         Jsonb(found["evidence"]), found["population"], found["sample"], source, store.ENGINE, a["digest"], checked_at, expires_at),
    )  # fmt: skip


def record(
    c, org_id, trigger: str, requester: str, outcomes: list[dict], at: datetime
) -> dict:
    c.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"grc:{org_id}",)
    )
    run_id = uuid4()
    c.execute("INSERT INTO grc_runs (org_id, id, trigger, requester, started_at) VALUES (%s, %s, %s, %s, %s)", (org_id, run_id, trigger, requester[:120], at))  # fmt: skip
    for o in outcomes:
        a, item, found = o["assignment"], o["control"], o["result"]
        keep(
            c,
            org_id,
            run_id,
            a,
            item,
            found,
            "engine",
            at,
            at + timedelta(hours=item["freshness_hours"]),
        )
        settle(c, org_id, a["id"], a["unit_id"], item, found["verdict"], at)
    summary = store.score(store.snapshot(c, org_id, at)["rows"])
    c.execute("UPDATE grc_runs SET finished_at = clock_timestamp(), instances = %s, summary = %s WHERE org_id = %s AND id = %s", (len(outcomes), Jsonb(summary), org_id, run_id))  # fmt: skip
    return {"id": run_id, "instances": len(outcomes), "summary": summary}


def assess(org_id, trigger: str, requester: str) -> dict | None:
    """One pass of the engine, or None when the organization stopped its agents."""
    at = now()
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as c,
        ):
            c.execute("SET TRANSACTION READ ONLY")
            c.execute("SET LOCAL statement_timeout = '8s'")
            if control(c, org_id)["stopped"]:
                return None
            outcomes = evaluate(c, org_id, at)
    except psycopg.Error as error:
        if trigger != "manual":
            raise
        raise fail(503, "database_unavailable") from error

    def write(c):
        done = record(c, org_id, trigger, requester, outcomes, at)
        if trigger == "manual":
            audit(c, org_id, requester, "grc.assess", instances=done["instances"])
        return done

    return database(write)


def round_(org_id) -> dict:
    """The timetable's turn: assess whatever is assigned. Nothing assigned is not an assessment of nothing."""
    if not database(
        lambda c: c.execute(
            "SELECT 1 FROM grc_assignments WHERE org_id = %s AND active LIMIT 1",
            (org_id,),
        ).fetchone()
    ):
        return {"skipped": "nothing_assigned"}
    done = assess(org_id, "scheduled", "Nazar")
    return {"skipped": "stopped"} if done is None else {"instances": done["instances"]}


# ---------- how things are shown ----------


def unit_shown(u: dict) -> dict:
    return {
        "id": u["id"], "parent_id": u["parent_id"], "kind": u["kind"], "code": u["code"], "name": u["name"], "owner": u["owner"], "lead": u["lead"], "contact": u["contact"],
        "authorization_ref": u["authorization_ref"], "criticality": u["criticality"], "classification": u["classification"], "mode": u["mode"], "org_unit_id": u["org_unit_id"],
        "org_unit": u["org_unit"], "state": u["state"], "freshness_minutes": u["freshness_minutes"], "demo": u["demo"], "has_key": u["has_key"], "profiles": u["profiles"],
        # CONNECTED only while verdicts keep arriving; a unit that fell silent is STALE and keeps its last verified picture.
        "link": u["link"], "last_verified_at": u["newest"], "gaps": u["gaps"], "created_at": u["created_at"],
    }  # fmt: skip


def result_shown(found: dict | None, member, lang: str) -> dict | None:
    if not found:
        return None
    seen = [
        e
        for e in found["evidence"]
        if member.can(EVIDENCE.get(e["kind"], "agents"), "view")
    ]
    return {
        "verdict": found["verdict"], "reason": found["reason"], "reason_text": say(f"reason.{found['reason']}", lang), "expected": found["expected"], "observed": found["observed"],
        "evidence": seen, "evidence_hidden": len(found["evidence"]) - len(seen), "population": found["population"], "sample": found["sample"], "source": found["source"],
        "checked_at": found["checked_at"], "expires_at": found["expires_at"],
    }  # fmt: skip


def control_shown(item: dict, lang: str) -> dict:
    return {
        "id": item["id"], "domain": item["domain"], "domain_name": say(f"domain.{item['domain']}", lang), "title": item["title"].get(lang) or item["title"]["en"], "method": item["method"],
        "check": item["check"], "check_name": say(f"check.{item['check']}", lang) if item["check"] else None, "params": item["params"], "severity": item["severity"], "level": item["level"],
        "freshness_hours": item["freshness_hours"], "owner": item["owner"], "references": item["references"],
    }  # fmt: skip


def row_shown(row: dict, member, lang: str) -> dict:
    return {
        "assignment_id": row["assignment_id"], "unit": {"id": row["unit_id"], "code": row["unit_code"], "name": row["unit_name"]},
        "profile": {"key": row["profile_key"], "version": row["profile_version"]}, "demo": row["demo"], "control": control_shown(row["control"], lang),
        # What stands now: a result past its time is STALE whatever it said.
        "verdict": row["verdict"], "result": result_shown(row["result"], member, lang),
    }  # fmt: skip


def picture(c, member, at: datetime) -> tuple[list[dict], list[dict]]:
    """(units, control instances) as far as this person may see them."""
    units = store.units_of(c, member.org_id, at)
    seen = store.visible_units(units, member.units)
    rows = store.snapshot(c, member.org_id, at)["rows"]
    rows = [
        r for r in rows if (r["unit_id"] in seen if r["unit_id"] else whole(member))
    ]
    return [u for u in units if u["id"] in seen], rows


def by_domain(rows: list[dict], lang: str) -> list[dict]:
    out = []
    for domain in range(1, grc_policy.DOMAINS + 1):
        mine = [r for r in rows if r["control"]["domain"] == domain]
        out.append(
            {
                "domain": domain,
                "name": say(f"domain.{domain}", lang),
                "score": store.score(mine),
            }
        )
    return out


def finding_shown(f: dict, lang: str) -> dict:
    return {
        "id": f["id"], "seq": f["seq"], "assignment_id": f["assignment_id"], "unit": {"id": f["unit_id"], "code": f["unit_code"], "name": f["unit_name"]}, "control": f["control"],
        "title": (f["title"] or {}).get(lang) or (f["title"] or {}).get("en"), "domain": f["domain"], "kind": f["kind"], "verdict": f["verdict"], "severity": f["severity"],
        "state": f["state"], "disposition": f["disposition"], "exception_lapsed": f["lapsed"], "overdue": f["overdue"], "owner": f["owner"], "plan": f["plan"], "due_at": f["due_at"],
        "opened_at": f["opened_at"], "closed_at": f["closed_at"], "recurrence": f["recurrence"],
        "exceptions": [{"id": e["id"], "reason": e["reason"], "compensating": e["compensating"], "expires_at": e["expires_at"], "state": e["state"], "requested_by": e["requester"],
                        "decided_by": e["decider"], "decision_note": e["decision_note"], "created_at": e["created_at"], "decided_at": e["decided_at"]} for e in f["exceptions"]],
    }  # fmt: skip


def findings_seen(c, member, at: datetime) -> list[dict]:
    units = store.units_of(c, member.org_id, at)
    seen = store.visible_units(units, member.units)
    return [
        f
        for f in store.findings_of(c, member.org_id, at)
        if (f["unit_id"] in seen if f["unit_id"] else whole(member))
    ]


def reading(work):
    def inside(c):
        c.execute("SET TRANSACTION READ ONLY")
        return work(c)

    return database(inside)


# ---------- overview, matrix, report ----------


@router.get("/overview")
def overview(member: Member, lang: Lang = "uz") -> dict:
    at = now()

    def work(c):
        units, rows = picture(c, member, at)
        findings = findings_seen(c, member, at)
        runs = store.runs_of(c, member.org_id, 1) if whole(member) else []
        return (
            units,
            rows,
            findings,
            runs,
            store.waiting(c, member.org_id) if whole(member) else None,
        )

    units, rows, findings, runs, waiting = reading(work)
    open_ = [f for f in findings if f["state"] != "CLOSED_VERIFIED"]
    places = ([{"id": None, "code": store.ROOT, "name": None, "link": None}] if whole(member) else []) + [{"id": u["id"], "code": u["code"], "name": u["name"], "link": u["link"]} for u in units]  # fmt: skip
    return {
        "generated_at": at, "engine_version": store.ENGINE, "demo": any(r["demo"] for r in rows) or any(u["demo"] for u in units),
        # Counts first; a percentage is None ("N/A") when there is nothing to divide by.
        "score": store.score(rows),
        "units": [{**p, "score": store.score([r for r in rows if r["unit_id"] == p["id"]])} for p in places],
        "domains": by_domain(rows, lang),
        "heat": [{"unit": p["code"], "domain": d, "counts": store.score(mine)["counts"]} for p in places for d in range(1, grc_policy.DOMAINS + 1)
                 if (mine := [r for r in rows if r["unit_id"] == p["id"] and r["control"]["domain"] == d])],
        "links": {state: sum(1 for u in units if u["link"] == state) for state in ("CONNECTED", "STALE", "NOT_CONNECTED", "OFFBOARDED")},
        "findings": {"open": len(open_), "overdue": sum(1 for f in open_ if f["overdue"]), "deviations": sum(1 for f in open_ if f["kind"] == "deviation"),
                     "accepted": sum(1 for f in open_ if f["disposition"] in ("ACCEPTED_UNTIL", "COMPENSATING_CONTROL")), "exception_lapsed": sum(1 for f in open_ if f["lapsed"]),
                     "without_owner": sum(1 for f in open_ if not f["owner"])},
        "waiting": waiting, "last_run": runs[0] if runs else None,
    }  # fmt: skip


@router.get("/controls")
def controls(
    member: Member,
    lang: Lang = "uz",
    unit: Annotated[str | None, Query(pattern=r"^[A-Z0-9][A-Z0-9-]{1,31}$")] = None,
    verdict: Annotated[str | None, Query(pattern=r"^[A-Z_]{4,24}$")] = None,
    domain: Annotated[int | None, Query(ge=1, le=grc_policy.DOMAINS)] = None,
) -> dict:
    at = now()
    _, rows = reading(lambda c: picture(c, member, at))
    rows = [r for r in rows if (unit is None or r["unit_code"] == unit) and (verdict is None or r["verdict"] == verdict) and (domain is None or r["control"]["domain"] == domain)]  # fmt: skip
    return {
        "score": store.score(rows),
        "controls": [row_shown(r, member, lang) for r in rows],
    }


@router.get("/controls/{assignment_id}/{control_id}")
def control_detail(
    assignment_id: UUID, control_id: str, member: Member, lang: Lang = "uz"
) -> dict:
    at = now()

    def work(c):
        _, rows = picture(c, member, at)
        row = next(
            (
                r
                for r in rows
                if r["assignment_id"] == assignment_id
                and r["control"]["id"] == control_id
            ),
            None,
        )
        if not row:
            raise fail(404, "not_found")
        args = (member.org_id, assignment_id, control_id)
        return (
            row,
            c.execute("SELECT verdict, reason, source, checked_at, expires_at FROM grc_results WHERE org_id = %s AND assignment_id = %s AND control = %s ORDER BY id DESC LIMIT 30", args).fetchall(),
            c.execute("SELECT id, statement, evidence_ref, valid_until, state, submitter, reviewer, review_note, created_at, reviewed_at FROM grc_attestations WHERE org_id = %s AND assignment_id = %s AND control = %s ORDER BY created_at DESC LIMIT 20", args).fetchall(),
            c.execute("SELECT id, reason, state, requester, decider, decision_note, created_at, decided_at FROM grc_applicability WHERE org_id = %s AND assignment_id = %s AND control = %s ORDER BY created_at DESC LIMIT 20", args).fetchall(),
            next((f for f in store.findings_of(c, member.org_id, at) if f["assignment_id"] == assignment_id and f["control"] == control_id), None),
        )  # fmt: skip

    row, history, attestations, applicability, finding = reading(work)
    return {
        **row_shown(row, member, lang),
        "history": [{**h, "reason_text": say(f"reason.{h['reason']}", lang)} for h in history],
        "attestations": attestations, "applicability": applicability, "finding": finding_shown(finding, lang) if finding else None,
    }  # fmt: skip


def conclusion(
    units: list[dict],
    rows: list[dict],
    findings: list[dict],
    waiting: dict | None,
    lang: str,
    full: bool,
) -> list[dict]:
    """The head's summary: what was checked, what was proven, what is not known. Sentences from counts, nothing else."""
    total = store.score(rows)
    counts = total["counts"]
    open_ = [f for f in findings if f["state"] != "CLOSED_VERIFIED"]
    line = lambda code, **p: say(f"grc.report.{code}", lang, p)  # noqa: E731
    shown = lambda value: "N/A" if value is None else f"{value}%"  # noqa: E731
    by_link = {
        state: [u["code"] for u in units if u["link"] == state]
        for state in ("CONNECTED", "STALE", "NOT_CONNECTED")
    }
    scope = [
        line(
            "units",
            n=len([u for u in units if u["state"] != "offboarded"]),
            connected=len(by_link["CONNECTED"]),
            stale=len(by_link["STALE"]),
            never=len(by_link["NOT_CONNECTED"]),
        )
    ]
    if by_link["STALE"]:
        scope.append(line("stale_units", codes=", ".join(by_link["STALE"][:12])))
    if by_link["NOT_CONNECTED"]:
        scope.append(
            line("never_units", codes=", ".join(by_link["NOT_CONNECTED"][:12]))
        )
    scope.append(line("instances", a=total["applicable"], na=counts["NOT_APPLICABLE"]))
    verified = [
        line("decisive", f=total["decisive"], a=total["applicable"], coverage=shown(total["coverage"])),
        line("passed", n=counts["PASS"], f=total["decisive"], share=shown(total["pass_of_decisive"])),
        line("failed", n=counts["FAIL"]),
        line("undecided", u=total["undecided"], partial=counts["PARTIAL"], unknown=counts["UNKNOWN"], stale=counts["STALE"], never=counts["NOT_ASSESSED"], error=counts["ERROR"], manual=counts["MANUAL_REVIEW_REQUIRED"]),
    ]  # fmt: skip
    places = sorted({r["unit_code"] for r in rows})
    deviations = [
        line("unit_fail", unit=code, n=n)
        for code in places
        if (
            n := sum(
                1 for r in rows if r["unit_code"] == code and r["verdict"] == "FAIL"
            )
        )
    ]
    owners: dict[str, int] = {}
    for f in open_:
        owners[f["owner"]] = owners.get(f["owner"], 0) + 1
    deviations += [
        line("owner", owner=name, n=n) if name else line("no_owner", n=n)
        for name, n in sorted(owners.items(), key=lambda x: -x[1])[:12]
    ]
    deviations.append(line("overdue", n=sum(1 for f in open_ if f["overdue"])))
    treated = [
        line(
            "accepted",
            n=sum(
                1
                for f in open_
                if f["disposition"] in ("ACCEPTED_UNTIL", "COMPENSATING_CONTROL")
            ),
        ),
        line("lapsed", n=sum(1 for f in open_ if f["lapsed"])),
        line("manual", n=counts["MANUAL_REVIEW_REQUIRED"]),
    ]
    if waiting:
        treated.append(
            line(
                "waiting",
                attestations=waiting["attestations"],
                applicability=waiting["applicability"],
                exceptions=waiting["exceptions"],
            )
        )
    limits = [
        line(
            "wording",
            f=total["decisive"],
            a=total["applicable"],
            fail=counts["FAIL"],
            u=total["undecided"],
        ),
        line("accepted_is_fail"),
        line("not_certificate"),
    ]
    if not full:
        limits.insert(0, line("partial_view"))
    sections = [
        ("scope", scope),
        ("verified", verified),
        ("deviations", deviations),
        ("treatment", treated),
        ("limits", limits),
    ]
    return [
        {"key": name, "title": say(f"grc.section.{name}", lang), "lines": lines}
        for name, lines in sections
    ]


@router.get("/report")
def report(member: Member, lang: Lang = "uz") -> dict:
    at = now()

    def work(c):
        units, rows = picture(c, member, at)
        return (
            units,
            rows,
            findings_seen(c, member, at),
            store.waiting(c, member.org_id) if whole(member) else None,
        )

    units, rows, findings, waiting = reading(work)
    return {"generated_at": at, "mode": "rules", "demo": any(r["demo"] for r in rows), "score": store.score(rows), "sections": conclusion(units, rows, findings, waiting, lang, whole(member))}  # fmt: skip


@router.get("/effectiveness")
def effectiveness(member: Member, lang: Lang = "uz") -> dict:
    at = now()

    def work(c):
        _, rows = picture(c, member, at)
        return (
            rows,
            findings_seen(c, member, at),
            store.runs_of(c, member.org_id, 60) if whole(member) else [],
        )

    rows, findings, runs = reading(work)
    closed = [f for f in findings if f["state"] == "CLOSED_VERIFIED" and f["closed_at"]]
    days = sorted(
        (f["closed_at"] - f["opened_at"]).total_seconds() / 86400 for f in closed
    )
    detection = [
        r
        for r in rows
        if r["control"]["check"]
        in (
            "detection_replays",
            "detection_rules_tested",
            "log_sources",
            "monitoring_coverage",
            "incident_ownership",
        )
    ]
    return {
        "generated_at": at,
        # One point per pass of the engine, oldest first, as it was counted then.
        "trend": [{"at": r["started_at"], "trigger": r["trigger"], "applicable": r["summary"].get("applicable"), "decisive": r["summary"].get("decisive"), "counts": r["summary"].get("counts"),
                   "coverage": r["summary"].get("coverage"), "verified_pass": r["summary"].get("verified_pass")} for r in reversed(runs) if r["finished_at"]],
        "detection": {"score": store.score(detection), "controls": [row_shown(r, member, lang) for r in detection]},
        "corrective": {"open": sum(1 for f in findings if f["state"] != "CLOSED_VERIFIED"), "closed_verified": len(closed), "overdue": sum(1 for f in findings if f["overdue"]),
                       "recurrences": sum(f["recurrence"] for f in findings), "median_days_to_close": round(days[len(days) // 2], 1) if days else None},
    }  # fmt: skip


# ---------- attached SOCs ----------


class UnitInput(Strict):
    kind: Literal["soc", "site", "zone"]
    code: Annotated[str, Field(pattern=r"^[A-Z0-9][A-Z0-9-]{1,31}$")]
    name: Text(120, 2)
    parent_id: UUID | None = None
    owner: Text(120) = ""
    lead: Text(120) = ""
    contact: Text(200) = ""
    authorization_ref: Text(200) = ""
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    classification: Literal["public", "internal", "confidential", "restricted"] = (
        "internal"
    )
    mode: Literal["local", "remote"] = "local"
    org_unit_id: UUID | None = None
    freshness_minutes: Annotated[int, Field(ge=5, le=43200)] = 1440
    demo: bool = False


def unit_row(c, org_id, unit_id, lock: bool = False) -> dict:
    row = c.execute(
        f"SELECT * FROM grc_units WHERE org_id = %s AND id = %s{' FOR UPDATE' if lock else ''}",
        (org_id, unit_id),
    ).fetchone()
    if not row:
        raise fail(404, "not_found")
    return row


def place(c, org_id, payload: UnitInput, self_id=None) -> None:
    """A SOC stands alone, a site under a SOC, a zone under a site; a remote unit has no local devices."""
    wanted = PARENT[payload.kind]
    if (payload.parent_id is None) != (wanted is None):
        raise fail(422, "bad_parent")
    if payload.parent_id:
        if payload.parent_id == self_id:
            raise fail(422, "bad_parent")
        parent = c.execute(
            "SELECT kind, state FROM grc_units WHERE org_id = %s AND id = %s",
            (org_id, payload.parent_id),
        ).fetchone()
        if not parent or parent["kind"] != wanted or parent["state"] == "offboarded":
            raise fail(422, "bad_parent")
    if payload.org_unit_id:
        if payload.mode == "remote":
            raise fail(422, "remote_has_no_local_scope")
        if not c.execute(
            "SELECT 1 FROM org_units WHERE org_id = %s AND id = %s",
            (org_id, payload.org_unit_id),
        ).fetchone():
            raise fail(422, "org_unit_not_found")


@router.get("/units")
def units(member: Member) -> dict:
    at = now()
    found, _ = reading(lambda c: picture(c, member, at))
    return {"units": [unit_shown(u) for u in found], "scoped": not whole(member)}


@router.post("/units", status_code=201)
def add_unit(payload: UnitInput, member: Member) -> dict:
    only_whole(member)
    new = uuid4()

    def work(c):
        place(c, member.org_id, payload)
        if c.execute(
            "SELECT 1 FROM grc_units WHERE org_id = %s AND code = %s",
            (member.org_id, payload.code),
        ).fetchone():
            raise fail(409, "code_taken")
        c.execute(
            """INSERT INTO grc_units (org_id, id, parent_id, kind, code, name, owner, lead, contact, authorization_ref, criticality, classification, mode, org_unit_id, freshness_minutes, demo, created_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (member.org_id, new, payload.parent_id, payload.kind, payload.code, payload.name, payload.owner, payload.lead, payload.contact, payload.authorization_ref, payload.criticality,
             payload.classification, payload.mode, payload.org_unit_id, payload.freshness_minutes, payload.demo, member.actor_id),
        )  # fmt: skip
        audit(
            c,
            member.org_id,
            member.username,
            "grc.unit.create",
            unit=payload.code,
            kind=payload.kind,
        )

    database(work)
    log(
        member,
        "security",
        "grc.unit",
        f"Unit registered: {payload.code}",
        level="security",
        unit=payload.code,
    )
    return {"id": new, "state": "onboarding"}


@router.put("/units/{unit_id}", status_code=204)
def change_unit(unit_id: UUID, payload: UnitInput, member: Member) -> Response:
    only_whole(member)

    def work(c):
        row = unit_row(c, member.org_id, unit_id, lock=True)
        if row["state"] == "offboarded":
            raise fail(409, "offboarded")
        # What a unit is does not change once it exists: a different unit is a new registration.
        if (payload.kind, payload.code, payload.mode) != (
            row["kind"],
            row["code"],
            row["mode"],
        ) or payload.parent_id != row["parent_id"]:
            raise fail(409, "identity_is_fixed")
        place(c, member.org_id, payload, unit_id)
        c.execute(
            """UPDATE grc_units SET name = %s, owner = %s, lead = %s, contact = %s, authorization_ref = %s, criticality = %s, classification = %s, org_unit_id = %s,
                                    freshness_minutes = %s, demo = %s, updated_at = now() WHERE org_id = %s AND id = %s""",
            (payload.name, payload.owner, payload.lead, payload.contact, payload.authorization_ref, payload.criticality, payload.classification, payload.org_unit_id,
             payload.freshness_minutes, payload.demo, member.org_id, unit_id),
        )  # fmt: skip
        audit(c, member.org_id, member.username, "grc.unit.change", unit=row["code"])

    database(work)
    return Response(status_code=204)


class UnitState(Strict):
    state: Literal["active", "suspended", "offboarded"]
    reason: Text(300, 3)


@router.post("/units/{unit_id}/state")
def move_unit(unit_id: UUID, payload: UnitState, member: Member) -> dict:
    only_whole(member)
    at = now()

    def work(c):
        row = unit_row(c, member.org_id, unit_id, lock=True)
        if not grc_policy.may_move(grc_policy.UNIT_MOVES, row["state"], payload.state):
            raise fail(409, "bad_transition")
        if payload.state == "active":
            mine = next(
                u for u in store.units_of(c, member.org_id, at) if u["id"] == unit_id
            )
            gaps = mine["gaps"] + (
                ["exchange_key_missing"]
                if row["mode"] == "remote" and not mine["has_key"]
                else []
            )
            if gaps:
                raise fail(409, "onboarding_incomplete", gaps=gaps)
        if payload.state == "offboarded":
            # Its profiles stop applying and its key stops working; what was recorded stays as history.
            c.execute(
                "UPDATE grc_assignments SET active = false WHERE org_id = %s AND unit_id = %s",
                (member.org_id, unit_id),
            )
            c.execute(
                "UPDATE grc_units SET exchange_key = NULL WHERE org_id = %s AND id = %s",
                (member.org_id, unit_id),
            )
        c.execute(
            "UPDATE grc_units SET state = %s, updated_at = now() WHERE org_id = %s AND id = %s",
            (payload.state, member.org_id, unit_id),
        )
        audit(
            c,
            member.org_id,
            member.username,
            "grc.unit.state",
            unit=row["code"],
            state=payload.state,
        )
        return row

    row = database(work)
    log(
        member,
        "security",
        "grc.unit",
        f"Unit {row['code']}: {payload.state}",
        level="security",
        unit=row["code"],
        state=payload.state,
    )
    return {"state": payload.state}


class ExchangeKey(Strict):
    key: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None


def context(org_id, unit_id) -> str:
    return f"grc:{org_id}:{unit_id}"


@router.post("/units/{unit_id}/exchange-key")
def exchange_key(unit_id: UUID, payload: ExchangeKey, member: Member) -> dict:
    """The key a unit's summaries are signed with. A new one is shown once, here, to be carried to the other side."""
    only_whole(member)
    value = payload.key or secrets.token_hex(32)

    def work(c):
        row = unit_row(c, member.org_id, unit_id, lock=True)
        if row["state"] == "offboarded":
            raise fail(409, "offboarded")
        try:
            sealed = vault.seal(value, context(member.org_id, unit_id))
        except vault.VaultError as error:
            raise fail(409, error.code) from error
        c.execute(
            "UPDATE grc_units SET exchange_key = %s, updated_at = now() WHERE org_id = %s AND id = %s",
            (sealed, member.org_id, unit_id),
        )
        audit(c, member.org_id, member.username, "grc.unit.key", unit=row["code"])
        return row

    row = database(work)
    log(
        member,
        "security",
        "grc.unit",
        f"Exchange key set: {row['code']}",
        level="security",
        unit=row["code"],
    )
    return {"key": None if payload.key else value}


def unit_key(row: dict, org_id) -> bytes:
    if not row["exchange_key"]:
        raise fail(409, "exchange_key_missing")
    try:
        return bytes.fromhex(
            vault.unseal(bytes(row["exchange_key"]), context(org_id, row["id"]))
        )
    except vault.VaultError as error:
        raise fail(409, error.code) from error


# ---------- profiles ----------


@router.get("/checks")
def checks(member: Member, lang: Lang = "uz") -> dict:
    return {"checks": [{"key": name, "name": say(f"check.{name}", lang), "levels": list(spec["levels"]), "params": [{"name": p, "default": d, "min": lo, "max": hi} for p, (d, lo, hi) in spec["params"].items()]}
                       for name, spec in grc_checks.CHECKS.items()],
            "domains": [{"domain": d, "name": say(f"domain.{d}", lang)} for d in range(1, grc_policy.DOMAINS + 1)]}  # fmt: skip


PROFILE = "id, key, version, title, framework, state, digest, seal, demo, created_by, reviewed_by, approved_by, created_at, reviewed_at, approved_at"


def profile_shown(p: dict, controls_: list[dict]) -> dict:
    return {
        "id": p["id"], "key": p["key"], "version": p["version"], "title": p["title"], "framework": p["framework"], "state": p["state"], "digest": p["digest"], "demo": p["demo"],
        "created_at": p["created_at"], "reviewed_at": p["reviewed_at"], "approved_at": p["approved_at"], "controls": len(controls_),
        "automated": sum(1 for x in controls_ if x["method"] != "MANUAL"), "manual": sum(1 for x in controls_ if x["method"] == "MANUAL"),
        "domains": len({x["domain"] for x in controls_}),
    }  # fmt: skip


def assigned_here(c, member) -> dict | None:
    """For a person limited to parts of the organization: the profiles in force on their units, and how many times.
    None for a person who answers for all of it. Drafts and other units' profiles are not theirs to read."""
    if whole(member):
        return None
    seen = store.visible_units(store.units_of(c, member.org_id, now()), member.units)
    found: dict = {}
    for a in c.execute(store.ASSIGNMENTS, (member.org_id,)).fetchall():
        if a["unit_id"] in seen:
            found[a["profile_id"]] = found.get(a["profile_id"], 0) + 1
    return found


@router.get("/profiles")
def profiles(member: Member) -> dict:
    def work(c):
        return c.execute(f"SELECT {PROFILE}, controls, (SELECT count(*) FROM grc_assignments a WHERE a.org_id = p.org_id AND a.profile_id = p.id AND a.active) AS assigned FROM grc_profiles p WHERE org_id = %s ORDER BY key, version DESC", (member.org_id,)).fetchall(), assigned_here(c, member)  # fmt: skip

    rows, here = reading(work)
    return {
        "profiles": [
            {
                **profile_shown(p, p["controls"]),
                "assigned": p["assigned"] if here is None else here[p["id"]],
            }
            for p in rows
            if here is None or p["id"] in here
        ],
        "domains_total": grc_policy.DOMAINS,
    }


@router.get("/profiles/{profile_id}")
def profile(profile_id: UUID, member: Member, lang: Lang = "uz") -> dict:
    def work(c):
        p = c.execute(
            f"SELECT {PROFILE}, controls FROM grc_profiles p WHERE org_id = %s AND id = %s",
            (member.org_id, profile_id),
        ).fetchone()
        here = assigned_here(c, member)
        if not p or (here is not None and p["id"] not in here):
            raise fail(404, "not_found")
        before = c.execute(
            "SELECT controls FROM grc_profiles WHERE org_id = %s AND key = %s AND version < %s ORDER BY version DESC LIMIT 1",
            (member.org_id, p["key"], p["version"]),
        ).fetchone()
        names = {
            r["id"]: r["username"]
            for r in c.execute(
                "SELECT id, username FROM local_accounts WHERE id = ANY(%s)",
                (
                    [
                        x
                        for x in (p["created_by"], p["reviewed_by"], p["approved_by"])
                        if x and here is None
                    ],
                ),
            )
        }
        return p, before, names

    p, before, names = reading(work)
    try:
        intact = (
            None
            if p["seal"] is None
            else grc_policy.sealed(key(), p["controls"], p["digest"], p["seal"])
        )
    except Exception:  # noqa: BLE001 - without the key the seal cannot be checked, which is said, not hidden
        intact = None
    return {
        **profile_shown(p, p["controls"]),
        "created_by": names.get(p["created_by"]), "reviewed_by": names.get(p["reviewed_by"]), "approved_by": names.get(p["approved_by"]),
        # True only when the content is exactly what was approved. None: never approved, or it cannot be checked here.
        "seal_intact": intact,
        "changes": grc_policy.diff(before["controls"], p["controls"]) if before else None,
        "items": [control_shown(x, lang) for x in p["controls"]],
    }  # fmt: skip


class ProfileInput(Strict):
    key: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{1,39}$")]
    title: Text(160, 2)
    framework: Text(300) = ""
    controls: list[dict] = Field(min_length=1, max_length=400)


def new_profile(member, key_: str, title: str, framework: str, raw, demo: bool) -> dict:
    try:
        cleaned = grc_policy.clean_controls(raw, catalogue())
    except Refused as error:
        raise fail(422, error.code) from error
    new = uuid4()

    def work(c):
        c.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            (f"grc-profile:{member.org_id}:{key_}",),
        )
        version = c.execute(
            "SELECT COALESCE(max(version), 0) + 1 AS v FROM grc_profiles WHERE org_id = %s AND key = %s",
            (member.org_id, key_),
        ).fetchone()["v"]
        c.execute("INSERT INTO grc_profiles (org_id, id, key, version, title, framework, controls, digest, demo, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                  (member.org_id, new, key_, version, title, framework, Jsonb(cleaned), grc_policy.digest(cleaned), demo, member.actor_id))  # fmt: skip
        audit(
            c,
            member.org_id,
            member.username,
            "grc.profile.create",
            profile=key_,
            version=version,
        )
        return version

    version = database(work)
    log(
        member,
        "security",
        "grc.profile",
        f"Control profile drafted: {key_} v{version}",
        level="security",
        profile=key_,
        version=version,
    )
    return {
        "id": new,
        "key": key_,
        "version": version,
        "state": "draft",
        "controls": len(cleaned),
    }


@router.post("/profiles", status_code=201)
def add_profile(payload: ProfileInput, member: Member) -> dict:
    only_whole(member)
    return new_profile(
        member, payload.key, payload.title, payload.framework, payload.controls, False
    )


@router.post("/profiles/sample", status_code=201)
def add_sample(member: Member) -> dict:
    """The demonstration baseline shipped with Nazar, as a draft marked DEMO. It still has to be reviewed and approved."""
    only_whole(member)
    doc = sample()
    return new_profile(
        member, doc["key"], doc["title"], doc["framework"], doc["controls"], True
    )


class Note(Strict):
    note: Text(500, 3)


def profile_row(c, org_id, profile_id) -> dict:
    row = c.execute(
        "SELECT * FROM grc_profiles WHERE org_id = %s AND id = %s FOR UPDATE",
        (org_id, profile_id),
    ).fetchone()
    if not row:
        raise fail(404, "not_found")
    return row


@router.post("/profiles/{profile_id}/review")
def review_profile(profile_id: UUID, payload: Note, member: Member) -> dict:
    only_whole(member)

    def work(c):
        row = profile_row(c, member.org_id, profile_id)
        if row["state"] != "draft":
            raise fail(409, "bad_transition")
        author(row["created_by"], member)
        c.execute(
            "UPDATE grc_profiles SET state = 'reviewed', reviewed_by = %s, reviewed_at = now(), updated_at = now() WHERE org_id = %s AND id = %s",
            (member.actor_id, member.org_id, profile_id),
        )
        audit(
            c,
            member.org_id,
            member.username,
            "grc.profile.review",
            profile=row["key"],
            version=row["version"],
        )
        return row

    row = database(work)
    log(
        member,
        "security",
        "grc.profile",
        f"Control profile reviewed: {row['key']} v{row['version']}",
        level="security",
        profile=row["key"],
    )
    return {"state": "reviewed"}


@router.post("/profiles/{profile_id}/approve")
def approve_profile(profile_id: UUID, payload: Note, member: Member) -> dict:
    only_whole(member)
    secret = key()

    def work(c):
        row = profile_row(c, member.org_id, profile_id)
        if row["state"] != "reviewed":
            raise fail(409, "bad_transition")
        author(row["created_by"], member)
        # The mark goes on what is stored now; if that is not what the digest says, somebody changed it on the way.
        if grc_policy.digest(row["controls"]) != row["digest"]:
            raise fail(409, "digest_mismatch")
        c.execute("UPDATE grc_profiles SET state = 'approved', approved_by = %s, approved_at = now(), seal = %s, updated_at = now() WHERE org_id = %s AND id = %s",
                  (member.actor_id, grc_policy.seal(secret, row["digest"]), member.org_id, profile_id))  # fmt: skip
        audit(
            c,
            member.org_id,
            member.username,
            "grc.profile.approve",
            profile=row["key"],
            version=row["version"],
            digest=row["digest"][:16],
        )
        return row

    row = database(work)
    log(
        member,
        "security",
        "grc.profile",
        f"Control profile approved: {row['key']} v{row['version']}",
        level="security",
        profile=row["key"],
    )
    return {"state": "approved"}


class ProfileState(Strict):
    state: Literal["draft", "active", "suspended", "retired"]


@router.post("/profiles/{profile_id}/state")
def move_profile(profile_id: UUID, payload: ProfileState, member: Member) -> dict:
    only_whole(member)
    secret = key() if payload.state == "active" else None

    def work(c):
        row = profile_row(c, member.org_id, profile_id)
        if not grc_policy.may_move(
            grc_policy.PROFILE_MOVES, row["state"], payload.state
        ):
            raise fail(409, "bad_transition")
        if payload.state == "active" and not grc_policy.sealed(
            secret, row["controls"], row["digest"], row["seal"]
        ):
            raise fail(409, "seal_invalid")
        c.execute(
            "UPDATE grc_profiles SET state = %s, updated_at = now() WHERE org_id = %s AND id = %s",
            (payload.state, member.org_id, profile_id),
        )
        audit(
            c,
            member.org_id,
            member.username,
            "grc.profile.state",
            profile=row["key"],
            version=row["version"],
            state=payload.state,
        )
        return row

    row = database(work)
    log(
        member,
        "security",
        "grc.profile",
        f"Control profile {row['key']} v{row['version']}: {payload.state}",
        level="security",
        profile=row["key"],
        state=payload.state,
    )
    return {"state": payload.state}


# ---------- assignments ----------


@router.get("/assignments")
def assignments(member: Member) -> dict:
    at = now()

    def work(c):
        units_ = store.units_of(c, member.org_id, at)
        return store.visible_units(units_, member.units), c.execute(
            store.ASSIGNMENTS, (member.org_id,)
        ).fetchall()

    seen, rows = reading(work)
    return {"assignments": [{"id": a["id"], "unit": {"id": a["unit_id"], "code": a["unit_code"] or store.ROOT, "name": a["unit_name"]}, "profile": {"id": a["profile_id"], "key": a["key"], "version": a["version"], "title": a["title"], "state": a["profile_state"]},
                             "in_scope": store.in_scope(a), "remote": a["unit_mode"] == "remote", "controls": len(store.instances(a["controls"], a["unit_id"] is None)), "created_at": a["created_at"]}
                            for a in rows if (a["unit_id"] in seen if a["unit_id"] else whole(member))]}  # fmt: skip


class Assignment(Strict):
    profile_id: UUID
    unit_id: UUID | None = None


@router.post("/assignments", status_code=201)
def assign(payload: Assignment, member: Member) -> dict:
    only_whole(member)
    new = uuid4()

    def work(c):
        p = c.execute(
            "SELECT key, version, state FROM grc_profiles WHERE org_id = %s AND id = %s",
            (member.org_id, payload.profile_id),
        ).fetchone()
        if not p:
            raise fail(404, "not_found")
        if p["state"] not in grc_policy.ASSIGNABLE:
            raise fail(409, "profile_not_approved")
        code = store.ROOT
        if payload.unit_id:
            unit = unit_row(c, member.org_id, payload.unit_id)
            if unit["state"] == "offboarded":
                raise fail(409, "offboarded")
            code = unit["code"]
        made = c.execute(
            """INSERT INTO grc_assignments (org_id, id, profile_id, unit_id, created_by) VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (org_id, profile_id, COALESCE(unit_id, '00000000-0000-0000-0000-000000000000'::uuid)) DO UPDATE SET active = true RETURNING id""",
            (member.org_id, new, payload.profile_id, payload.unit_id, member.actor_id),
        ).fetchone()
        audit(
            c,
            member.org_id,
            member.username,
            "grc.assign",
            profile=p["key"],
            version=p["version"],
            unit=code,
        )
        return made["id"]

    return {"id": database(work)}


@router.post("/assignments/{assignment_id}/withdraw", status_code=204)
def withdraw(assignment_id: UUID, member: Member) -> Response:
    only_whole(member)

    def work(c):
        if not c.execute(
            "UPDATE grc_assignments SET active = false WHERE org_id = %s AND id = %s AND active RETURNING id",
            (member.org_id, assignment_id),
        ).fetchone():
            raise fail(404, "not_found")
        audit(
            c,
            member.org_id,
            member.username,
            "grc.unassign",
            assignment=str(assignment_id),
        )

    database(work)
    return Response(status_code=204)


# ---------- assessments ----------


@router.get("/assessments")
def runs(member: Member) -> dict:
    only_whole(member)
    return {"runs": reading(lambda c: store.runs_of(c, member.org_id))}


@router.post("/assessments")
def run_assessment(member: Member) -> dict:
    only_whole(member)
    done = assess(member.org_id, "manual", member.username)
    if done is None:
        raise fail(409, "stopped")
    log(
        member,
        "security",
        "grc.assess",
        f"Controls assessed: {done['instances']}",
        instances=done["instances"],
    )
    return done


def again(member) -> None:
    """A decision changes what a control stands on, so the controls are judged again at once."""
    try:
        assess(member.org_id, "manual", member.username)
    except Exception as error:  # noqa: BLE001 - the decision is saved; the next scheduled pass will pick it up
        logger.error("Reassessment after a decision failed: %s", type(error).__name__)


def instance(c, org_id, assignment_id, control_id: str) -> tuple[dict, dict]:
    """(assignment, control) of an instance that exists, or 404."""
    a = c.execute("SELECT a.id, a.unit_id, a.active, p.controls, u.code AS unit_code FROM grc_assignments a JOIN grc_profiles p ON p.org_id = a.org_id AND p.id = a.profile_id LEFT JOIN grc_units u ON u.org_id = a.org_id AND u.id = a.unit_id WHERE a.org_id = %s AND a.id = %s", (org_id, assignment_id)).fetchone()  # fmt: skip
    item = (
        next(
            (
                x
                for x in store.instances(a["controls"], a["unit_id"] is None)
                if x["id"] == control_id
            ),
            None,
        )
        if a and a["active"]
        else None
    )
    if not item:
        raise fail(404, "not_found")
    return a, item


# ---------- manual attestations ----------


class Attestation(Strict):
    assignment_id: UUID
    control: ControlId
    statement: Text(2000, 10)
    evidence_ref: Text(300, 3)
    valid_days: Annotated[int, Field(ge=1, le=730)]


@router.post("/attestations", status_code=201)
def attest(payload: Attestation, member: Member) -> dict:
    only_whole(member)
    new = uuid4()

    def work(c):
        a, item = instance(c, member.org_id, payload.assignment_id, payload.control)
        if item["method"] == "AUTOMATED":
            raise fail(422, "not_manual")
        c.execute("INSERT INTO grc_attestations (org_id, id, assignment_id, control, statement, evidence_ref, valid_until, submitted_by, submitter) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                  (member.org_id, new, payload.assignment_id, payload.control, payload.statement, payload.evidence_ref, now() + timedelta(days=payload.valid_days), member.actor_id, member.username[:120]))  # fmt: skip
        audit(
            c,
            member.org_id,
            member.username,
            "grc.attest.submit",
            control=payload.control,
            unit=a["unit_code"] or store.ROOT,
        )

    database(work)
    # Submitted is not verified: the control stays MANUAL_REVIEW_REQUIRED until another person looks.
    return {"id": new, "state": "submitted"}


@router.get("/attestations")
def attestations(
    member: Member,
    state: Annotated[
        Literal["submitted", "verified", "rejected"] | None, Query()
    ] = None,
) -> dict:
    only_whole(member)
    rows = reading(lambda c: c.execute(
        """SELECT t.submitted_by, t.id, t.assignment_id, t.control, t.statement, t.evidence_ref, t.valid_until, t.state, t.submitter, t.reviewer, t.review_note, t.created_at, t.reviewed_at,
                  COALESCE(u.code, %s) AS unit FROM grc_attestations t JOIN grc_assignments a ON a.org_id = t.org_id AND a.id = t.assignment_id
             LEFT JOIN grc_units u ON u.org_id = a.org_id AND u.id = a.unit_id WHERE t.org_id = %s AND (%s::text IS NULL OR t.state = %s) ORDER BY t.created_at DESC LIMIT 300""",
        (store.ROOT, member.org_id, state, state)).fetchall())  # fmt: skip
    # `own`: the reader submitted it, so the reader is not the one who may verify it.
    return {
        "attestations": [
            {
                **{k: v for k, v in r.items() if k != "submitted_by"},
                "own": r["submitted_by"] == member.actor_id,
            }
            for r in rows
        ]
    }


class Verdict(Strict):
    approve: bool
    note: Text(500, 3)


def author(asked_by, member) -> None:
    """A second person decides. When the one who asked is no longer on record, nobody can be shown to be second."""
    if asked_by is None:
        raise fail(409, "requester_gone")
    if asked_by == member.actor_id:
        raise fail(403, "own_request")


def decide(c, member, table: str, row_id, by: str) -> dict:
    """The common rule of every second-person decision: once, and never by the one who asked."""
    row = c.execute(
        f"SELECT * FROM {table} WHERE org_id = %s AND id = %s FOR UPDATE",
        (member.org_id, row_id),
    ).fetchone()
    if not row:
        raise fail(404, "not_found")
    if row["state"] not in ("submitted", "requested"):
        raise fail(409, "already_decided")
    author(row[by], member)
    return row


@router.post("/attestations/{attestation_id}/review")
def review_attestation(attestation_id: UUID, payload: Verdict, member: Member) -> dict:
    only_whole(member)
    state = "verified" if payload.approve else "rejected"

    def work(c):
        row = decide(c, member, "grc_attestations", attestation_id, "submitted_by")
        if payload.approve and row["valid_until"] <= now():
            raise fail(409, "expired")
        c.execute("UPDATE grc_attestations SET state = %s, reviewed_by = %s, reviewer = %s, review_note = %s, reviewed_at = now() WHERE org_id = %s AND id = %s",
                  (state, member.actor_id, member.username[:120], payload.note, member.org_id, attestation_id))  # fmt: skip
        audit(
            c,
            member.org_id,
            member.username,
            "grc.attest.review",
            control=row["control"],
            state=state,
        )

    database(work)
    again(member)
    return {"state": state}


# ---------- not applicable ----------


class NotApplicable(Strict):
    assignment_id: UUID
    control: ControlId
    reason: Text(1000, 10)


@router.post("/applicability", status_code=201)
def not_applicable(payload: NotApplicable, member: Member) -> dict:
    only_whole(member)
    new = uuid4()

    def work(c):
        a, _ = instance(c, member.org_id, payload.assignment_id, payload.control)
        if c.execute(
            "SELECT 1 FROM grc_applicability WHERE org_id = %s AND assignment_id = %s AND control = %s AND state IN ('requested', 'approved')",
            (member.org_id, payload.assignment_id, payload.control),
        ).fetchone():
            raise fail(409, "already_requested")
        c.execute("INSERT INTO grc_applicability (org_id, id, assignment_id, control, reason, requested_by, requester) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                  (member.org_id, new, payload.assignment_id, payload.control, payload.reason, member.actor_id, member.username[:120]))  # fmt: skip
        audit(
            c,
            member.org_id,
            member.username,
            "grc.na.request",
            control=payload.control,
            unit=a["unit_code"] or store.ROOT,
        )

    database(work)
    return {"id": new, "state": "requested"}


@router.post("/applicability/{request_id}/decision")
def decide_applicability(request_id: UUID, payload: Verdict, member: Member) -> dict:
    only_whole(member)
    state = "approved" if payload.approve else "rejected"

    def work(c):
        row = decide(c, member, "grc_applicability", request_id, "requested_by")
        c.execute("UPDATE grc_applicability SET state = %s, decided_by = %s, decider = %s, decision_note = %s, decided_at = now() WHERE org_id = %s AND id = %s",
                  (state, member.actor_id, member.username[:120], payload.note, member.org_id, request_id))  # fmt: skip
        audit(
            c,
            member.org_id,
            member.username,
            "grc.na.decide",
            control=row["control"],
            state=state,
        )

    database(work)
    again(member)
    return {"state": state}


@router.post("/applicability/{request_id}/withdraw", status_code=204)
def withdraw_applicability(request_id: UUID, member: Member) -> Response:
    """The control applies again: at the next pass it is judged like any other."""
    only_whole(member)

    def work(c):
        row = c.execute(
            "UPDATE grc_applicability SET state = 'withdrawn', decided_at = now() WHERE org_id = %s AND id = %s AND state IN ('requested', 'approved') RETURNING control",
            (member.org_id, request_id),
        ).fetchone()
        if not row:
            raise fail(404, "not_found")
        audit(
            c,
            member.org_id,
            member.username,
            "grc.na.decide",
            control=row["control"],
            state="withdrawn",
        )

    database(work)
    again(member)
    return Response(status_code=204)


# ---------- corrective actions and exceptions ----------


@router.get("/findings")
def findings(
    member: Member,
    lang: Lang = "uz",
    state: Annotated[Literal["open", "closed"] | None, Query()] = None,
) -> dict:
    at = now()
    found = reading(lambda c: findings_seen(c, member, at))
    found = [
        f
        for f in found
        if state is None or (f["state"] == "CLOSED_VERIFIED") == (state == "closed")
    ]
    return {
        "findings": [finding_shown(f, lang) for f in found],
        "sla_days": grc_policy.SLA_DAYS,
    }


class FindingInput(Strict):
    # A field left out stays as it was.
    owner: Text(120) | None = None
    plan: Text(2000) | None = None
    # Closing is not on this list: only a fresh PASS of the control closes its corrective action.
    state: Literal["OPEN", "IN_PROGRESS", "READY_FOR_RETEST"] | None = None


@router.put("/findings/{finding_id}", status_code=204)
def change_finding(finding_id: UUID, payload: FindingInput, member: Member) -> Response:
    only_whole(member)

    def work(c):
        row = c.execute(
            "SELECT * FROM grc_findings WHERE org_id = %s AND id = %s FOR UPDATE",
            (member.org_id, finding_id),
        ).fetchone()
        if not row:
            raise fail(404, "not_found")
        if row["state"] == "CLOSED_VERIFIED":
            raise fail(409, "finding_closed")
        state = payload.state or row["state"]
        if state != row["state"] and not grc_policy.may_move(
            grc_policy.FINDING_MOVES, row["state"], state
        ):
            raise fail(409, "bad_transition")
        c.execute(
            "UPDATE grc_findings SET owner = %s, plan = %s, state = %s, updated_at = now() WHERE org_id = %s AND id = %s",
            (
                row["owner"] if payload.owner is None else payload.owner,
                row["plan"] if payload.plan is None else payload.plan,
                state,
                member.org_id,
                finding_id,
            ),
        )
        audit(
            c,
            member.org_id,
            member.username,
            "grc.finding.update",
            control=row["control"],
            state=state,
        )

    database(work)
    return Response(status_code=204)


class ExceptionInput(Strict):
    reason: Text(1000, 10)
    compensating: Text(1000) = ""
    expires_at: datetime


@router.post("/findings/{finding_id}/exceptions", status_code=201)
def request_exception(
    finding_id: UUID, payload: ExceptionInput, member: Member
) -> dict:
    only_whole(member)
    new = uuid4()
    if payload.expires_at.tzinfo is None:
        raise fail(422, "bad_expiry")

    def work(c):
        row = c.execute(
            "SELECT * FROM grc_findings WHERE org_id = %s AND id = %s FOR UPDATE",
            (member.org_id, finding_id),
        ).fetchone()
        if not row:
            raise fail(404, "not_found")
        try:
            grc_policy.exception_request(row, payload.expires_at, now())
        except Refused as error:
            raise fail(
                422 if error.code == "bad_expiry" else 409, error.code
            ) from error
        if c.execute(
            "SELECT 1 FROM grc_exceptions WHERE org_id = %s AND finding_id = %s AND state = 'requested'",
            (member.org_id, finding_id),
        ).fetchone():
            raise fail(409, "already_requested")
        c.execute("INSERT INTO grc_exceptions (org_id, id, finding_id, reason, compensating, expires_at, requested_by, requester) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                  (member.org_id, new, finding_id, payload.reason, payload.compensating, payload.expires_at, member.actor_id, member.username[:120]))  # fmt: skip
        audit(
            c,
            member.org_id,
            member.username,
            "grc.exception.request",
            control=row["control"],
            until=payload.expires_at.isoformat(),
        )

    database(work)
    return {"id": new, "state": "requested"}


@router.post("/exceptions/{exception_id}/decision")
def decide_exception(exception_id: UUID, payload: Verdict, member: Member) -> dict:
    only_whole(member)
    state = "approved" if payload.approve else "rejected"

    def work(c):
        row = c.execute(
            "SELECT * FROM grc_exceptions WHERE org_id = %s AND id = %s FOR UPDATE",
            (member.org_id, exception_id),
        ).fetchone()
        if not row:
            raise fail(404, "not_found")
        try:
            if payload.approve:
                grc_policy.exception_decision(row, member.actor_id, now())
            elif row["state"] != "requested":
                raise Refused("already_decided")
            elif row["requested_by"] == member.actor_id:
                raise Refused("own_request")
        except Refused as error:
            raise refuse(error) from error
        c.execute("UPDATE grc_exceptions SET state = %s, decided_by = %s, decider = %s, decision_note = %s, decided_at = now() WHERE org_id = %s AND id = %s",
                  (state, member.actor_id, member.username[:120], payload.note, member.org_id, exception_id))  # fmt: skip
        # The verdict of the control is untouched: an accepted risk is still a FAIL.
        audit(
            c,
            member.org_id,
            member.username,
            "grc.exception.decide",
            state=state,
            until=row["expires_at"].isoformat(),
        )

    database(work)
    log(
        member,
        "security",
        "grc.exception",
        f"Exception {state}",
        level="security",
        state=state,
    )
    return {"state": state}


@router.post("/exceptions/{exception_id}/revoke", status_code=204)
def revoke_exception(exception_id: UUID, payload: Note, member: Member) -> Response:
    only_whole(member)

    def work(c):
        row = c.execute(
            "UPDATE grc_exceptions SET state = 'revoked', decision_note = %s, decided_at = now() WHERE org_id = %s AND id = %s AND state = 'approved' RETURNING expires_at",
            (payload.note, member.org_id, exception_id),
        ).fetchone()
        if not row:
            raise fail(404, "not_found")
        audit(
            c,
            member.org_id,
            member.username,
            "grc.exception.decide",
            state="revoked",
            until=row["expires_at"].isoformat(),
        )

    database(work)
    return Response(status_code=204)


# ---------- exports ----------


@router.get("/export/assessment-results")
def export_results(member: Member, lang: Lang = "en") -> dict:
    """The same picture the pages show, in a shape close to OSCAL assessment results. Not validated against the OSCAL
    schema and not a certificate: it says what was checked, how, when, and what is not known."""
    only_whole(member)
    at = now()

    def work(c):
        units_, rows = picture(c, member, at)
        return units_, rows, findings_seen(c, member, at)

    units_, rows, found = reading(work)
    log(
        member,
        "security",
        "grc.export",
        "Assessment results exported",
        level="security",
        instances=len(rows),
    )
    return {
        "format": "nazar-oscal-like/1",
        "limitations": [say("grc.report.not_certificate", lang), say("grc.report.accepted_is_fail", lang), "Shaped after OSCAL assessment-results; not validated against the OSCAL schema."],
        "assessment-results": {
            "uuid": str(uuid4()),
            "metadata": {"title": "Nazar continuous control assessment", "last-modified": at.isoformat(), "version": store.ENGINE, "oscal-version": "not-validated"},
            "results": [{
                "title": "Current standing of every control instance in scope", "start": min((r["result"]["checked_at"] for r in rows if r["result"]), default=at).isoformat(), "end": at.isoformat(),
                "score": store.score(rows),
                "subjects": [{"code": u["code"], "kind": u["kind"], "state": u["state"], "link": u["link"], "last-verified": u["newest"].isoformat() if u["newest"] else None} for u in units_],
                "observations": [{
                    "subject": r["unit_code"], "profile": f"{r['profile_key']}@{r['profile_version']}", "control-id": r["control"]["id"], "title": r["control"]["title"].get(lang) or r["control"]["title"]["en"],
                    "method": r["control"]["method"], "check": r["control"]["check"], "status": r["verdict"], "reason": r["result"]["reason"] if r["result"] else "never_assessed",
                    "collected": r["result"]["checked_at"].isoformat() if r["result"] else None, "expires": r["result"]["expires_at"].isoformat() if r["result"] else None,
                    "population": r["result"]["population"] if r["result"] else None, "sample": r["result"]["sample"] if r["result"] else None,
                    "evidence": [{"kind": e["kind"], "id": e["id"]} for e in r["result"]["evidence"]] if r["result"] else [], "references": r["control"]["references"],
                } for r in rows],
                "poam": [{"control-id": f["control"], "subject": f["unit_code"], "kind": f["kind"], "state": f["state"], "disposition": f["disposition"], "severity": f["severity"], "owner": f["owner"],
                          "due": f["due_at"].isoformat(), "recurrence": f["recurrence"]} for f in found if f["state"] != "CLOSED_VERIFIED"],
            }],
        },
    }  # fmt: skip


class Summary(Strict):
    unit_id: UUID
    assignment_id: UUID


@router.post("/export/summary")
def export_summary(payload: Summary, member: Member) -> dict:
    """A signed summary of one assignment's verdicts, to be carried to the centre. Verdicts and times only."""
    only_whole(member)
    at = now()

    def work(c):
        unit = unit_row(c, member.org_id, payload.unit_id, lock=True)
        if unit["state"] == "offboarded":
            raise fail(409, "offboarded")
        secret = unit_key(unit, member.org_id)
        rows = [
            r
            for r in store.snapshot(c, member.org_id, at)["rows"]
            if r["assignment_id"] == payload.assignment_id
        ]
        if not rows:
            raise fail(404, "not_found")
        a = next(
            x
            for x in c.execute(store.ASSIGNMENTS, (member.org_id,)).fetchall()
            if x["id"] == payload.assignment_id
        )
        # Signed in this unit's name, so its own verdicts only: never another unit's or the organization's.
        if a["unit_id"] != payload.unit_id:
            raise fail(409, "wrong_scope")
        sequence = c.execute(
            "SELECT COALESCE(max(sequence), 0) + 1 AS n FROM grc_sync WHERE org_id = %s AND unit_id = %s AND direction = 'export'",
            (member.org_id, payload.unit_id),
        ).fetchone()["n"]
        body = grc_policy.sign(secret, grc_policy.package(unit["code"], sequence, at, {"key": a["key"], "version": a["version"], "digest": a["digest"]}, [
            {"control": r["control"]["id"], "verdict": r["verdict"], "checked_at": r["result"]["checked_at"].isoformat() if r["result"] else None, "expires_at": r["result"]["expires_at"].isoformat() if r["result"] else None}
            for r in rows]))  # fmt: skip
        c.execute(
            "INSERT INTO grc_sync (org_id, unit_id, direction, sequence, digest, results, actor) VALUES (%s, %s, 'export', %s, %s, %s, %s)",
            (
                member.org_id,
                payload.unit_id,
                sequence,
                body["digest"],
                len(rows),
                member.username[:120],
            ),
        )
        audit(
            c,
            member.org_id,
            member.username,
            "grc.export",
            unit=unit["code"],
            sequence=sequence,
            results=len(rows),
        )
        return body

    body = database(work)
    log(
        member,
        "security",
        "grc.export",
        f"Signed summary exported: {body['unit']} #{body['sequence']}",
        level="security",
        unit=body["unit"],
    )
    return body


class Package(Strict):
    package: dict


def moment(value, at: datetime) -> datetime | None:
    try:
        found = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return found if found.tzinfo and found <= at + timedelta(minutes=5) else None


@router.post("/units/{unit_id}/import")
def import_summary(unit_id: UUID, payload: Package, member: Member) -> dict:
    """Take in a summary a remote unit signed. Checked: signature, whose it is, its number, its profile, its fields."""
    only_whole(member)
    at = now()

    def work(c):
        c.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            (f"grc:{member.org_id}",),
        )
        unit = unit_row(c, member.org_id, unit_id, lock=True)
        if unit["mode"] != "remote":
            raise fail(409, "not_remote")
        if unit["state"] != "active":
            raise fail(409, "unit_not_active")
        last = c.execute(
            "SELECT sequence, digest FROM grc_sync WHERE org_id = %s AND unit_id = %s AND direction = 'import' ORDER BY sequence DESC LIMIT 1",
            (member.org_id, unit_id),
        ).fetchone()
        try:
            outcome = grc_policy.accept(
                unit_key(unit, member.org_id),
                payload.package,
                unit["code"],
                (last["sequence"], last["digest"]) if last else None,
                at,
            )
        except Refused as error:
            return error.code, 0
        if outcome == "duplicate":
            return "duplicate", 0
        body = payload.package
        a = next((x for x in c.execute(store.ASSIGNMENTS, (member.org_id,)).fetchall() if x["unit_id"] == unit_id and store.in_scope(x)
                  and (x["key"], x["version"], x["digest"]) == (body["profile"]["key"], body["profile"]["version"], body["profile"]["digest"])), None)  # fmt: skip
        if not a:
            return "profile_mismatch", 0
        known = {x["id"]: x for x in store.instances(a["controls"], False)}
        taken = []
        for row in body["results"]:
            item = known.get(row["control"])
            if not item:
                return "unknown_control", 0
            if row["verdict"] == "NOT_ASSESSED":
                continue  # nothing was checked there, so nothing is recorded here
            checked, expires = (
                moment(row["checked_at"], at),
                moment(row["expires_at"], at + timedelta(days=366)),
            )
            if not checked or not expires or expires <= checked:
                return "bad_times", 0
            taken.append(
                (
                    item,
                    row["verdict"],
                    checked,
                    min(expires, checked + timedelta(hours=item["freshness_hours"])),
                )
            )
        if len({item["id"] for item, *_ in taken}) != len(taken):
            return "duplicate_control", 0
        run_id = uuid4()
        c.execute(
            "INSERT INTO grc_runs (org_id, id, trigger, requester, started_at) VALUES (%s, %s, 'import', %s, %s)",
            (member.org_id, run_id, member.username[:120], at),
        )
        for item, verdict, checked, expires in taken:
            # Only the verdict crossed the boundary: what it stood on stays with the unit that checked.
            keep(
                c,
                member.org_id,
                run_id,
                a,
                item,
                grc_policy.result(verdict, "imported"),
                "import",
                checked,
                expires,
            )
            settle(
                c,
                member.org_id,
                a["id"],
                unit_id,
                item,
                grc_policy.current({"verdict": verdict, "expires_at": expires}, at),
                at,
            )
        c.execute("UPDATE grc_runs SET finished_at = clock_timestamp(), instances = %s, summary = %s WHERE org_id = %s AND id = %s",
                  (len(taken), Jsonb(store.score(store.snapshot(c, member.org_id, at)["rows"])), member.org_id, run_id))  # fmt: skip
        c.execute(
            "INSERT INTO grc_sync (org_id, unit_id, direction, sequence, digest, results, actor) VALUES (%s, %s, 'import', %s, %s, %s, %s)",
            (
                member.org_id,
                unit_id,
                body["sequence"],
                body["digest"],
                len(taken),
                member.username[:120],
            ),
        )
        audit(
            c,
            member.org_id,
            member.username,
            "grc.import",
            unit=unit["code"],
            sequence=body["sequence"],
            results=len(taken),
        )
        return "accepted", len(taken)

    outcome, taken = database(work)
    log(
        member,
        "security",
        "grc.import",
        f"Signed summary: {outcome}",
        level="security" if outcome not in ("accepted", "duplicate") else "info",
        outcome=outcome,
    )
    if outcome not in ("accepted", "duplicate"):
        # Refused whole: nothing of it was written.
        raise fail(
            422
            if outcome
            in (
                "bad_format",
                "unknown_field",
                "bad_times",
                "unknown_control",
                "duplicate_control",
            )
            else 409,
            outcome,
        )
    return {"outcome": outcome, "results": taken}
