"""What is stored about attached SOCs and their controls, read as the pages and the C agents need it. SELECT only.

One picture (`snapshot`) serves the API and the agents, so a count on a page and the same count in an agent's answer
or an export cannot differ: they are computed once, here.
"""

from __future__ import annotations

import os
from datetime import datetime

from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import grc_policy

ENGINE = "1.0.0"
ROOT = "ORG"  # how the organization as a whole is named where a unit's code would stand


def seal_key() -> bytes | None:
    """The key approvals are sealed with, or None when NAZAR_SECRET_KEY is not set (then nothing can be approved)."""
    value = os.getenv("NAZAR_SECRET_KEY", "")
    return (
        HKDF(SHA256(), 32, None, b"nazar.grc.v1").derive(value.encode())
        if len(value) >= 32
        else None
    )


UNITS = """SELECT u.id, u.parent_id, u.kind, u.code, u.name, u.owner, u.lead, u.contact, u.authorization_ref, u.criticality, u.classification, u.mode,
                  u.org_unit_id, o.name AS org_unit, u.state, u.freshness_minutes, u.demo, u.exchange_key IS NOT NULL AS has_key, u.created_at, u.updated_at,
                  (SELECT max(r.checked_at) FROM grc_results r WHERE r.org_id = u.org_id AND r.unit_id = u.id) AS newest,
                  (SELECT count(*) FROM grc_assignments a JOIN grc_profiles p ON p.org_id = a.org_id AND p.id = a.profile_id
                    WHERE a.org_id = u.org_id AND a.unit_id = u.id AND a.active AND p.state = 'active') AS profiles
             FROM grc_units u LEFT JOIN org_units o ON o.org_id = u.org_id AND o.id = u.org_unit_id
            WHERE u.org_id = %s ORDER BY u.code"""
ASSIGNMENTS = """SELECT a.id, a.unit_id, a.created_at, p.id AS profile_id, p.key, p.version, p.title, p.digest, p.seal, p.controls, p.demo, p.state AS profile_state,
                        u.code AS unit_code, u.name AS unit_name, u.state AS unit_state, u.mode AS unit_mode, u.org_unit_id
                   FROM grc_assignments a JOIN grc_profiles p ON p.org_id = a.org_id AND p.id = a.profile_id
                   LEFT JOIN grc_units u ON u.org_id = a.org_id AND u.id = a.unit_id
                  WHERE a.org_id = %s AND a.active ORDER BY u.code NULLS FIRST, p.key, p.version"""
NEWEST = """SELECT DISTINCT ON (assignment_id, control) id, run_id, assignment_id, control, verdict, reason, method, check_key, expected, observed, evidence,
                   population, sample, source, checked_at, expires_at, profile_digest
              FROM grc_results WHERE org_id = %s ORDER BY assignment_id, control, id DESC"""
FINDINGS = """SELECT f.id, f.seq, f.assignment_id, f.unit_id, f.control, f.kind, f.verdict, f.severity, f.state, f.owner, f.plan, f.due_at, f.opened_at, f.closed_at,
                     f.recurrence, f.updated_at, u.code AS unit_code, u.name AS unit_name, u.org_unit_id, p.key AS profile_key, p.version AS profile_version, p.controls
                FROM grc_findings f JOIN grc_assignments a ON a.org_id = f.org_id AND a.id = f.assignment_id
                JOIN grc_profiles p ON p.org_id = a.org_id AND p.id = a.profile_id
                LEFT JOIN grc_units u ON u.org_id = f.org_id AND u.id = f.unit_id
               WHERE f.org_id = %s AND (a.active OR f.state = 'CLOSED_VERIFIED') ORDER BY (f.state = 'CLOSED_VERIFIED'), f.due_at, f.seq"""
EXCEPTIONS = "SELECT id, finding_id, reason, compensating, expires_at, state, requested_by, requester, decided_by, decider, decision_note, created_at, decided_at FROM grc_exceptions WHERE org_id = %s ORDER BY created_at DESC"


def instances(controls: list[dict], whole: bool) -> list[dict]:
    """The controls of a profile that apply at this place. One made for the organization as a whole (its check reads
    the organization's own records) is not repeated for every unit: it would report the same thing under each name."""
    return [c for c in controls if whole or c["level"] == "unit"]


def in_scope(assignment: dict) -> bool:
    """Assessed now: the profile is in force and the unit, if any, is working."""
    return assignment["profile_state"] == "active" and (
        assignment["unit_id"] is None or assignment["unit_state"] == "active"
    )


def units_of(c, org_id, at: datetime) -> list[dict]:
    found = c.execute(UNITS, (org_id,)).fetchall()
    for unit in found:
        unit["link"] = (
            "OFFBOARDED"
            if unit["state"] == "offboarded"
            else grc_policy.link(unit["newest"], unit["freshness_minutes"], at)
        )
        unit["gaps"] = grc_policy.onboarding_gaps(
            {
                "owner": unit["owner"],
                "authorization": unit["authorization_ref"],
                "lead": unit["lead"],
            },
            unit["profiles"],
        )
    return found


def visible_units(units: list[dict], allowed: list | None) -> set:
    """Ids of the units a person may see. `allowed`: None for the whole organization, else the org units given to the
    person (with everything below them). A site or a zone is seen with the SOC above it."""
    if allowed is None:
        return {u["id"] for u in units}
    by, mine = {u["id"]: u for u in units}, set(allowed)
    seen = set()
    for unit in units:
        step, hops = unit, 0
        while step and hops < 8:
            if step["org_unit_id"] in mine:
                seen.add(unit["id"])
                break
            step, hops = by.get(step["parent_id"]), hops + 1
    return seen


def snapshot(c, org_id, at: datetime) -> dict:
    """Every control instance in scope with what is known about it now."""
    assignments = c.execute(ASSIGNMENTS, (org_id,)).fetchall()
    newest = {
        (r["assignment_id"], r["control"]): r for r in c.execute(NEWEST, (org_id,))
    }
    rows = []
    for a in assignments:
        if not in_scope(a):
            continue
        for control in instances(a["controls"], a["unit_id"] is None):
            found = newest.get((a["id"], control["id"]))
            # A result of another version of the profile says nothing about this one.
            if found and found["profile_digest"] != a["digest"]:
                found = None
            rows.append({
                "assignment_id": a["id"], "unit_id": a["unit_id"], "unit_code": a["unit_code"] or ROOT, "unit_name": a["unit_name"], "profile_key": a["key"],
                "profile_version": a["version"], "demo": a["demo"], "control": control, "verdict": grc_policy.current(found, at), "result": found,
            })  # fmt: skip
    return {"assignments": assignments, "rows": rows}


def score(rows) -> dict:
    return grc_policy.score(r["verdict"] for r in rows)


def findings_of(c, org_id, at: datetime) -> list[dict]:
    exceptions: dict = {}
    for e in c.execute(EXCEPTIONS, (org_id,)):
        exceptions.setdefault(e["finding_id"], []).append(e)
    found = c.execute(FINDINGS, (org_id,)).fetchall()
    for f in found:
        mine = exceptions.get(f["id"], [])
        control = next((x for x in f.pop("controls") if x["id"] == f["control"]), None)
        f["title"] = control["title"] if control else None
        f["domain"] = control["domain"] if control else None
        f["exceptions"] = mine
        # An approved exception that ran out is no exception: the deviation stands as it did before.
        f["disposition"] = (
            "CLOSED_VERIFIED"
            if f["state"] == "CLOSED_VERIFIED"
            else grc_policy.disposition(mine, at)
            if f["kind"] == "deviation"
            else "NONE"
        )
        f["lapsed"] = (
            f["state"] != "CLOSED_VERIFIED"
            and f["disposition"] == "NONE"
            and any(e["state"] == "approved" and e["expires_at"] <= at for e in mine)
        )
        f["overdue"] = f["state"] != "CLOSED_VERIFIED" and f["due_at"] < at
        f["unit_code"] = f["unit_code"] or ROOT
    return found


def waiting(c, org_id) -> dict:
    """What waits for a second person."""
    return c.execute(
        """SELECT (SELECT count(*) FROM grc_attestations WHERE org_id = %(o)s AND state = 'submitted') AS attestations,
                  (SELECT count(*) FROM grc_applicability WHERE org_id = %(o)s AND state = 'requested') AS applicability,
                  (SELECT count(*) FROM grc_exceptions WHERE org_id = %(o)s AND state = 'requested') AS exceptions,
                  (SELECT count(*) FROM grc_profiles WHERE org_id = %(o)s AND state IN ('draft', 'reviewed')) AS profiles""",
        {"o": org_id},
    ).fetchone()


def runs_of(c, org_id, limit: int = 30) -> list[dict]:
    return c.execute("SELECT id, trigger, requester, started_at, finished_at, instances, summary FROM grc_runs WHERE org_id = %s ORDER BY started_at DESC LIMIT %s", (org_id, limit)).fetchall()  # fmt: skip
