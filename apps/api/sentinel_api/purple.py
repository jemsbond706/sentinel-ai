"""Purple Intelligence (`/purple`): for every audit finding, would the defence see it and is it being fixed?

Ten questions per finding are answered from stored facts. "A rule exists" and "the rule works" are two different
answers: only a passed test of the current version counts as detection. ATT&CK techniques come from what an analyst
or a rule states; nothing is guessed from a title.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from . import coverage, detections, passport
from .auth import BoundedBodyRoute, no_cache
from .cache import cached
from .common import RANK, database, now
from .inventory import Member

router = APIRouter(
    prefix="/purple",
    tags=["purple"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
OPEN = ("open", "in_progress")
WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1, "information": 0}


def findings(c, org_id, units=None) -> list[dict]:
    return c.execute(
        f"""SELECT v.id, v.seq, v.title, v.severity, v.status, v.source, v.cve, v.first_seen, v.due_at, v.resolved_at, v.asset_id, u.username AS owner,
                  (SELECT max(e.occurred_at) FROM vulnerability_events e WHERE e.org_id = v.org_id AND e.vulnerability_id = v.id AND e.kind = 'seen_again') AS seen_again
           FROM vulnerabilities v LEFT JOIN local_accounts u ON u.id = v.assignee_id WHERE v.org_id = %(o)s AND {coverage.MINE} ORDER BY v.first_seen DESC LIMIT 2000""",
        {"o": org_id, "u": units},
    ).fetchall()


def techniques_of(c, org_id) -> dict:
    """asset -> techniques analysts recorded on its incidents."""
    out: dict = {}
    for r in c.execute(
        "SELECT asset_id, unnest(techniques) AS t FROM incidents WHERE org_id = %s AND asset_id IS NOT NULL",
        (org_id,),
    ):
        out.setdefault(r["asset_id"], set()).add(r["t"])
    return out


def rule_for(f: dict, rules: list[dict], used: set) -> dict | None:
    """A rule belongs to a finding when it names its CVE or a technique recorded on the same asset."""
    cves = {x.lower() for x in f["cve"]}
    fit = [r for r in rules if r["state"] == "active" and (any(x in r["_text"] for x in cves) or used & set(r["techniques"]))]  # fmt: skip
    return max(fit, key=lambda r: r["status"] == "passed", default=None)


def compare(c, member) -> dict:
    org = member.org_id
    rows = passport.actual(passport.fleet(member))[0]
    assets = {r["id"]: r for r in rows}
    rules = detections.inventory(c, org)
    texts = {
        r["id"]: r["body"].lower()
        for r in c.execute(
            "SELECT id, body FROM detection_rules WHERE org_id = %s", (org,)
        )
    }
    for r in rules:
        r["_text"] = texts.get(r["id"], "")
    used = techniques_of(c, org)
    out = []
    for f in findings(c, org, member.units):
        a = assets.get(f["asset_id"])
        rule = rule_for(f, rules, used.get(f["asset_id"], set()))
        facts = (a or {}).get("facts") or {}
        controls = [k for k in ("edr", "segmented", "logging", "mfa_admin", "backup") if facts.get(k) is True]  # fmt: skip
        fixed = f["status"] == "fixed"
        again = fixed and f["seen_again"] and f["seen_again"] > f["resolved_at"]
        out.append({
            **{k: f[k] for k in ("id", "seq", "title", "severity", "status", "source", "first_seen", "due_at", "resolved_at", "owner")},
            "asset": a and {k: a[k] for k in ("id", "name", "address", "unit")},
            "monitored": None if not a else a["monitoring"] == "fresh",
            "logs": None if not a else a["logging"] == "fresh",
            "controls": controls if facts else None,
            "rule": rule and {k: rule[k] for k in ("id", "title", "status", "tested_at")},
            "detected": bool(rule) and rule["status"] == "passed",
            "incidents": a["incidents"] if a else None,
            "fixed": fixed,
            "retest": "failed" if again else "waiting" if fixed else None,
            "overdue": f["status"] in OPEN and f["due_at"] < now(),
        })  # fmt: skip
    return {"findings": out, "rules": rules, "assets": rows}


def tested_tactics(c, rules: list[dict]) -> list[dict]:
    """ATT&CK matrix cells that some rule names, with the best state per technique."""
    order = {"passed": 3, "failed": 2, "untested": 1, "draft": 1, "missing_source": 0}
    best: dict[str, dict] = {}
    for r in rules:
        if r["state"] in ("disabled", "deprecated"):
            continue
        for t in r["techniques"]:
            if t not in best or order.get(r["status"], 0) > order.get(best[t]["status"], 0):  # fmt: skip
                best[t] = {"technique": t, "status": r["status"], "rule": r["title"]}
    names = {
        r["id"]: r
        for r in c.execute(
            "SELECT id, name, tactics FROM attack_techniques WHERE id = ANY(%s)",
            (list(best),),
        )
    }
    return [
        {
            **v,
            "name": names.get(k, {}).get("name"),
            "tactics": names.get(k, {}).get("tactics") or [],
        }
        for k, v in sorted(best.items())
    ]


def share(items: list[dict], key: str) -> int | None:
    known = [i for i in items if i[key] is not None]
    return round(100 * sum(bool(i[key]) for i in known) / len(known)) if known else None


def board(c, member) -> dict:
    got = compare(c, member)
    every, rules = got["findings"], got["rules"]
    active = [f for f in every if f["status"] in OPEN]
    closed = [f for f in every if f["fixed"]]
    units: dict = {}
    for f in active:
        units.setdefault((f["asset"] or {}).get("unit") or "", []).append(f)
    total = sum(WEIGHT[f["severity"]] for f in every if f["status"] != "false_positive")
    # Accepting a risk does not remove it.
    left = sum(
        WEIGHT[f["severity"]] for f in every if f["status"] in (*OPEN, "accepted")
    )
    p = {"o": member.org_id, "u": member.units}
    audits = c.execute(
        f"SELECT name, control_kind, verdict, score, created_at FROM control_audits WHERE org_id = %(o)s AND {coverage.MINE} ORDER BY created_at DESC LIMIT 20",
        p,
    ).fetchall()
    trend = c.execute(
        f"""SELECT d::date AS day, (SELECT count(*) FROM vulnerabilities v WHERE v.org_id = %(o)s AND {coverage.MINE} AND v.first_seen < d + interval '1 day') AS found,
                  (SELECT count(*) FROM vulnerabilities v WHERE v.org_id = %(o)s AND {coverage.MINE} AND v.status = 'fixed' AND v.resolved_at < d + interval '1 day') AS fixed
           FROM generate_series(current_date - 84, current_date, interval '7 days') d""",
        p,
    ).fetchall()
    score = coverage.everything(member)[1]
    every.sort(key=lambda f: (f["status"] not in OPEN, -RANK[f["severity"]], f["detected"], f["due_at"]))  # fmt: skip
    return {
        "summary": {
            "findings": len(every), "open": len(active), "fixed": len(closed),
            "monitoring": share(active, "monitored"), "logs": share(active, "logs"),
            "detection": round(100 * sum(f["detected"] for f in active) / len(active)) if active else None,
            "with_rule": sum(bool(f["rule"]) for f in active),
            "controls": round(100 * sum(bool(f["controls"]) for f in active) / len(active)) if active and any(f["controls"] is not None for f in active) else None,
            "missing_telemetry": sum(f["logs"] is False or f["monitored"] is False for f in active),
            "untested_rules": sum(r["state"] == "active" and r["status"] != "passed" for r in rules),
            "remediation": round(100 * len(closed) / len(every)) if every else None,
            "residual": round(100 * left / total) if total else None,
            "retest": sum(f["retest"] == "waiting" for f in every), "retest_failed": sum(f["retest"] == "failed" for f in every),
            "overdue": sum(f["overdue"] for f in every),
        },
        "findings": every[:500],
        "matrix": tested_tactics(c, rules),
        "units": [{"name": k, "open": len(v), "severe": sum(f["severity"] in ("critical", "high") for f in v), "monitoring": share(v, "monitored"), "logs": share(v, "logs")} for k, v in sorted(units.items(), key=lambda x: -len(x[1]))],
        "audits": audits, "trend": trend, "history": coverage.history(c, member.org_id, ["detection", "remediation"]) if member.units is None else [],
        "scores": {k: score[k]["score"] for k in ("detection", "monitoring", "logging", "remediation")},
    }  # fmt: skip


def limited(got: dict, member) -> dict:
    """The other workspace's records stay in the other workspace: without its right only the totals remain."""
    if not member.can("vulnerabilities", "view"):
        got["findings"] = []
    if not member.can("siem", "view"):
        for f in got["findings"]:
            f["incidents"] = None
            f["rule"] = f["rule"] and {**f["rule"], "title": None}
        for m in got["matrix"]:
            m["rule"] = None
    if not member.can("redteam", "view"):
        got["audits"] = []
    if (
        member.units is not None
    ):  # rules belong to the whole organization: a branch sees their state, not their names
        for r in (*got["matrix"], *(f["rule"] for f in got["findings"] if f["rule"])):
            r["title" if "title" in r else "rule"] = None
    return {**got, "sees_findings": member.can("vulnerabilities", "view")}


def shown(member) -> dict:
    return cached(member, "purple", lambda: limited(database(lambda c: board(c, member)), member))  # fmt: skip


@router.get("/red")
def red(member: Member) -> dict:
    """For the audit team: what was found, whether it was fixed and what waits for a retest."""
    return shown(member)


@router.get("/blue")
def blue(member: Member) -> dict:
    """For the defence: what the audit found that nobody would see today."""
    return shown(member)
