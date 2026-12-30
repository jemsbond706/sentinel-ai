"""The built-in checks of continuous control assessment. This list is the whole of what a control profile can run.

Each check is `read(c, org_id, scope, params, at)` (SELECT only, inside a read-only transaction) and a pure
`decide(data, params, at)`. A profile names a check by its key and may set only the numbers listed in `params`; there
is no way to hand a query, a command or a script to this engine.

Rules every check keeps:
  - nothing to look at (no device, no record, no source) is UNKNOWN, never PASS and never FAIL;
  - a source that fell silent is STALE or UNKNOWN: a missing log does not prove a missing control;
  - FAIL names the records that prove the deviation.

`scope`: {"whole": True} for the organization, or {"whole": False, "units": [...]} for the org units a SOC covers.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from . import agent_handlers
from .grc_policy import result

IN_SCOPE = "(%(whole)s OR a.unit_id = ANY(%(units)s))"


def _args(org, scope: dict, **more) -> dict:
    return {
        "o": org,
        "whole": scope["whole"],
        "units": scope.get("units") or [],
        **more,
    }


def _rows(c, sql: str, args) -> list[dict]:
    return c.execute(sql, args).fetchall()


def _ref(kind: str, key, label="") -> dict:
    return {"kind": kind, "id": str(key), "label": str(label or key)[:120]}


# ---------- 1. every device belongs to a unit ----------


def read_assignment(c, org, scope, params, at) -> dict:
    return {"assets": _rows(c, "SELECT id, name, unit_id FROM assets WHERE org_id = %s AND NOT simulated ORDER BY name LIMIT 5000", (org,))}  # fmt: skip


def decide_assignment(d, params, at) -> dict:
    assets = d["assets"]
    if not assets:
        return result("UNKNOWN", "no_population", population=0)
    loose = [a for a in assets if a["unit_id"] is None]
    expected, observed = (
        {"unassigned": 0},
        {"unassigned": len(loose), "devices": len(assets)},
    )
    if loose:
        return result("FAIL", "devices_without_unit", expected=expected, observed=observed, evidence=[_ref("asset", a["id"], a["name"]) for a in loose], population=len(assets), sample=len(assets))  # fmt: skip
    return result(
        "PASS",
        "all_assigned",
        expected=expected,
        observed=observed,
        population=len(assets),
        sample=len(assets),
    )


# ---------- 2. every device is watched and the watch is fresh ----------


def read_coverage(c, org, scope, params, at) -> dict:
    return {"assets": _rows(c, f"""SELECT a.id, a.name, (SELECT max(observed_at) FROM monitoring_samples s WHERE s.org_id = a.org_id AND s.asset_id = a.id) AS seen
                                     FROM assets a WHERE a.org_id = %(o)s AND NOT a.simulated AND {IN_SCOPE} ORDER BY a.name LIMIT 5000""", _args(org, scope))}  # fmt: skip


def decide_coverage(d, params, at) -> dict:
    assets, limit = d["assets"], timedelta(minutes=params["max_age_minutes"])
    if not assets:
        return result("UNKNOWN", "no_population", population=0)
    seen = [a["seen"] for a in assets if a["seen"]]
    expected = {"max_age_minutes": params["max_age_minutes"], "unwatched": 0}
    if not seen:
        return result("UNKNOWN", "source_silent", expected=expected, observed={"devices": len(assets), "ever_observed": 0}, population=len(assets), sample=0)  # fmt: skip
    if at - max(seen) > limit:
        return result("STALE", "source_stale", expected=expected, observed={"newest": max(seen).isoformat()}, population=len(assets), sample=len(seen))  # fmt: skip
    late = [a for a in assets if a["seen"] is None or at - a["seen"] > limit]
    observed = {
        "devices": len(assets),
        "unwatched": len(late),
        "newest": max(seen).isoformat(),
    }
    if late:
        return result("FAIL", "devices_not_watched", expected=expected, observed=observed, evidence=[_ref("asset", a["id"], a["name"]) for a in late], population=len(assets), sample=len(assets))  # fmt: skip
    return result(
        "PASS",
        "all_watched",
        expected=expected,
        observed=observed,
        population=len(assets),
        sample=len(assets),
    )


# ---------- 3. vulnerabilities are closed by their dates ----------

VULNERABLE = f"FROM vulnerabilities v LEFT JOIN assets a ON a.org_id = v.org_id AND a.id = v.asset_id WHERE v.org_id = %(o)s AND (%(whole)s OR a.unit_id = ANY(%(units)s))"  # noqa: F541


def read_deadlines(c, org, scope, params, at) -> dict:
    args = _args(org, scope, late=at - timedelta(days=params["grace_days"]))
    return {
        "total": _rows(c, f"SELECT count(*) AS n {VULNERABLE}", args)[0]["n"],
        "overdue": _rows(c, f"SELECT v.id, v.seq, v.title, v.severity, v.due_at {VULNERABLE} AND v.status IN ('open', 'in_progress') AND v.due_at < %(late)s ORDER BY v.due_at LIMIT 200", args),
    }  # fmt: skip


def decide_deadlines(d, params, at) -> dict:
    expected, observed = {"overdue": 0, "grace_days": params["grace_days"]}, {"recorded": d["total"], "overdue": len(d["overdue"])}  # fmt: skip
    if not d["total"]:
        # No finding was ever recorded: nothing says a scanner looked.
        return result(
            "UNKNOWN",
            "no_population",
            expected=expected,
            observed=observed,
            population=0,
        )
    if d["overdue"]:
        return result("FAIL", "overdue_vulnerabilities", expected=expected, observed=observed, evidence=[_ref("vulnerability", v["id"], f"#{v['seq']} {v['title']}") for v in d["overdue"]], population=d["total"], sample=d["total"])  # fmt: skip
    return result(
        "PASS",
        "none_overdue",
        expected=expected,
        observed=observed,
        population=d["total"],
        sample=d["total"],
    )


# ---------- 4. nothing open that is known to be exploited ----------


def read_kev(c, org, scope, params, at) -> dict:
    args = _args(org, scope)
    return {
        "catalogue": _rows(c, "SELECT count(*) AS n FROM kev", ())[0]["n"],
        "total": _rows(c, f"SELECT count(*) AS n {VULNERABLE} AND v.status IN ('open', 'in_progress')", args)[0]["n"],
        "hits": _rows(c, f"SELECT v.id, v.seq, v.title {VULNERABLE} AND v.status IN ('open', 'in_progress') AND EXISTS (SELECT 1 FROM kev k WHERE k.cve = ANY(v.cve)) ORDER BY v.seq LIMIT 200", args),
    }  # fmt: skip


def decide_kev(d, params, at) -> dict:
    expected, observed = {"open_exploited": 0}, {"catalogue": d["catalogue"], "open": d["total"], "open_exploited": len(d["hits"])}  # fmt: skip
    if not d["catalogue"]:
        return result("UNKNOWN", "feed_missing", expected=expected, observed=observed)
    if d["hits"]:
        return result("FAIL", "exploited_open", expected=expected, observed=observed, evidence=[_ref("vulnerability", v["id"], f"#{v['seq']} {v['title']}") for v in d["hits"]], population=d["total"], sample=d["total"])  # fmt: skip
    if not d["total"]:
        return result(
            "UNKNOWN",
            "no_population",
            expected=expected,
            observed=observed,
            population=0,
        )
    return result(
        "PASS",
        "none_exploited",
        expected=expected,
        observed=observed,
        population=d["total"],
        sample=d["total"],
    )


# ---------- 5. a serious incident has an owner ----------


def read_incidents(c, org, scope, params, at) -> dict:
    args = _args(org, scope, since=at - timedelta(days=params["lookback_days"]), late=at - timedelta(hours=params["max_hours"]))  # fmt: skip
    base = "FROM incidents i LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id WHERE i.org_id = %(o)s AND (%(whole)s OR a.unit_id = ANY(%(units)s)) AND i.severity IN ('critical', 'high') AND i.created_at >= %(since)s"  # fmt: skip
    return {
        "total": _rows(c, f"SELECT count(*) AS n {base}", args)[0]["n"],
        "loose": _rows(c, f"SELECT i.id, i.seq, i.title {base} AND i.status IN ('open', 'investigating') AND i.assignee_id IS NULL AND i.created_at < %(late)s ORDER BY i.created_at LIMIT 200", args),
    }  # fmt: skip


def decide_incidents(d, params, at) -> dict:
    expected, observed = {"unowned": 0, "max_hours": params["max_hours"]}, {"serious": d["total"], "unowned": len(d["loose"])}  # fmt: skip
    if not d["total"]:
        return result(
            "UNKNOWN",
            "no_population",
            expected=expected,
            observed=observed,
            population=0,
        )
    if d["loose"]:
        return result("FAIL", "incidents_without_owner", expected=expected, observed=observed, evidence=[_ref("incident", i["id"], f"#{i['seq']} {i['title']}") for i in d["loose"]], population=d["total"], sample=d["total"])  # fmt: skip
    return result(
        "PASS",
        "all_owned",
        expected=expected,
        observed=observed,
        population=d["total"],
        sample=d["total"],
    )


# ---------- 6. administrators sign in with a second factor ----------


def read_second_factor(c, org, scope, params, at) -> dict:
    return _rows(c, """SELECT count(*) AS admins, count(*) FILTER (WHERE f.confirmed_at IS NULL) AS without
                         FROM memberships m JOIN local_accounts l ON l.id = m.account_id LEFT JOIN account_mfa f ON f.account_id = m.account_id
                        WHERE m.org_id = %s AND m.role = 'admin' AND NOT l.disabled""", (org,))[0]  # fmt: skip


def decide_second_factor(d, params, at) -> dict:
    expected, observed = {"without_second_factor": 0}, {"administrators": d["admins"], "without_second_factor": d["without"]}  # fmt: skip
    if not d["admins"]:
        return result(
            "UNKNOWN",
            "no_population",
            expected=expected,
            observed=observed,
            population=0,
        )
    # Counts only: who they are is in Settings, for those allowed to see it.
    verdict, reason = (
        ("FAIL", "administrators_without_second_factor")
        if d["without"]
        else ("PASS", "all_enrolled")
    )
    return result(
        verdict,
        reason,
        expected=expected,
        observed=observed,
        population=d["admins"],
        sample=d["admins"],
    )


# ---------- 7. an account past its end date is closed ----------


def read_expired(c, org, scope, params, at) -> dict:
    return _rows(c, """SELECT count(*) AS accounts, count(*) FILTER (WHERE l.expires_at IS NOT NULL AND l.expires_at < %s AND NOT l.disabled) AS lapsed
                         FROM memberships m JOIN local_accounts l ON l.id = m.account_id WHERE m.org_id = %s""", (at, org))[0]  # fmt: skip


def decide_expired(d, params, at) -> dict:
    expected, observed = (
        {"expired_but_enabled": 0},
        {"accounts": d["accounts"], "expired_but_enabled": d["lapsed"]},
    )
    if not d["accounts"]:
        return result(
            "UNKNOWN",
            "no_population",
            expected=expected,
            observed=observed,
            population=0,
        )
    verdict, reason = (
        ("FAIL", "expired_accounts_enabled")
        if d["lapsed"]
        else ("PASS", "none_expired")
    )
    return result(
        verdict,
        reason,
        expected=expected,
        observed=observed,
        population=d["accounts"],
        sample=d["accounts"],
    )


# ---------- 8. the command center's own audit log is whole ----------


def read_chain(c, org, scope, params, at) -> dict:
    verdict, newest = agent_handlers.chain(c, org)
    return {"verdict": verdict, "newest": newest}


def decide_chain(d, params, at) -> dict:
    verdict = d["verdict"]
    expected, observed = (
        {"broken_at": None},
        {"checked": verdict["checked"], "broken_at": verdict["broken_at"]},
    )
    if not verdict["ok"]:
        return result("FAIL", "audit_chain_broken", expected=expected, observed=observed, population=verdict["checked"], sample=verdict["checked"])  # fmt: skip
    if not verdict["checked"]:
        return result(
            "UNKNOWN",
            "no_population",
            expected=expected,
            observed=observed,
            population=0,
        )
    return result("PASS", "audit_chain_whole", expected=expected, observed=observed, population=verdict["checked"], sample=verdict["checked"])  # fmt: skip


# ---------- 9. the timetable's jobs finish ----------


def read_jobs(c, org, scope, params, at) -> dict:
    return {"runs": _rows(c, "SELECT key, count(*) AS n, count(*) FILTER (WHERE state = 'failed') AS failed FROM job_runs WHERE org_id = %s AND started_at >= %s GROUP BY key ORDER BY key", (org, at - timedelta(hours=params["hours"])))}  # fmt: skip


def decide_jobs(d, params, at) -> dict:
    runs = d["runs"]
    total, bad = sum(r["n"] for r in runs), [r for r in runs if r["failed"]]
    expected, observed = (
        {"failed_jobs": 0, "hours": params["hours"]},
        {"runs": total, "failed_jobs": len(bad)},
    )
    if not total:
        return result(
            "UNKNOWN",
            "source_silent",
            expected=expected,
            observed=observed,
            population=0,
        )
    if bad:
        return result("FAIL", "jobs_failed", expected=expected, observed={**observed, "keys": [r["key"] for r in bad][:20]}, population=total, sample=total)  # fmt: skip
    return result(
        "PASS",
        "jobs_finish",
        expected=expected,
        observed=observed,
        population=total,
        sample=total,
    )


# ---------- 10. every log source still sends ----------


def read_sources(c, org, scope, params, at) -> dict:
    return {"sources": _rows(c, "SELECT id, name, last_seen FROM syslog_sources WHERE org_id = %s AND enabled ORDER BY name LIMIT 500", (org,))}  # fmt: skip


def decide_sources(d, params, at) -> dict:
    sources, limit = d["sources"], timedelta(minutes=params["max_age_minutes"])
    expected = {"silent": 0, "max_age_minutes": params["max_age_minutes"]}
    if not sources:
        return result(
            "UNKNOWN",
            "source_not_configured",
            expected=expected,
            observed={"sources": 0},
            population=0,
        )
    if not any(s["last_seen"] for s in sources):
        return result("UNKNOWN", "source_silent", expected=expected, observed={"sources": len(sources), "ever_seen": 0}, population=len(sources), sample=0)  # fmt: skip
    silent = [
        s for s in sources if s["last_seen"] is None or at - s["last_seen"] > limit
    ]
    observed = {"sources": len(sources), "silent": len(silent)}
    if silent:
        return result("FAIL", "log_sources_silent", expected=expected, observed=observed, evidence=[_ref("syslog_source", s["id"], s["name"]) for s in silent], population=len(sources), sample=len(sources))  # fmt: skip
    return result(
        "PASS",
        "log_sources_send",
        expected=expected,
        observed=observed,
        population=len(sources),
        sample=len(sources),
    )


# ---------- 11. no critical alarm of the data centre is left alone ----------


def read_alarms(c, org, scope, params, at) -> dict:
    return {
        "sources": _rows(c, "SELECT count(*) AS n, max(last_ok_at) AS newest FROM dc_sources WHERE org_id = %s AND enabled", (org,))[0],
        "alarms": _rows(c, """SELECT al.id, al.metric, e.name FROM dc_alarms al JOIN dc_equipment e ON e.org_id = al.org_id AND e.id = al.equipment_id
                               WHERE al.org_id = %s AND al.cleared_at IS NULL AND al.severity = 'critical' AND al.acknowledged_at IS NULL AND al.opened_at < %s ORDER BY al.opened_at LIMIT 200""",
                        (org, at - timedelta(hours=params["max_hours"]))),
    }  # fmt: skip


def decide_alarms(d, params, at) -> dict:
    expected = {"unattended_critical": 0, "max_hours": params["max_hours"]}
    observed = {"sources": d["sources"]["n"], "unattended_critical": len(d["alarms"])}
    if not d["sources"]["n"]:
        return result(
            "UNKNOWN",
            "source_not_configured",
            expected=expected,
            observed=observed,
            population=0,
        )
    if d["sources"]["newest"] is None:
        return result("UNKNOWN", "source_silent", expected=expected, observed=observed, population=d["sources"]["n"], sample=0)  # fmt: skip
    if not d["alarms"] and at - d["sources"]["newest"] > timedelta(hours=params["max_hours"]):  # fmt: skip
        # Nothing was heard for longer than an alarm may wait: one raised since then would not be on record.
        return result("STALE", "source_stale", expected=expected, observed={**observed, "newest": d["sources"]["newest"].isoformat()}, population=d["sources"]["n"], sample=0)  # fmt: skip
    if d["alarms"]:
        return result("FAIL", "alarms_unattended", expected=expected, observed=observed, evidence=[_ref("dc_alarm", a["id"], f"{a['name']} · {a['metric']}") for a in d["alarms"]], population=d["sources"]["n"], sample=d["sources"]["n"])  # fmt: skip
    return result("PASS", "alarms_attended", expected=expected, observed=observed, population=d["sources"]["n"], sample=d["sources"]["n"])  # fmt: skip


# ---------- 12. every active detection rule passed its own test ----------


def read_rules(c, org, scope, params, at) -> dict:
    return {"rules": _rows(c, "SELECT id, title, version, tested_version, test_ok FROM detection_rules WHERE org_id = %s AND state = 'active' ORDER BY title LIMIT 2000", (org,))}  # fmt: skip


def decide_rules(d, params, at) -> dict:
    rules = d["rules"]
    expected = {"untested": 0}
    if not rules:
        return result(
            "UNKNOWN",
            "no_population",
            expected=expected,
            observed={"active_rules": 0},
            population=0,
        )
    loose = [
        r
        for r in rules
        if r["test_ok"] is not True or r["tested_version"] != r["version"]
    ]
    observed = {"active_rules": len(rules), "untested": len(loose)}
    if loose:
        return result("FAIL", "rules_untested", expected=expected, observed=observed, evidence=[_ref("detection_rule", r["id"], r["title"]) for r in loose], population=len(rules), sample=len(rules))  # fmt: skip
    return result(
        "PASS",
        "rules_tested",
        expected=expected,
        observed=observed,
        population=len(rules),
        sample=len(rules),
    )


# ---------- 13. each firewall's configuration was audited and is sound ----------


def read_firewalls(c, org, scope, params, at) -> dict:
    return {"firewalls": _rows(c, f"""SELECT a.id, a.name, u.verdict, u.created_at, u.id AS audit
                                        FROM assets a LEFT JOIN LATERAL (SELECT id, verdict, created_at FROM control_audits x WHERE x.org_id = a.org_id AND x.asset_id = a.id ORDER BY created_at DESC LIMIT 1) u ON true
                                       WHERE a.org_id = %(o)s AND a.kind = 'firewall' AND NOT a.simulated AND {IN_SCOPE} ORDER BY a.name LIMIT 2000""", _args(org, scope))}  # fmt: skip


def decide_firewalls(d, params, at) -> dict:
    walls, limit = d["firewalls"], timedelta(days=params["max_age_days"])
    expected = {"verdict": "solid", "max_age_days": params["max_age_days"]}
    if not walls:
        return result(
            "UNKNOWN",
            "no_population",
            expected=expected,
            observed={"firewalls": 0},
            population=0,
        )
    audited = [w for w in walls if w["verdict"]]
    fresh = [w for w in audited if at - w["created_at"] <= limit]
    by = {
        v: sum(1 for w in fresh if w["verdict"] == v)
        for v in ("solid", "weak", "critical")
    }
    observed = {
        "firewalls": len(walls),
        "audited": len(audited),
        "fresh": len(fresh),
        **by,
    }
    ref = lambda w: _ref("control_audit", w["audit"], w["name"])  # noqa: E731
    if not audited:
        return result(
            "UNKNOWN",
            "no_evidence",
            expected=expected,
            observed=observed,
            population=len(walls),
            sample=0,
        )
    if by["critical"]:
        return result("FAIL", "configuration_critical", expected=expected, observed=observed, evidence=[ref(w) for w in fresh if w["verdict"] == "critical"], population=len(walls), sample=len(fresh))  # fmt: skip
    if not fresh:
        return result("STALE", "audit_outdated", expected=expected, observed=observed, evidence=[ref(w) for w in audited], population=len(walls), sample=0)  # fmt: skip
    if by["weak"] or len(fresh) < len(walls):
        return result("PARTIAL", "configuration_weak" if by["weak"] else "not_all_audited", expected=expected, observed=observed, evidence=[ref(w) for w in fresh if w["verdict"] == "weak"], population=len(walls), sample=len(fresh))  # fmt: skip
    return result("PASS", "configuration_solid", expected=expected, observed=observed, evidence=[ref(w) for w in fresh], population=len(walls), sample=len(fresh))  # fmt: skip


# ---------- 14. the continuous assessment holds no open critical finding ----------


def read_hardening(c, org, scope, params, at) -> dict:
    return {
        "subjects": _rows(c, "SELECT count(*) AS n FROM assessment_subjects WHERE org_id = %s", (org,))[0]["n"],
        "open": _rows(c, "SELECT id, code, subject_key FROM assessment_findings WHERE org_id = %s AND status = 'open' AND severity = 'critical' ORDER BY last_seen DESC LIMIT 200", (org,)),
    }  # fmt: skip


def decide_hardening(d, params, at) -> dict:
    expected, observed = (
        {"open_critical": 0},
        {"subjects": d["subjects"], "open_critical": len(d["open"])},
    )
    if not d["subjects"]:
        return result(
            "UNKNOWN",
            "no_population",
            expected=expected,
            observed=observed,
            population=0,
        )
    if d["open"]:
        return result("FAIL", "critical_findings_open", expected=expected, observed=observed, evidence=[_ref("assessment_finding", f["id"], f"{f['code']} · {f['subject_key']}") for f in d["open"]], population=d["subjects"], sample=d["subjects"])  # fmt: skip
    return result(
        "PASS",
        "no_critical_findings",
        expected=expected,
        observed=observed,
        population=d["subjects"],
        sample=d["subjects"],
    )


# ---------- 15. detection was tried on harmless samples and it saw them ----------


def read_replays(c, org, scope, params, at) -> dict:
    return {"runs": _rows(c, "SELECT DISTINCT ON (scenario) id, scenario, passed, tp, fn, at FROM exercise_runs WHERE org_id = %s ORDER BY scenario, seq DESC LIMIT 500", (org,))}  # fmt: skip


def decide_replays(d, params, at) -> dict:
    runs, limit = d["runs"], timedelta(days=params["max_age_days"])
    expected = {"failed_scenarios": 0, "max_age_days": params["max_age_days"]}
    if not runs:
        # A rule that exists is not a detection that works: without a replay nothing is known.
        return result(
            "UNKNOWN",
            "no_evidence",
            expected=expected,
            observed={"scenarios": 0},
            population=0,
        )
    fresh = [r for r in runs if at - r["at"] <= limit]
    ref = lambda r: _ref("exercise_run", r["id"], r["scenario"])  # noqa: E731
    observed = {"scenarios": len(runs), "fresh": len(fresh), "failed_scenarios": sum(1 for r in fresh if not r["passed"]), "missed_samples": sum(r["fn"] for r in fresh)}  # fmt: skip
    if not fresh:
        return result("STALE", "replays_outdated", expected=expected, observed=observed, evidence=[ref(r) for r in runs], population=len(runs), sample=0)  # fmt: skip
    failed = [r for r in fresh if not r["passed"]]
    if failed:
        return result("FAIL", "replays_failed", expected=expected, observed=observed, evidence=[ref(r) for r in failed], population=len(runs), sample=len(fresh))  # fmt: skip
    if len(fresh) < len(runs):
        return result("PARTIAL", "some_replays_outdated", expected=expected, observed=observed, evidence=[ref(r) for r in fresh], population=len(runs), sample=len(fresh))  # fmt: skip
    return result("PASS", "replays_passed", expected=expected, observed=observed, evidence=[ref(r) for r in fresh], population=len(runs), sample=len(fresh))  # fmt: skip


# key -> what a profile may ask for. "levels": where the check makes sense ("root": the whole organization only).
CHECKS: dict[str, dict] = {
    "asset_assignment": {"levels": ("root",), "params": {}, "read": read_assignment, "decide": decide_assignment},
    "monitoring_coverage": {"levels": ("root", "unit"), "params": {"max_age_minutes": (60, 5, 10080)}, "read": read_coverage, "decide": decide_coverage},
    "vulnerability_deadlines": {"levels": ("root", "unit"), "params": {"grace_days": (0, 0, 90)}, "read": read_deadlines, "decide": decide_deadlines},
    "exploited_vulnerabilities": {"levels": ("root", "unit"), "params": {}, "read": read_kev, "decide": decide_kev},
    "incident_ownership": {"levels": ("root", "unit"), "params": {"max_hours": (4, 1, 720), "lookback_days": (90, 1, 365)}, "read": read_incidents, "decide": decide_incidents},
    "admin_second_factor": {"levels": ("root",), "params": {}, "read": read_second_factor, "decide": decide_second_factor},
    "expired_accounts": {"levels": ("root",), "params": {}, "read": read_expired, "decide": decide_expired},
    "audit_chain": {"levels": ("root",), "params": {}, "read": read_chain, "decide": decide_chain},
    "scheduler_health": {"levels": ("root",), "params": {"hours": (24, 1, 168)}, "read": read_jobs, "decide": decide_jobs},
    "log_sources": {"levels": ("root",), "params": {"max_age_minutes": (60, 5, 10080)}, "read": read_sources, "decide": decide_sources},
    "datacenter_alarms": {"levels": ("root",), "params": {"max_hours": (4, 1, 168)}, "read": read_alarms, "decide": decide_alarms},
    "detection_rules_tested": {"levels": ("root",), "params": {}, "read": read_rules, "decide": decide_rules},
    "firewall_configuration": {"levels": ("root", "unit"), "params": {"max_age_days": (90, 1, 365)}, "read": read_firewalls, "decide": decide_firewalls},
    "hardening_findings": {"levels": ("root",), "params": {}, "read": read_hardening, "decide": decide_hardening},
    "detection_replays": {"levels": ("root",), "params": {"max_age_days": (30, 1, 365)}, "read": read_replays, "decide": decide_replays},
}  # fmt: skip


def run(c, org, scope: dict | None, control: dict, at: datetime) -> dict:
    """One automated control for one scope. A check that cannot run answers ERROR; it never guesses."""
    spec = CHECKS.get(control["check"])
    if spec is None:
        return result("ERROR", "unknown_check")
    if scope is None:
        # The unit is not tied to any part of the organization, so nobody can say which devices are its own.
        return result("UNKNOWN", "scope_not_mapped")
    return spec["decide"](
        spec["read"](c, org, scope, control["params"], at), control["params"], at
    )
