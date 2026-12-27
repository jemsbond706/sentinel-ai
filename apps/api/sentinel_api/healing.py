"""Controlled self-healing (`/healing`).

Nazar looks for its own operational problems, says what probably caused them and what to do. It can carry out only the
few actions in ACTIONS: they are written here, versioned, touch nothing but Nazar's own schedule and connections, and
have a check and a way back. There is no command field anywhere. The default mode only recommends.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from psycopg.types.json import Jsonb

from . import engine, metrics, sources
from .auth import BoundedBodyRoute, no_cache
from .common import Strict, database, fail, log, now, one
from .inventory import Member, Membership

router = APIRouter(prefix="/healing", tags=["healing"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
ATTEMPTS, COOLDOWN, PATIENCE = 3, timedelta(minutes=15), timedelta(minutes=5)
# action -> (version, low risk, what it changes)
ACTIONS = {
    "retry_connector": (1, True, "asks the source again"),
    "recheck_datasource": (1, True, "opens a new connection"),
    "resume_monitoring": (1, False, "moves the next check to now"),
}


def problems(c, org_id) -> list[dict]:
    p = {"o": org_id}
    many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731
    out: list[dict] = []

    def add(
        key, subject, name, severity, cause, advice, action=None, impact="", **evidence
    ):
        out.append({"key": key, "subject": str(subject), "name": name, "severity": severity, "cause": cause, "advice": advice, "action": action, "impact": impact, "evidence": evidence})  # fmt: skip

    for r in many("SELECT id, name, last_error, failures, last_ok_at FROM connectors WHERE org_id = %(o)s AND enabled AND last_error IS NOT NULL"):  # fmt: skip
        manual = r["last_error"] in ("auth_failed", "address_not_allowed", "no_allowed_networks", "secret_key_missing", "secret_unreadable")  # fmt: skip
        add("connector_failing", r["id"], r["name"], "medium", r["last_error"], "check_settings" if manual else "retry", None if manual else "retry_connector", "data_missing", error=r["last_error"], failures=r["failures"], last_ok=r["last_ok_at"])  # fmt: skip
    for r in many("SELECT id, name, status, last_error, errors, last_ok_at FROM data_sources WHERE org_id = %(o)s AND enabled AND status IN ('disconnected', 'auth_failed', 'degraded')"):  # fmt: skip
        manual = r["status"] == "auth_failed"
        add("datasource_down", r["id"], r["name"], "medium" if r["status"] != "degraded" else "low", r["last_error"] or r["status"], "check_settings" if manual else "retry", None if manual else "recheck_datasource", "panels_empty", error=r["last_error"], failures=r["errors"], last_ok=r["last_ok_at"])  # fmt: skip
    for r in many("SELECT next_run, last_run, interval_seconds FROM monitoring_schedules WHERE org_id = %(o)s AND enabled AND next_run < now() - make_interval(secs => greatest(interval_seconds * 3, 600))"):  # fmt: skip
        add("monitoring_stopped", org_id, "monitoring", "high", "worker_stopped", "check_worker", "resume_monitoring", "outages_unseen", last=r["last_run"], planned=r["next_run"])  # fmt: skip
    for r in many("SELECT id, name, last_seen_at FROM collector_agents WHERE org_id = %(o)s AND revoked_at IS NULL AND enrolled_at IS NOT NULL AND (last_seen_at IS NULL OR last_seen_at < now() - interval '15 minutes')"):  # fmt: skip
        add("collector_offline", r["id"], r["name"], "high", "host_or_network", "check_collector_host", None, "outages_unseen", last=r["last_seen_at"])  # fmt: skip
    for r in many("SELECT id, name, last_seen FROM syslog_sources WHERE org_id = %(o)s AND enabled AND last_seen IS NOT NULL AND last_seen < now() - interval '1 hour'"):  # fmt: skip
        add("logs_stopped", r["id"], r["name"], "high", "device_or_network", "check_log_source", None, "attacks_unseen", last=r["last_seen"])  # fmt: skip
    lag = c.execute("SELECT (SELECT max(id) FROM syslog_messages WHERE org_id = %(o)s) - (SELECT syslog_cursor FROM analyzer_state WHERE org_id = %(o)s) AS n, (SELECT extract(epoch FROM now() - heartbeat_at)::int FROM analyzer_status WHERE id = 1) AS age", p).fetchone()  # fmt: skip
    if (lag["n"] or 0) > 20000:
        add("queue_backlog", org_id, "analyzer", "medium", "analyzer_slow", "check_worker", None, "attacks_late", waiting=lag["n"])  # fmt: skip
    if lag["age"] is not None and lag["age"] > 300:
        add("analyzer_stopped", org_id, "analyzer", "high", "worker_stopped", "check_worker", None, "attacks_unseen", seconds=lag["age"])  # fmt: skip
    for r in many("SELECT id, title, kind, due_on FROM calendar_items WHERE org_id = %(o)s AND done_at IS NULL AND kind IN ('certificate', 'license') AND due_on <= current_date + 14"):  # fmt: skip
        add("expiring", r["id"], r["title"], "high" if (r["due_on"] - now().date()).days <= 3 else "medium", "end_date", "renew", None, "service_stops", due=r["due_on"])  # fmt: skip
    for r in many("SELECT a.id, a.name, d.last_backup_at FROM asset_details d JOIN assets a ON a.org_id = d.org_id AND a.id = d.asset_id WHERE d.org_id = %(o)s AND d.last_backup_ok = false"):  # fmt: skip
        add("backup_failed", r["id"], r["name"], "high", "backup_system", "check_backup", None, "no_restore", last=r["last_backup_at"])  # fmt: skip
    return out


def pressure(member) -> list[dict]:
    """Disk and memory from Prometheus; silent when it is not connected or not shared with this organization."""
    try:
        servers = metrics.load(member)
    except HTTPException:
        return []
    out = []
    for s in servers:
        for key, limit in (("disk", 85), ("memory", 90)):
            if (s[key] or 0) >= limit:
                out.append({"key": f"{key}_pressure", "subject": f"{key}:{s['instance']}", "name": s["name"], "severity": "high" if s[key] >= 95 else "medium",
                    "cause": f"{key}_full", "advice": f"free_{key}", "action": None, "impact": "service_stops", "evidence": {"percent": s[key]}})  # fmt: skip
    return out


def policy(c, org_id) -> dict:
    row = c.execute("SELECT mode, stopped FROM recovery_policy WHERE org_id = %s", (org_id,)).fetchone()  # fmt: skip
    return row or {"mode": "recommend", "stopped": False}


def allowed(c, org_id, subject: str) -> str | None:
    """Why an action may not start now, or None."""
    rows = c.execute(
        "SELECT requested_at, state FROM recovery_runs WHERE org_id = %s AND subject = %s AND requested_at > now() - interval '24 hours' ORDER BY requested_at DESC",
        (org_id, subject),
    ).fetchall()
    if any(r["state"] in ("waiting", "running") for r in rows):
        return "already_running"
    tried = [r for r in rows if r["state"] != "rejected"]
    if len(tried) >= ATTEMPTS:
        return "too_many_attempts"
    if tried and now() - tried[0]["requested_at"] < COOLDOWN:
        return "cooldown"
    return None


@router.get("")
def overview(member: Member) -> dict:
    def work(c):
        runs = c.execute(
            """SELECT r.id, r.problem, r.subject, r.subject_name, r.action, r.action_version, r.state, r.automatic, r.evidence, r.steps, r.requested_at, r.finished_at,
                      q.username AS requested_by, d.username AS decided_by, r.requested_by = %s AS mine FROM recovery_runs r
               LEFT JOIN local_accounts q ON q.id = r.requested_by LEFT JOIN local_accounts d ON d.id = r.decided_by WHERE r.org_id = %s ORDER BY r.requested_at DESC LIMIT 100""",
            (member.actor_id, member.org_id),
        ).fetchall()
        rule, found = policy(c, member.org_id), problems(c, member.org_id)
        for item in found:
            item["blocked"] = allowed(c, member.org_id, item["subject"]) if item["action"] else None  # fmt: skip
        return {**rule, "problems": found, "runs": runs}

    got = database(work)
    got["problems"] += pressure(member)
    return {
        **got,
        "actions": [{"key": k, "version": v, "low_risk": low, "changes": text} for k, (v, low, text) in ACTIONS.items()],
        "limits": {"attempts": ATTEMPTS, "cooldown_minutes": 15, "patience_minutes": 5},
        "can_configure": member.can("monitoring", "configure") and member.can("approvals", "configure"),
        "can_request": member.can("monitoring", "configure"),
        "can_approve": member.can("approvals", "approve"),
    }  # fmt: skip


class Policy(Strict):
    mode: Literal["observe", "recommend", "approval", "low_risk"]
    stopped: bool = False


@router.put("/policy", status_code=204)
def set_policy(payload: Policy, member: Member) -> None:
    database(
        lambda c: c.execute(
            """INSERT INTO recovery_policy (org_id, mode, stopped, updated_by) VALUES (%s, %s, %s, %s) ON CONFLICT (org_id)
               DO UPDATE SET mode = EXCLUDED.mode, stopped = EXCLUDED.stopped, updated_by = EXCLUDED.updated_by, updated_at = now()""",
            (member.org_id, payload.mode, payload.stopped, member.actor_id),
        )
    )
    log(member, "automation", "healing.policy", f"Self-healing mode: {payload.mode}", level="security", stopped=payload.stopped)  # fmt: skip


@router.post("/stop", status_code=204)
def stop(member: Member) -> None:
    """Emergency stop: nothing new starts, whatever the mode, until an administrator turns it back on."""
    database(
        lambda c: c.execute(
            "INSERT INTO recovery_policy (org_id, stopped, updated_by) VALUES (%s, true, %s) ON CONFLICT (org_id) DO UPDATE SET stopped = true, updated_by = EXCLUDED.updated_by, updated_at = now()",
            (member.org_id, member.actor_id),
        )
    )
    log(member, "automation", "healing.stopped", "Self-healing stopped", level="security")  # fmt: skip


class RequestInput(Strict):
    key: str
    subject: str


def begin(c, org_id, item: dict, actor: UUID | None, automatic: bool) -> UUID:
    new = uuid4()
    evidence = {k: v if isinstance(v, int | float | bool | type(None)) else str(v) for k, v in item["evidence"].items()}  # fmt: skip
    c.execute(
        "INSERT INTO recovery_runs (org_id, id, problem, subject, subject_name, action, action_version, state, automatic, evidence, requested_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (org_id, new, item["key"], item["subject"], item["name"], item["action"], ACTIONS[item["action"]][0], "running" if automatic else "waiting", automatic, Jsonb(evidence), actor),
    )  # fmt: skip
    return new


@router.post("/requests", status_code=201)
def ask(payload: RequestInput, member: Member) -> dict:
    def work(c):
        c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"healing:{member.org_id}:{payload.subject}",))  # fmt: skip
        rule = policy(c, member.org_id)
        if rule["stopped"] or rule["mode"] in ("observe", "recommend"):
            raise fail(409, "mode_forbids")
        item = next((p for p in problems(c, member.org_id) if p["key"] == payload.key and p["subject"] == payload.subject), None)  # fmt: skip
        if not item or not item["action"]:
            raise fail(404, "not_found")
        why = allowed(c, member.org_id, payload.subject)
        if why:
            raise fail(409, why)
        return begin(c, member.org_id, item, member.actor_id, False)

    new = database(work)
    log(member, "automation", "healing.requested", payload.key, level="security")
    return {"id": new}


class Decision(Strict):
    approve: bool


@router.post("/requests/{run_id}/decision")
def decide(run_id: UUID, payload: Decision, member: Member) -> dict:
    def work(c):
        row = one(c, "recovery_runs", member.org_id, run_id, lock=True)
        if row["state"] != "waiting":
            raise fail(409, "already_decided")
        if row["requested_by"] == member.actor_id:
            raise fail(403, "own_request")
        if payload.approve and policy(c, member.org_id)["stopped"]:
            raise fail(409, "mode_forbids")
        state = "running" if payload.approve else "rejected"
        c.execute("UPDATE recovery_runs SET state = %s, decided_by = %s, finished_at = CASE WHEN %s THEN NULL ELSE now() END WHERE org_id = %s AND id = %s", (state, member.actor_id, payload.approve, member.org_id, run_id))  # fmt: skip
        return {**row, "state": state}

    row = database(work)
    log(member, "automation", "healing.decided", row["problem"], level="security", approved=payload.approve)  # fmt: skip
    return {"state": execute(row) if payload.approve else "rejected"}


def step(row: dict, state: str, *names: str) -> str:
    done = state not in ("running", "waiting")
    database(
        lambda c: c.execute(
            "UPDATE recovery_runs SET state = %s, steps = steps || %s, finished_at = CASE WHEN %s THEN now() END WHERE org_id = %s AND id = %s",
            (state, Jsonb([{"step": n, "at": now().isoformat()} for n in names]), done, row["org_id"], row["id"]),
        )
    )  # fmt: skip
    return state


def execute(row: dict) -> str:
    """Runs one known action and checks the result. Anything unexpected ends as failed, never as recovered."""
    org, action = row["org_id"], row["action"]
    if action not in ACTIONS or ACTIONS[action][0] != row["action_version"]:
        return step(row, "failed", "action_changed")
    try:
        if action == "retry_connector":
            source = database(lambda c: one(c, "connectors", org, UUID(row["subject"])))
            plugin = database(lambda c: engine.plugins(c, org)).get(source["plugin_id"])
            if not plugin or plugin["manifest"].mode != "pull" or not source["enabled"]:
                return step(row, "failed", "started", "cannot_retry")
            got = engine.synchronize(source, plugin["manifest"])
            return step(row, "failed" if "error" in got else "recovered", "started", "asked", got.get("error", "answered"))  # fmt: skip
        if action == "recheck_datasource":
            source = database(lambda c: one(c, "data_sources", org, UUID(row["subject"])))  # fmt: skip
            got = sources.check(source)
            sources.remember(org, source["id"], got)
            return step(row, "recovered" if got["error"] is None else "failed", "started", "connected" if got["error"] is None else got["error"])  # fmt: skip

        def resume(c):
            old = c.execute("SELECT next_run FROM monitoring_schedules WHERE org_id = %s AND enabled FOR UPDATE", (org,)).fetchone()  # fmt: skip
            if not old:
                raise fail(404, "not_found")
            c.execute("UPDATE monitoring_schedules SET next_run = now() WHERE org_id = %s", (org,))  # fmt: skip
            c.execute("UPDATE recovery_runs SET evidence = evidence || %s WHERE org_id = %s AND id = %s", (Jsonb({"before": old["next_run"].isoformat()}), org, row["id"]))  # fmt: skip

        database(resume)
        # The check itself is the worker's next run; `finish` looks for it.
        return step(row, "running", "started", "moved")
    except HTTPException as error:
        code = error.detail.get("code", "error") if isinstance(error.detail, dict) else "error"  # fmt: skip
        return step(row, "failed", "started", code)


def finish(row: dict) -> None:
    """Verification of an action whose effect comes later; without it the change is taken back."""

    def look(c):
        return c.execute("SELECT last_run FROM monitoring_schedules WHERE org_id = %s", (row["org_id"],)).fetchone()  # fmt: skip

    got = database(look)
    if got and got["last_run"] and got["last_run"] > row["requested_at"]:
        step(row, "recovered", "verified")
    elif now() - row["requested_at"] > PATIENCE:
        before = row["evidence"].get("before")
        if before:
            database(lambda c: c.execute("UPDATE monitoring_schedules SET next_run = %s WHERE org_id = %s", (before, row["org_id"])))  # fmt: skip
        step(row, "rolled_back", "no_effect", "restored")


def tend() -> None:
    """Worker step: finish what was started, then start the pre-approved low-risk actions."""
    for row in database(lambda c: c.execute("SELECT * FROM recovery_runs WHERE state = 'running' ORDER BY requested_at LIMIT 50").fetchall()):  # fmt: skip
        if row["action"] == "resume_monitoring":
            finish(row)
        elif now() - row["requested_at"] > PATIENCE:
            step(row, "failed", "timeout")
    for org in database(lambda c: c.execute("SELECT org_id FROM recovery_policy WHERE mode = 'low_risk' AND NOT stopped").fetchall()):  # fmt: skip

        def start(c, org_id=org["org_id"]):
            made = []
            for item in problems(c, org_id):
                if item["action"] and ACTIONS[item["action"]][1] and allowed(c, org_id, item["subject"]) is None:  # fmt: skip
                    made.append(begin(c, org_id, item, None, True))
            return [one(c, "recovery_runs", org_id, i) for i in made[:10]]

        for row in database(start):
            robot = Membership(actor_id=row["id"], org_id=row["org_id"], role="viewer", username="self-healing")  # fmt: skip
            state = execute(row)
            log(robot, "automation", "healing.automatic", f"{row['problem']}: {state}", level="security", subject=row["subject_name"])  # fmt: skip
