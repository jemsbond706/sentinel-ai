"""SOAR: the organization's own automation rules, and one place to see everything that runs on its own.

A rule is "when <trigger> at <severity> or worse, do <actions>". Triggers come from Nazar's data: attacks in the
firewall logs (per source address), devices that stop answering, new incidents and AI Firewall threats. Actions
stay inside Nazar or wait for a person:

- incident:      open an incident with the evidence (once per correlation key, like the AI agent).
- enrich:        look the attacker up in the downloaded blocklists and stored intelligence (no network call).
- playbook:      start a response playbook on the incident, so the team gets its checklist at once.
- notify:        mark the run for Telegram and the activity log.
- propose_block: prepare a block proposal for a public attacker address; an administrator approves it and applies
                 the commands (tier 2, see agent.py). Nazar never logs in to a device.

Every run is recorded with its steps, once per rule and subject, so a person can always see what happened and why.
The AI agent's worker evaluates the rules after its own correlation (agent.run_once).
"""

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import playbooks, threat_intel
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/automation",
    tags=["automation"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

WINDOW_MINUTES = 15
MAX_RULES = 50
SEVERITIES = ("low", "medium", "high", "critical")
RANK = {"information": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
Trigger = Literal["attack", "device_down", "incident", "ai_threat"]
Action = Literal["incident", "enrich", "playbook", "notify", "propose_block"]
# Actions that make sense per trigger: an incident trigger already has its incident; a block needs an attacker.
ALLOWED: dict[str, set[str]] = {
    "attack": {"incident", "enrich", "playbook", "notify", "propose_block"},
    "device_down": {"incident", "playbook", "notify"},
    "incident": {"playbook", "notify"},
    "ai_threat": {"incident", "playbook", "notify"},
}

# Ready-made rules people can start from (the web shows them in their language).
TEMPLATES = [
    {
        "key": "critical_attack",
        "trigger": "attack",
        "min_severity": "critical",
        "min_events": 1,
        "actions": ["incident", "enrich", "notify", "propose_block"],
        "playbook": None,
    },
    {
        "key": "brute_force",
        "trigger": "attack",
        "min_severity": "high",
        "min_events": 20,
        "actions": ["incident", "enrich", "playbook", "propose_block"],
        "playbook": "account",
    },
    {
        "key": "device_down",
        "trigger": "device_down",
        "min_severity": "high",
        "min_events": 1,
        "actions": ["incident", "notify"],
        "playbook": None,
    },
    {
        "key": "critical_incident",
        "trigger": "incident",
        "min_severity": "critical",
        "min_events": 1,
        "actions": ["notify"],
        "playbook": None,
    },
    {
        "key": "ai_threat",
        "trigger": "ai_threat",
        "min_severity": "high",
        "min_events": 1,
        "actions": ["incident", "notify"],
        "playbook": None,
    },
]


class RuleInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=3, max_length=120)
    trigger: Trigger
    min_severity: Literal["low", "medium", "high", "critical"] = "high"
    min_events: int = Field(default=3, ge=1, le=10000)
    actions: list[Action] = Field(min_length=1, max_length=5)
    playbook: str | None = Field(default=None, max_length=60)
    enabled: bool = True

    @model_validator(mode="after")
    def consistent(self):
        if len(set(self.actions)) != len(self.actions):
            raise ValueError("duplicate action")
        if not set(self.actions) <= ALLOWED[self.trigger]:
            raise ValueError("action not available for this trigger")
        if "playbook" in self.actions:
            if self.playbook not in playbooks.PLAYBOOKS:
                raise ValueError("unknown playbook")
        else:
            self.playbook = None
        return self


class Toggle(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


# ---------------------------------------------------------------------------------------------------------
# Subjects: what a trigger sees in the last WINDOW_MINUTES (or `minutes` for a dry run).


def subjects(
    connection, org_id, rule: dict, minutes: int = WINDOW_MINUTES
) -> list[dict]:
    """Each subject: key (dedup), title, severity, and for attacks the source address."""
    floor = RANK[rule["min_severity"]]
    window = {"o": org_id, "m": minutes}
    with connection.cursor(row_factory=dict_row) as cursor:
        if rule["trigger"] == "attack":
            rows = cursor.execute(
                """SELECT host(src_ip) AS ip, count(*) AS events, coalesce(sum(repeats), 0) AS repeats,
                          max(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                                            WHEN 'low' THEN 1 ELSE 0 END) AS rank,
                          (array_agg(DISTINCT name))[1:5] AS names, max(src_country) AS country,
                          (array_agg(vendor) FILTER (WHERE vendor IS NOT NULL))[1] AS vendor
                   FROM security_events
                   WHERE org_id = %(o)s AND family = 'attack' AND src_ip IS NOT NULL
                     AND occurred_at > now() - make_interval(mins => %(m)s)
                   GROUP BY src_ip ORDER BY rank DESC, events DESC LIMIT 200""",
                window,
            ).fetchall()
            today = datetime.now(UTC).strftime("%Y-%m-%d")
            return [
                {
                    "key": f"attack:{r['ip']}:{today}",
                    "related": [f"attack:{r['ip']}"],  # the AI agent's correlation key
                    "ip": r["ip"],
                    "title": f"Attacks from {r['ip']}: {', '.join(n for n in r['names'] if n)[:100]}",
                    "severity": SEVERITIES[max(r["rank"], 1) - 1],
                    "detail": f"{r['events']} event(s), {r['repeats']} repeat(s)"
                    + (f", {r['country']}" if r["country"] else ""),
                    "vendor": r["vendor"],
                }
                for r in rows
                if r["rank"] >= floor and r["events"] >= rule["min_events"]
            ]
        if rule["trigger"] == "device_down":
            rows = cursor.execute(
                """SELECT id, device_name, opened_at FROM monitoring_alerts
                   WHERE org_id = %(o)s AND resolved_at IS NULL
                     AND opened_at > now() - make_interval(mins => %(m)s)
                   ORDER BY opened_at DESC LIMIT 200""",
                window,
            ).fetchall()
            return [
                {
                    "key": f"alert:{r['id']}",
                    "title": f"Device not answering: {r['device_name']}",
                    "severity": "high",
                    "detail": f"since {r['opened_at']:%Y-%m-%d %H:%M %Z}",
                }
                for r in rows
            ]
        if rule["trigger"] == "incident":
            rows = cursor.execute(
                """SELECT id, seq, title, severity FROM incidents
                   WHERE org_id = %(o)s AND status NOT IN ('resolved', 'closed')
                     AND created_at > now() - make_interval(mins => %(m)s)
                   ORDER BY created_at DESC LIMIT 200""",
                window,
            ).fetchall()
            return [
                {
                    "key": f"incident:{r['id']}",
                    "incident_id": r["id"],
                    "title": f"INC-{r['seq']:04d} {r['title']}",
                    "severity": r["severity"],
                    "detail": "",
                }
                for r in rows
                if RANK.get(r["severity"], 0) >= floor
            ]
        rows = cursor.execute(
            """SELECT id, title, severity, category FROM ai_events
               WHERE org_id = %(o)s AND status = 'open' AND NOT is_demo
                 AND created_at > now() - make_interval(mins => %(m)s)
               ORDER BY created_at DESC LIMIT 200""",
            window,
        ).fetchall()
        return [
            {
                "key": f"ai:{r['id']}",
                "title": f"AI threat ({r['category']}): {r['title']}",
                "severity": r["severity"],
                "detail": "",
            }
            for r in rows
            if RANK.get(r["severity"], 0) >= floor
        ]


# ---------------------------------------------------------------------------------------------------------
# Running a rule on one subject.


def act(
    connection, org_id, rule: dict, subject: dict
) -> tuple[str, list[dict], UUID | None]:
    from .agent import (
        is_public,
        open_incident,
    )  # the agent imports this module; import late

    steps: list[dict] = []
    incident_id: UUID | None = subject.get("incident_id")
    known = None
    for action in rule["actions"]:
        try:
            if action == "incident":
                # Reuse an open incident for the same thing (the AI agent's, or this rule's) instead of a duplicate.
                key = f"rule:{rule['id']}:{subject['key']}"
                existing = connection.execute(
                    """SELECT id, seq FROM incidents
                       WHERE org_id = %s AND correlation_key = ANY(%s) AND status NOT IN ('resolved', 'closed')
                       ORDER BY created_at LIMIT 1""",
                    (org_id, [key, *subject.get("related", [])]),
                ).fetchone()
                if existing:
                    incident_id = existing[0]
                    steps.append(
                        {
                            "action": action,
                            "result": "skipped",
                            "detail": f"INC-{existing[1]:04d} already open",
                        }
                    )
                    continue
                incident_id = (
                    open_incident(
                        connection,
                        org_id,
                        key,
                        subject["title"],
                        f'Opened by automation rule "{rule["name"]}".\n{subject["detail"]}',
                        subject["severity"],
                        [],
                    )
                    or incident_id
                )
                steps.append({"action": action, "result": "done", "detail": ""})
            elif action == "enrich":
                ip = subject.get("ip")
                public = bool(ip and is_public(ip))
                known = (
                    threat_intel.lookup(connection, ip, online=False)
                    if public
                    else None
                )
                if not public:
                    detail = "internal or unknown"
                else:
                    detail = threat_intel.short(known) or "no record"
                steps.append({"action": action, "result": "done", "detail": detail})
            elif action == "playbook":
                if not incident_id:
                    steps.append(
                        {"action": action, "result": "skipped", "detail": "no incident"}
                    )
                    continue
                connection.execute(
                    """INSERT INTO incident_playbooks (org_id, incident_id, playbook, started_by)
                       VALUES (%s, %s, %s, NULL) ON CONFLICT DO NOTHING""",
                    (org_id, incident_id, rule["playbook"]),
                )
                steps.append(
                    {"action": action, "result": "done", "detail": rule["playbook"]}
                )
            elif action == "notify":
                write_event(
                    org_id,
                    "security",
                    "automation.fired",
                    f'Automation "{rule["name"]}": {subject["title"]}'[:300],
                    level="security",
                    actor="nazar-soar",
                    details={"rule": str(rule["id"]), "subject": subject["key"]},
                )
                steps.append({"action": action, "result": "done", "detail": ""})
            elif action == "propose_block":
                ip = subject.get("ip")
                if not ip or not is_public(ip):
                    steps.append(
                        {
                            "action": action,
                            "result": "skipped",
                            "detail": "internal address: investigate",
                        }
                    )
                    continue
                if known and known.get("verdict") == "benign":
                    steps.append(
                        {
                            "action": action,
                            "result": "skipped",
                            "detail": "known benign service",
                        }
                    )
                    continue
                inserted = connection.execute(
                    """INSERT INTO agent_proposals (org_id, id, kind, target, vendor, incident_id, reason)
                       VALUES (%s, %s, 'block_ip', %s, %s, %s, %s)
                       ON CONFLICT (org_id, kind, target) WHERE state IN ('pending', 'approved') DO NOTHING
                       RETURNING 1""",
                    (
                        org_id,
                        uuid4(),
                        ip,
                        subject.get("vendor"),
                        incident_id,
                        f'Automation "{rule["name"]}": {subject["detail"]}'[:500],
                    ),
                ).fetchone()
                steps.append(
                    {
                        "action": action,
                        "result": "waiting" if inserted else "skipped",
                        "detail": "" if inserted else "already proposed",
                    }
                )
        except psycopg.Error as error:
            steps.append(
                {"action": action, "result": "failed", "detail": type(error).__name__}
            )
    results = {s["result"] for s in steps}
    status = (
        "failed"
        if results == {"failed"}
        else "partial"
        if "failed" in results
        else "waiting_approval"
        if "waiting" in results
        else "done"
    )
    return status, steps, incident_id


def run_rules(connection, org_id) -> int:
    """Evaluate every enabled rule of one organization. Returns the number of new runs."""
    with connection.cursor(row_factory=dict_row) as cursor:
        rules = cursor.execute(
            "SELECT * FROM automation_rules WHERE org_id = %s AND enabled ORDER BY created_at",
            (org_id,),
        ).fetchall()
    fired = 0
    for rule in rules:
        for subject in subjects(connection, org_id, rule):
            claimed = connection.execute(
                """INSERT INTO automation_runs (org_id, rule_id, subject, status)
                   VALUES (%s, %s, %s, 'done') ON CONFLICT DO NOTHING RETURNING id""",
                (org_id, rule["id"], subject["key"]),
            ).fetchone()
            if not claimed:
                continue
            status, steps, incident_id = act(connection, org_id, rule, subject)
            connection.execute(
                "UPDATE automation_runs SET status = %s, steps = %s, incident_id = %s WHERE org_id = %s AND id = %s",
                (status, Jsonb(steps), incident_id, org_id, claimed[0]),
            )
            connection.execute(
                """UPDATE automation_rules SET fired = fired + 1, last_fired_at = now()
                   WHERE org_id = %s AND id = %s""",
                (org_id, rule["id"]),
            )
            fired += 1
    return fired


# ---------------------------------------------------------------------------------------------------------
# API


def unavailable(error: Exception):
    raise HTTPException(503, "Service temporarily unavailable") from error


def shaped(rule: dict) -> dict:
    return {
        **rule,
        "id": str(rule["id"]),
        "created_by": str(rule["created_by"]) if rule["created_by"] else None,
    }


@router.get("")
def overview(member: Member) -> dict:
    """Rules, recent runs, everything waiting for a person, and the state of every automated channel."""
    o = {"o": member.org_id}
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            rules = cursor.execute(
                """SELECT org_id, id, name, enabled, trigger, min_severity, min_events, actions, playbook,
                          created_by, created_at, updated_at, last_fired_at, fired
                   FROM automation_rules WHERE org_id = %(o)s ORDER BY created_at""",
                o,
            ).fetchall()
            runs = cursor.execute(
                """SELECT r.id, r.rule_id, a.name AS rule, r.subject, r.started_at, r.status, r.steps, r.incident_id,
                          i.seq AS incident_seq
                   FROM automation_runs r JOIN automation_rules a ON a.org_id = r.org_id AND a.id = r.rule_id
                   LEFT JOIN incidents i ON i.org_id = r.org_id AND i.id = r.incident_id
                   WHERE r.org_id = %(o)s ORDER BY r.started_at DESC LIMIT 30""",
                o,
            ).fetchall()
            waiting = cursor.execute(
                """SELECT
                     (SELECT count(*) FROM agent_proposals WHERE org_id = %(o)s AND state = 'pending') AS block_proposals,
                     (SELECT count(*) FROM scope_authorizations WHERE org_id = %(o)s AND state = 'draft') AS scope_drafts,
                     (SELECT count(*) FROM incidents WHERE org_id = %(o)s AND status = 'open') AS incidents_untriaged,
                     (SELECT count(*) FROM monitoring_alerts WHERE org_id = %(o)s AND resolved_at IS NULL
                        AND acknowledged_at IS NULL) AS alerts_unacknowledged,
                     (SELECT count(*) FROM ai_events WHERE org_id = %(o)s AND status = 'open' AND NOT is_demo) AS ai_threats,
                     (SELECT count(*) FROM pentest_findings WHERE org_id = %(o)s AND status = 'draft') AS findings_to_confirm""",
                o,
            ).fetchone()
            channels = cursor.execute(
                """SELECT
                     (SELECT count(*) FROM collector_agents WHERE org_id = %(o)s AND state = 'active') AS collectors,
                     (SELECT count(*) FROM collector_agents WHERE org_id = %(o)s AND state = 'active'
                        AND last_seen_at > now() - interval '10 minutes') AS collectors_alive,
                     (SELECT count(*) FROM syslog_sources WHERE org_id = %(o)s AND enabled) AS log_sources,
                     (SELECT count(*) FROM syslog_sources WHERE org_id = %(o)s AND enabled
                        AND last_seen > now() - interval '15 minutes') AS log_sources_alive,
                     (SELECT count(*) FROM assets WHERE org_id = %(o)s) AS devices,
                     (SELECT count(*) FROM telegram_links t JOIN memberships m ON m.account_id = t.account_id
                        WHERE m.org_id = %(o)s) AS telegram_chats,
                     (SELECT count(*) FROM web_scans WHERE org_id = %(o)s AND requested_at > now() - interval '30 days') AS web_scans_30d,
                     EXISTS (SELECT 1 FROM ai_settings WHERE org_id = %(o)s) AS ai_configured,
                     (SELECT mode FROM ai_firewall_policy WHERE org_id = %(o)s) AS ai_firewall_mode,
                     (SELECT count(*) FROM agent_proposals WHERE org_id = %(o)s
                        AND created_at > now() - interval '7 days') AS agent_proposals_7d,
                     (SELECT count(*) FROM incidents WHERE org_id = %(o)s AND origin = 'agent'
                        AND created_at > now() - interval '7 days') AS agent_incidents_7d""",
                o,
            ).fetchone()
            stats = cursor.execute(
                """SELECT count(*) FILTER (WHERE started_at > now() - interval '24 hours') AS runs_24h,
                          count(*) FILTER (WHERE status = 'waiting_approval') AS waiting,
                          count(*) FILTER (WHERE status IN ('failed', 'partial')
                                           AND started_at > now() - interval '7 days') AS failed_7d
                   FROM automation_runs WHERE org_id = %(o)s""",
                o,
            ).fetchone()
    except psycopg.Error as error:
        unavailable(error)
    for run in runs:
        run["rule_id"] = str(run["rule_id"])
        run["incident_id"] = str(run["incident_id"]) if run["incident_id"] else None
    return {
        "role": member.role,
        "rules": [shaped(r) for r in rules],
        "runs": runs,
        "waiting": waiting,
        "channels": channels,
        "stats": {
            **stats,
            "rules": len(rules),
            "enabled": sum(r["enabled"] for r in rules),
        },
        "templates": TEMPLATES,
        "playbooks": [
            {"key": p["key"], "title": p["title"]} for p in playbooks.catalog()
        ],
        "allowed": {k: sorted(v) for k, v in ALLOWED.items()},
    }


@router.post("/rules", status_code=201)
def create_rule(payload: RuleInput, member: Admin) -> dict:
    rule_id = uuid4()
    try:
        with connect_postgres() as connection:
            count = connection.execute(
                "SELECT count(*) FROM automation_rules WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()[0]
            if count >= MAX_RULES:
                raise HTTPException(409, {"code": "too_many_rules"})
            connection.execute(
                """INSERT INTO automation_rules (org_id, id, name, enabled, trigger, min_severity, min_events,
                                                 actions, playbook, created_by)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    member.org_id,
                    rule_id,
                    payload.name,
                    payload.enabled,
                    payload.trigger,
                    payload.min_severity,
                    payload.min_events,
                    payload.actions,
                    payload.playbook,
                    member.actor_id,
                ),
            )
    except psycopg.errors.UniqueViolation as error:
        raise HTTPException(409, {"code": "name_taken"}) from error
    except psycopg.Error as error:
        unavailable(error)
    write_event(
        member.org_id,
        "automation",
        "automation.rule_created",
        f'Automation rule "{payload.name}" created',
        actor=member.username,
        details={"trigger": payload.trigger, "actions": payload.actions},
    )
    return {"id": str(rule_id)}


@router.post("/rules/{rule_id}/enabled")
def toggle_rule(rule_id: UUID, payload: Toggle, member: Admin) -> dict:
    try:
        with connect_postgres() as connection:
            row = connection.execute(
                """UPDATE automation_rules SET enabled = %s, updated_at = now()
                   WHERE org_id = %s AND id = %s RETURNING name""",
                (payload.enabled, member.org_id, rule_id),
            ).fetchone()
    except psycopg.Error as error:
        unavailable(error)
    if not row:
        raise HTTPException(404, {"code": "unknown_rule"})
    write_event(
        member.org_id,
        "automation",
        "automation.rule_" + ("enabled" if payload.enabled else "disabled"),
        f'Automation rule "{row[0]}" {"enabled" if payload.enabled else "disabled"}',
        actor=member.username,
    )
    return {"ok": True}


@router.delete("/rules/{rule_id}")
def delete_rule(rule_id: UUID, member: Admin) -> dict:
    try:
        with connect_postgres() as connection:
            row = connection.execute(
                "DELETE FROM automation_rules WHERE org_id = %s AND id = %s RETURNING name",
                (member.org_id, rule_id),
            ).fetchone()
    except psycopg.Error as error:
        unavailable(error)
    if not row:
        raise HTTPException(404, {"code": "unknown_rule"})
    write_event(
        member.org_id,
        "automation",
        "automation.rule_deleted",
        f'Automation rule "{row[0]}" deleted',
        actor=member.username,
    )
    return {"ok": True}


@router.post("/preview")
def preview(payload: RuleInput, member: Member) -> dict:
    """Dry run: what this rule would have fired on in the last 24 hours. Nothing is written."""
    rule = {**payload.model_dump(), "id": "preview"}
    try:
        with connect_postgres() as connection:
            found = subjects(connection, member.org_id, rule, minutes=24 * 60)
    except psycopg.Error as error:
        unavailable(error)
    return {
        "matches": len(found),
        "examples": [
            {"title": s["title"], "severity": s["severity"]} for s in found[:5]
        ],
    }
