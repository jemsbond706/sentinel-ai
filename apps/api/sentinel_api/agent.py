"""Nazar AI agent: correlates SIEM events, opens incidents itself and proposes actions for a person to approve.

Autonomy follows the owner's three tiers (docs/AI_AGENT.md):
- Tier 1, automatic: read events, correlate, open incidents with evidence and MITRE techniques, note recoveries.
- Tier 2, a person approves: blocking an attacker's address. The agent writes the proposal and the exact
  commands for the organization's firewall; an administrator approves or rejects it, applies the commands
  and marks it applied. The agent never logs in to a device and holds no device credentials.
- Tier 3, never: closing incidents, changing its own rules or permissions, touching anything out of scope.

Rules are deterministic and explained in every incident, so a person can always see why the agent acted.
"""

import re
from ipaddress import ip_address
from typing import Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from . import assessment, automation, mitre, threat_intel
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

ATTACK_WINDOW_MINUTES = 15
MIN_EVENTS = 3
MIN_REPEATS = 100
PROBLEM_OPEN_MINUTES = 10
PROPOSAL_TTL_HOURS = 24
SEVERITY_RANK = {"information": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
INCIDENT_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "information": "low",
}
TECHNIQUE_WORDS = (
    (("flood", "dos", "ddos", "anomaly"), "T1498"),
    (("scan", "sweep", "probe"), "T1595"),
    (("brute", "password", "login"), "T1110"),
    (
        ("exploit", "rce", "injection", "overflow", "vulnerability", "traversal"),
        "T1190",
    ),
)


def log(message: str) -> None:
    from .analyzer import log as analyzer_log

    analyzer_log(f"agent {message}")


def techniques_for(names: list[str]) -> list[str]:
    text = " ".join(names).lower()
    found = [
        technique
        for words, technique in TECHNIQUE_WORDS
        # A word must start a token: "rce" in "force" is not code execution, "udp_flood" is a flood.
        if any(re.search(rf"(?<![a-z]){word}", text) for word in words)
    ]
    try:
        return mitre.normalize(found)
    except ValueError:
        return []


def is_public(ip: str) -> bool:
    try:
        return ip_address(ip).is_global
    except ValueError:
        return False


def open_incident(
    connection,
    org_id,
    key: str,
    title: str,
    description: str,
    severity: str,
    techniques: list[str],
) -> UUID | None:
    """Tier 1: create an incident unless one is already open for this correlation key."""
    incident_id = uuid4()
    row = connection.execute(
        """INSERT INTO incidents (org_id, id, title, description, severity, techniques, origin, correlation_key)
           VALUES (%s, %s, %s, %s, %s, %s, 'agent', %s)
           ON CONFLICT (org_id, correlation_key) WHERE correlation_key IS NOT NULL
             AND status NOT IN ('resolved', 'closed') DO NOTHING
           RETURNING seq""",
        (
            org_id,
            incident_id,
            title[:160],
            description[:4000],
            severity,
            techniques,
            key,
        ),
    ).fetchone()
    if not row:
        return None
    connection.execute(
        """INSERT INTO incident_events (org_id, incident_id, actor_id, kind, detail)
           VALUES (%s, %s, NULL, 'created', %s)""",
        (
            org_id,
            incident_id,
            "Opened automatically by the Nazar AI agent (tier 1). "
            + description[:1800],
        ),
    )
    return incident_id


def correlate_attacks(connection, org_id) -> int:
    rows = connection.execute(
        """SELECT host(src_ip), count(*), coalesce(sum(repeats), 0),
                  max(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END),
                  array_agg(DISTINCT name), array_agg(DISTINCT vendor) FILTER (WHERE vendor IS NOT NULL),
                  max(src_country), min(occurred_at), max(occurred_at),
                  array_agg(DISTINCT coalesce(host(dst_ip), '')) FILTER (WHERE dst_ip IS NOT NULL)
           FROM security_events
           WHERE org_id = %s AND family = 'attack' AND src_ip IS NOT NULL
             AND occurred_at > now() - make_interval(mins => %s)
           GROUP BY src_ip""",
        (org_id, ATTACK_WINDOW_MINUTES),
    ).fetchall()
    opened = 0
    for (
        ip,
        events,
        repeats,
        rank,
        names,
        vendors,
        country,
        first,
        last,
        targets,
    ) in rows:
        if rank < 3:
            continue
        public = is_public(ip)
        known = threat_intel.lookup(connection, ip, online=False) if public else None
        listed = bool(known and any(f["strong"] for f in known["feeds"]))
        # A high/critical attack from an address on a strong blocklist (Spamhaus DROP, botnet C2) is enough.
        if events < MIN_EVENTS and repeats < MIN_REPEATS and not listed:
            continue
        severity = "critical" if rank == 4 or listed else "high"
        names = sorted(n for n in names if n)[:5]
        vendor = (vendors or [None])[0]
        benign = bool(known and known["verdict"] == "benign")
        intel_line = threat_intel.short(known)
        description = (
            f"Rule: {events} high/critical attack events or {repeats} repeats from one address within "
            f"{ATTACK_WINDOW_MINUTES} minutes (threshold {MIN_EVENTS} events or {MIN_REPEATS} repeats).\n"
            f"Attacker: {ip}"
            + (f" ({country})" if country else "")
            + ("" if public else " — internal address")
            + "\n"
            f"Attacks: {', '.join(names)}\nReported by: {vendor or 'firewall'}\n"
            f"Targets: {len(targets or [])} address(es)\nFirst seen: {first:%Y-%m-%d %H:%M:%S %Z}; "
            f"last seen: {last:%Y-%m-%d %H:%M:%S %Z}\n"
            + (
                f"Threat intelligence: {intel_line} (verdict: {known['verdict']})\n"
                if intel_line
                else ""
            )
            + (
                "Known benign service (GreyNoise): check before blocking; no block proposal."
                if benign
                else "Proposed action: block this address on the firewall (waiting for an administrator's approval)."
                if public
                else "Internal address: the host may be infected or misused. Investigate it; no automatic block."
            )
        )
        incident_id = open_incident(
            connection,
            org_id,
            f"attack:{ip}",
            f"Repeated attacks from {ip}: {', '.join(names)[:100]}",
            description,
            severity,
            techniques_for(names),
        )
        if not incident_id:
            continue
        opened += 1
        write_event(
            org_id,
            "security",
            "agent.incident",
            f"AI agent opened an incident for repeated attacks from {ip}",
            level="security",
            actor="nazar-ai",
            details={"ip": ip, "events": events, "repeats": repeats},
        )
        if public and not benign:
            connection.execute(
                """INSERT INTO agent_proposals (org_id, id, kind, target, vendor, incident_id, reason)
                   VALUES (%s, %s, 'block_ip', %s, %s, %s, %s)
                   ON CONFLICT (org_id, kind, target) WHERE state IN ('pending', 'approved') DO NOTHING""",
                (
                    org_id,
                    uuid4(),
                    ip,
                    vendor,
                    incident_id,
                    (
                        f"{events} attack events ({', '.join(names)[:200]}) from {ip} in {ATTACK_WINDOW_MINUTES} min"
                        + (f"; {intel_line}" if intel_line else "")
                    )[:500],
                ),
            )
    return opened


def watch_device_problems(connection, org_id) -> int:
    """Tier 1: a device problem not recovered within PROBLEM_OPEN_MINUTES becomes an incident."""
    rows = connection.execute(
        """SELECT e.category, e.subject, e.source_id, s.name, e.severity, e.message, e.occurred_at, e.vendor
           FROM security_events e LEFT JOIN syslog_sources s ON s.org_id = e.org_id AND s.id = e.source_id
           WHERE e.org_id = %s AND e.family = 'system' AND e.state = 'problem'
             AND e.severity IN ('critical', 'high') AND e.category NOT IN ('reboot', 'config', 'auth')
             AND e.occurred_at BETWEEN now() - interval '1 day' AND now() - make_interval(mins => %s)
             AND NOT EXISTS (
               SELECT 1 FROM security_events r WHERE r.org_id = e.org_id AND r.family = 'system'
                 AND r.state = 'recovered' AND r.category = e.category
                 AND r.source_id IS NOT DISTINCT FROM e.source_id AND r.subject IS NOT DISTINCT FROM e.subject
                 AND r.id > e.id)""",
        (org_id, PROBLEM_OPEN_MINUTES),
    ).fetchall()
    opened = 0
    for (
        category,
        subject,
        source_id,
        source,
        severity,
        message,
        occurred,
        vendor,
    ) in rows:
        key = f"system:{source_id}:{category}:{subject or ''}"
        where = source or "a device"
        what = f"{category}{f' {subject}' if subject else ''}"
        description = (
            f"Rule: a {severity} device problem not recovered within {PROBLEM_OPEN_MINUTES} minutes.\n"
            f"Device: {where}"
            + (f" ({vendor})" if vendor else "")
            + f"\nProblem: {what}\n"
            f"Since: {occurred:%Y-%m-%d %H:%M:%S %Z}\nDevice message: {message[:400]}\n"
            "The agent will add a note when the device reports recovery; a person resolves the incident."
        )
        if open_incident(
            connection,
            org_id,
            key,
            f"Device problem on {where}: {what}"[:160],
            description,
            INCIDENT_SEVERITY[severity],
            [],
        ):
            opened += 1
            write_event(
                org_id,
                "security",
                "agent.incident",
                f"AI agent opened an incident: {what} on {where}",
                level="warning",
                actor="nazar-ai",
            )
    return opened


def note_recoveries(connection, org_id) -> None:
    """Tier 1: say on the incident that the device recovered (closing stays with a person)."""
    rows = connection.execute(
        """SELECT i.id, r.occurred_at, r.message FROM incidents i
           JOIN LATERAL (
             SELECT e.occurred_at, e.message FROM security_events e
             WHERE e.org_id = i.org_id AND e.family = 'system' AND e.state = 'recovered'
               AND i.correlation_key = 'system:' || coalesce(e.source_id::text, 'None') || ':' || e.category
                                       || ':' || coalesce(e.subject, '')
               AND e.occurred_at > i.created_at
             ORDER BY e.id DESC LIMIT 1) r ON true
           WHERE i.org_id = %s AND i.origin = 'agent' AND i.status NOT IN ('resolved', 'closed')
             AND i.correlation_key LIKE 'system:%%'
             AND NOT EXISTS (SELECT 1 FROM incident_events n WHERE n.org_id = i.org_id AND n.incident_id = i.id
                             AND n.kind = 'note' AND n.actor_id IS NULL AND n.detail LIKE 'Device reports recovery%%')""",
        (org_id,),
    ).fetchall()
    for incident_id, occurred, message in rows:
        connection.execute(
            """INSERT INTO incident_events (org_id, incident_id, actor_id, kind, detail)
               VALUES (%s, %s, NULL, 'note', %s)""",
            (
                org_id,
                incident_id,
                f"Device reports recovery at {occurred:%Y-%m-%d %H:%M:%S %Z}: {message[:300]}. "
                "Check and resolve the incident if the service is back (Nazar AI agent).",
            ),
        )


def expire_proposals(connection, org_id) -> None:
    connection.execute(
        """UPDATE agent_proposals SET state = 'expired'
           WHERE org_id = %s AND state = 'pending' AND created_at < now() - make_interval(hours => %s)""",
        (org_id, PROPOSAL_TTL_HOURS),
    )


def run_once() -> None:
    with connect_postgres() as connection:
        orgs = [
            r[0]
            for r in connection.execute(
                "SELECT DISTINCT org_id FROM analyzer_state"
            ).fetchall()
        ]
    for org_id in orgs:
        with connect_postgres() as connection:
            opened = correlate_attacks(connection, org_id) + watch_device_problems(
                connection, org_id
            )
            note_recoveries(connection, org_id)
            expire_proposals(connection, org_id)
        with connect_postgres() as connection:
            fired = automation.run_rules(connection, org_id)
        if opened:
            log(f"opened {opened} incident(s)")
        if fired:
            log(f"automation: {fired} rule run(s)")
    # Continuous assessment covers every organization, also those without syslog.
    with connect_postgres() as connection:
        assessed = assessment.run_due(connection)
    if assessed:
        log(f"assessment: {assessed} organization(s) re-assessed")


# ---------- firewall commands for an approved block (shown to people, never executed by Nazar) ----------


def block_commands(ip: str, ref: str) -> dict[str, str]:
    name = "nazar-block-" + ip.replace(":", "-")
    return {
        "FortiGate": (
            "config firewall address\n"
            f'    edit "{name}"\n'
            f"        set subnet {ip}/{128 if ':' in ip else 32}\n"
            f'        set comment "Nazar {ref}"\n'
            "    next\nend\n"
            "config firewall addrgrp\n"
            '    edit "nazar-blocklist"\n'
            f'        append member "{name}"\n'
            "    next\nend\n"
            "# One time: a deny policy (or local-in policy) with source = nazar-blocklist."
        ),
        "Palo Alto": (
            f"set address {name} ip-netmask {ip}\n"
            f"set address-group nazar-blocklist static {name}\n"
            "commit\n"
            "# One time: a deny rule with source address-group nazar-blocklist."
        ),
        "Cisco ASA": f"shun {ip}\n# Lasts until 'no shun {ip}' or a reload; add to an ACL for a permanent block.",
        "MikroTik": (
            f'/ip firewall address-list add list=nazar-blocklist address={ip} timeout=7d comment="Nazar {ref}"\n'
            "# One time: /ip firewall raw add chain=prerouting src-address-list=nazar-blocklist action=drop"
        ),
        "Linux (nftables)": (
            f"nft add element inet filter nazar_blocklist {{ {ip} }}\n"
            "# One time: nft add set inet filter nazar_blocklist { type ipv4_addr; flags timeout; } and a drop rule."
        ),
    }


def vendor_first(commands: dict[str, str], vendor: str | None) -> list[dict]:
    order = sorted(
        commands,
        key=lambda v: (
            0 if vendor and vendor.lower().startswith(v.lower().split()[0]) else 1
        ),
    )
    return [{"vendor": v, "commands": commands[v]} for v in order]


# ---------- API ----------

router = APIRouter(
    prefix="/agent",
    tags=["agent"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=500)


PROPOSAL_FIELDS = """p.id, p.kind, p.target, p.vendor, p.reason, p.state, p.created_at, p.decided_at, p.applied_at,
    p.note, p.incident_id, i.seq AS incident_seq, decider.username AS decided_by, applier.username AS applied_by"""
PROPOSAL_JOINS = """LEFT JOIN incidents i ON i.org_id = p.org_id AND i.id = p.incident_id
    LEFT JOIN local_accounts decider ON decider.id = p.decided_by
    LEFT JOIN local_accounts applier ON applier.id = p.applied_by"""


def shaped(row: dict) -> dict:
    ref = f"INC-{row['incident_seq']:04d}" if row.get("incident_seq") else "agent"
    out = {**row, "incident_ref": ref if row.get("incident_seq") else None}
    if row["kind"] == "block_ip" and row["state"] in ("approved", "applied"):
        out["commands"] = vendor_first(
            block_commands(row["target"], ref), row.get("vendor")
        )
    return out


@router.get("")
def overview(member: Member) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            proposals = cursor.execute(
                f"""SELECT {PROPOSAL_FIELDS} FROM agent_proposals p {PROPOSAL_JOINS}
                    WHERE p.org_id = %s ORDER BY (p.state = 'pending') DESC, p.created_at DESC LIMIT 50""",
                (member.org_id,),
            ).fetchall()
            incidents = cursor.execute(
                """SELECT id, seq, title, severity, status, created_at FROM incidents
                   WHERE org_id = %s AND origin = 'agent' ORDER BY created_at DESC LIMIT 20""",
                (member.org_id,),
            ).fetchall()
            from .siem import analyzer

            status = analyzer(cursor)
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    return {
        "proposals": [shaped(p) for p in proposals],
        "incidents": [{**i, "ref": f"INC-{i['seq']:04d}"} for i in incidents],
        "analyzer": status,
        "role": member.role,
        "rules": {
            "attack_window_minutes": ATTACK_WINDOW_MINUTES,
            "min_events": MIN_EVENTS,
            "min_repeats": MIN_REPEATS,
            "problem_open_minutes": PROBLEM_OPEN_MINUTES,
            "proposal_ttl_hours": PROPOSAL_TTL_HOURS,
        },
    }


def locked(connection, org_id, proposal_id) -> dict:
    with connection.cursor(row_factory=dict_row) as cursor:
        row = cursor.execute(
            "SELECT * FROM agent_proposals WHERE org_id = %s AND id = %s FOR UPDATE",
            (org_id, proposal_id),
        ).fetchone()
    if not row:
        raise HTTPException(404, {"code": "not_found"})
    return row


@router.post("/proposals/{proposal_id}/decision")
def decide(proposal_id: UUID, payload: Decision, member: Admin) -> dict:
    """Tier 2: only a signed-in administrator decides; the agent has no route to approve its own proposals."""
    with connect_postgres() as connection:
        row = locked(connection, member.org_id, proposal_id)
        if row["state"] != "pending":
            raise HTTPException(409, {"code": "not_pending", "value": row["state"]})
        state = "approved" if payload.decision == "approve" else "rejected"
        connection.execute(
            """UPDATE agent_proposals SET state = %s, decided_by = %s, decided_at = now(), note = %s
               WHERE org_id = %s AND id = %s""",
            (state, member.actor_id, payload.note or None, member.org_id, proposal_id),
        )
        if row["incident_id"]:
            connection.execute(
                """INSERT INTO incident_events (org_id, incident_id, actor_id, kind, detail)
                   VALUES (%s, %s, %s, 'note', %s)""",
                (
                    member.org_id,
                    row["incident_id"],
                    member.actor_id,
                    f"Block of {row['target']} {state} by {member.username}"
                    + (f": {payload.note}" if payload.note else ""),
                ),
            )
    write_event(
        member.org_id,
        "security",
        f"agent.proposal.{state}",
        f"{member.username} {state} the AI agent's proposal to block {row['target']}",
        level="security",
        actor=member.username,
        details={"target": row["target"]},
    )
    return {"id": proposal_id, "state": state}


@router.post("/proposals/{proposal_id}/applied")
def applied(proposal_id: UUID, member: Admin) -> dict:
    """The administrator confirms they ran the commands on the firewall (Nazar never logs in to devices)."""
    with connect_postgres() as connection:
        row = locked(connection, member.org_id, proposal_id)
        if row["state"] != "approved":
            raise HTTPException(409, {"code": "not_approved", "value": row["state"]})
        connection.execute(
            """UPDATE agent_proposals SET state = 'applied', applied_by = %s, applied_at = now()
               WHERE org_id = %s AND id = %s""",
            (member.actor_id, member.org_id, proposal_id),
        )
        if row["incident_id"]:
            connection.execute(
                """INSERT INTO incident_events (org_id, incident_id, actor_id, kind, detail)
                   VALUES (%s, %s, %s, 'note', %s)""",
                (
                    member.org_id,
                    row["incident_id"],
                    member.actor_id,
                    f"{member.username} blocked {row['target']} on the firewall",
                ),
            )
    write_event(
        member.org_id,
        "security",
        "agent.proposal.applied",
        f"{member.username} confirmed {row['target']} is blocked on the firewall",
        level="security",
        actor=member.username,
        details={"target": row["target"]},
    )
    return {"id": proposal_id, "state": "applied"}
