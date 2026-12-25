"""Incident management: record, triage and close security incidents with an audited timeline,
MITRE ATT&CK tags and response playbook checklists. Nothing here acts on infrastructure."""

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from . import mitre, playbooks
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/incidents",
    tags=["incidents"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "investigating", "contained", "resolved", "closed"]
SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
STATUSES: tuple[str, ...] = ("open", "investigating", "contained", "resolved", "closed")

# Allowed status changes. Reopening (back to investigating) and resolving need a note.
TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"investigating", "contained", "resolved"}),
    "investigating": frozenset({"contained", "resolved"}),
    "contained": frozenset({"investigating", "resolved"}),
    "resolved": frozenset({"closed", "investigating"}),
    "closed": frozenset({"investigating"}),
}
NOTE_REQUIRED = frozenset(
    {
        ("open", "resolved"),
        ("investigating", "resolved"),
        ("contained", "resolved"),
        ("resolved", "investigating"),
        ("closed", "investigating"),
    }
)
LEVEL = {"low": "info", "medium": "warning", "high": "security", "critical": "security"}


class IncidentInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=3, max_length=160)
    description: str = Field(default="", max_length=4000)
    severity: Severity
    asset_id: UUID | None = None
    alert_id: UUID | None = None
    techniques: list[str] = Field(default_factory=list, max_length=20)


class UpdateInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    severity: Severity | None = None
    assignee: str | None = Field(default=None, max_length=64)
    techniques: list[str] | None = Field(default=None, max_length=20)


class StatusInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Status
    note: str = Field(default="", max_length=2000)


class NoteInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    text: str = Field(min_length=1, max_length=2000)


class StepInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    step: int = Field(ge=0, le=50)
    done: bool


def problem(status: int, code: str, value: str = "") -> HTTPException:
    return HTTPException(status, {"code": code, "value": value[:100]})


def techniques_of(values: list[str]) -> list[str]:
    try:
        return mitre.validate(values)
    except ValueError as error:
        raise problem(422, "unknown_technique", str(error)) from error


def can_transition(current: str, target: str) -> bool:
    return target in TRANSITIONS.get(current, frozenset())


def note_required(current: str, target: str) -> bool:
    return (current, target) in NOTE_REQUIRED


def reference(seq: int) -> str:
    return f"INC-{seq:04d}"


FIELDS = """i.id, i.seq, i.origin, i.title, i.description, i.severity, i.status, i.asset_id, i.alert_id,
    i.techniques, i.created_at, i.updated_at, i.resolved_at, i.closed_at, a.name AS asset_name,
    host(a.address) AS asset_address, assignee.username AS assignee, creator.username AS created_by"""
JOINS = """LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id
    LEFT JOIN local_accounts assignee ON assignee.id = i.assignee_id
    LEFT JOIN local_accounts creator ON creator.id = i.created_by"""


def shaped(row: dict) -> dict:
    return {**row, "ref": reference(row["seq"])}


def event(connection, member, incident_id, kind, detail=""):
    connection.execute(
        """INSERT INTO incident_events (org_id, incident_id, actor_id, kind, detail)
           VALUES (%s, %s, %s, %s, %s)""",
        (member.org_id, incident_id, member.actor_id, kind, detail[:2000]),
    )


def fetch(connection, org_id: UUID, incident_id: UUID) -> dict:
    with connection.cursor(row_factory=dict_row) as cursor:
        row = cursor.execute(
            f"SELECT {FIELDS} FROM incidents i {JOINS} WHERE i.org_id = %s AND i.id = %s",
            (org_id, incident_id),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Incident not found")
    return shaped(row)


def stats(connection, org_id: UUID) -> dict:
    with connection.cursor(row_factory=dict_row) as cursor:
        row = cursor.execute(
            """SELECT
                 count(*) FILTER (WHERE status NOT IN ('resolved', 'closed')) AS active,
                 count(*) FILTER (WHERE status NOT IN ('resolved', 'closed') AND severity = 'critical') AS critical,
                 count(*) FILTER (WHERE status NOT IN ('resolved', 'closed') AND severity = 'high') AS high,
                 count(*) FILTER (WHERE status = 'open') AS open,
                 count(*) FILTER (WHERE resolved_at >= now() - interval '30 days') AS resolved_30d,
                 extract(epoch FROM avg(resolved_at - created_at)
                   FILTER (WHERE resolved_at >= now() - interval '30 days'))::bigint AS mttr_seconds
               FROM incidents WHERE org_id = %s""",
            (org_id,),
        ).fetchone()
    return row


@router.get("")
def list_incidents(
    member: Member,
    status: Status | None = None,
    severity: Severity | None = None,
    active: bool = False,
    limit: int = Query(default=200, ge=1, le=500),
):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        rows = cursor.execute(
            f"""SELECT {FIELDS} FROM incidents i {JOINS}
                WHERE i.org_id = %s AND (%s::text IS NULL OR i.status = %s)
                  AND (%s::text IS NULL OR i.severity = %s)
                  AND (NOT %s OR i.status NOT IN ('resolved', 'closed'))
                ORDER BY (i.status IN ('resolved', 'closed')),
                         array_position(ARRAY['critical','high','medium','low'], i.severity),
                         i.created_at DESC
                LIMIT %s""",
            (member.org_id, status, status, severity, severity, active, limit),
        ).fetchall()
        summary = stats(connection, member.org_id)
    return {
        "incidents": [shaped(r) for r in rows],
        "stats": summary,
        "role": member.role,
    }


def catalog_techniques() -> list[dict]:
    try:
        with connect_postgres() as connection:
            return mitre.catalog(connection)["techniques"]
    except psycopg.Error:
        return mitre.catalog()["techniques"]


@router.get("/catalog")
def catalog(member: Member):
    return {
        "playbooks": playbooks.catalog(),
        "techniques": catalog_techniques(),
    }


@router.post("", status_code=201)
def create_incident(payload: IncidentInput, member: Admin):
    techniques = techniques_of(payload.techniques)
    incident_id = uuid4()
    with connect_postgres() as connection:
        asset_id = payload.asset_id
        if payload.alert_id:
            alert = connection.execute(
                "SELECT asset_id FROM monitoring_alerts WHERE org_id = %s AND id = %s",
                (member.org_id, payload.alert_id),
            ).fetchone()
            if not alert:
                raise problem(404, "alert_not_found")
            existing = connection.execute(
                "SELECT id FROM incidents WHERE org_id = %s AND alert_id = %s",
                (member.org_id, payload.alert_id),
            ).fetchone()
            if existing:
                raise HTTPException(
                    409, {"code": "alert_has_incident", "value": str(existing[0])}
                )
            asset_id = asset_id or alert[0]
        if (
            asset_id
            and not connection.execute(
                "SELECT 1 FROM assets WHERE org_id = %s AND id = %s",
                (member.org_id, asset_id),
            ).fetchone()
        ):
            raise problem(404, "asset_not_found")
        try:
            connection.execute(
                """INSERT INTO incidents (org_id, id, title, description, severity, asset_id, alert_id,
                       techniques, created_by)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    member.org_id,
                    incident_id,
                    payload.title,
                    payload.description,
                    payload.severity,
                    asset_id,
                    payload.alert_id,
                    techniques,
                    member.actor_id,
                ),
            )
        except psycopg.errors.UniqueViolation as error:
            raise problem(409, "alert_has_incident") from error
        event(connection, member, incident_id, "created", payload.severity)
        created = fetch(connection, member.org_id, incident_id)
    write_event(
        member.org_id,
        "incidents",
        "incident.created",
        f"{created['ref']} opened ({payload.severity}): {payload.title[:80]}",
        level=LEVEL[payload.severity],
        actor=member.username,
        details={
            "incident": created["ref"],
            "severity": payload.severity,
            "from_alert": bool(payload.alert_id),
        },
    )
    return created


@router.get("/{incident_id}")
def get_incident(incident_id: UUID, member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        incident = fetch(connection, member.org_id, incident_id)
        events = cursor.execute(
            """SELECT e.id, e.kind, e.detail, e.occurred_at, acc.username AS actor
               FROM incident_events e LEFT JOIN local_accounts acc ON acc.id = e.actor_id
               WHERE e.org_id = %s AND e.incident_id = %s ORDER BY e.id""",
            (member.org_id, incident_id),
        ).fetchall()
        runs = cursor.execute(
            """SELECT p.playbook, p.completed, p.started_at, acc.username AS started_by
               FROM incident_playbooks p LEFT JOIN local_accounts acc ON acc.id = p.started_by
               WHERE p.org_id = %s AND p.incident_id = %s ORDER BY p.started_at""",
            (member.org_id, incident_id),
        ).fetchall()
        members = (
            cursor.execute(
                """SELECT acc.username FROM memberships m JOIN local_accounts acc ON acc.id = m.account_id
               WHERE m.org_id = %s ORDER BY acc.username""",
                (member.org_id,),
            ).fetchall()
            if member.role == "admin" or member.can("incidents", "assign")
            else []
        )
    return {
        "incident": incident,
        "events": events,
        "playbooks": [
            {
                **run,
                "completed": sorted(run["completed"]),
                "total": len(playbooks.PLAYBOOKS[run["playbook"]]["steps"]),
            }
            for run in runs
            if run["playbook"] in playbooks.PLAYBOOKS
        ],
        "transitions": sorted(TRANSITIONS[incident["status"]], key=STATUSES.index),
        "members": [m["username"] for m in members],
        "role": member.role,
    }


def locked(connection, member, incident_id) -> dict:
    with connection.cursor(row_factory=dict_row) as cursor:
        row = cursor.execute(
            """SELECT status, severity, seq, title FROM incidents
               WHERE org_id = %s AND id = %s FOR UPDATE""",
            (member.org_id, incident_id),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Incident not found")
    return row


@router.post("/{incident_id}/status")
def change_status(incident_id: UUID, payload: StatusInput, member: Admin):
    with connect_postgres() as connection:
        current = locked(connection, member, incident_id)
        if not can_transition(current["status"], payload.status):
            raise problem(
                409, "invalid_transition", f"{current['status']}->{payload.status}"
            )
        if note_required(current["status"], payload.status) and len(payload.note) < 3:
            raise problem(422, "note_required")
        now = datetime.now(UTC)
        reopened = payload.status == "investigating" and current["status"] in (
            "resolved",
            "closed",
        )
        connection.execute(
            """UPDATE incidents SET status = %s, updated_at = %s,
                   resolved_at = CASE WHEN %s THEN NULL WHEN %s = 'resolved' THEN %s ELSE resolved_at END,
                   closed_at = CASE WHEN %s THEN NULL WHEN %s = 'closed' THEN %s ELSE closed_at END
               WHERE org_id = %s AND id = %s""",
            (
                payload.status,
                now,
                reopened,
                payload.status,
                now,
                reopened,
                payload.status,
                now,
                member.org_id,
                incident_id,
            ),
        )
        detail = f"{current['status']}->{payload.status}"
        event(
            connection,
            member,
            incident_id,
            "status",
            f"{detail}: {payload.note}" if payload.note else detail,
        )
        updated = fetch(connection, member.org_id, incident_id)
    write_event(
        member.org_id,
        "incidents",
        "incident.status",
        f"{updated['ref']} {current['status']} → {payload.status}",
        actor=member.username,
        details={"incident": updated["ref"], "status": payload.status},
    )
    return updated


@router.post("/{incident_id}/notes", status_code=201)
def add_note(incident_id: UUID, payload: NoteInput, member: Admin):
    with connect_postgres() as connection:
        locked(connection, member, incident_id)
        event(connection, member, incident_id, "note", payload.text)
        connection.execute(
            "UPDATE incidents SET updated_at = clock_timestamp() WHERE org_id = %s AND id = %s",
            (member.org_id, incident_id),
        )
    return {"ok": True}


@router.patch("/{incident_id}")
def update_incident(incident_id: UUID, payload: UpdateInput, member: Admin):
    changes: list[str] = []
    with connect_postgres() as connection:
        current = locked(connection, member, incident_id)
        if payload.severity and payload.severity != current["severity"]:
            connection.execute(
                "UPDATE incidents SET severity = %s WHERE org_id = %s AND id = %s",
                (payload.severity, member.org_id, incident_id),
            )
            changes.append(f"severity {current['severity']}->{payload.severity}")
        if payload.assignee is not None:
            assignee_id = None
            if payload.assignee:
                row = connection.execute(
                    """SELECT acc.id FROM local_accounts acc JOIN memberships m ON m.account_id = acc.id
                       WHERE m.org_id = %s AND acc.username = %s""",
                    (member.org_id, payload.assignee),
                ).fetchone()
                if not row:
                    raise problem(422, "unknown_assignee")
                assignee_id = row[0]
            connection.execute(
                "UPDATE incidents SET assignee_id = %s WHERE org_id = %s AND id = %s",
                (assignee_id, member.org_id, incident_id),
            )
            changes.append(f"assignee {payload.assignee or '-'}")
        if payload.techniques is not None:
            techniques = techniques_of(payload.techniques)
            connection.execute(
                "UPDATE incidents SET techniques = %s WHERE org_id = %s AND id = %s",
                (techniques, member.org_id, incident_id),
            )
            changes.append(f"techniques {','.join(techniques) or '-'}")
        if changes:
            connection.execute(
                "UPDATE incidents SET updated_at = clock_timestamp() WHERE org_id = %s AND id = %s",
                (member.org_id, incident_id),
            )
            event(connection, member, incident_id, "updated", "; ".join(changes))
        return fetch(connection, member.org_id, incident_id)


@router.post("/{incident_id}/playbooks/{playbook}", status_code=201)
def start_playbook(incident_id: UUID, playbook: str, member: Admin):
    if playbook not in playbooks.PLAYBOOKS:
        raise problem(404, "unknown_playbook")
    with connect_postgres() as connection:
        locked(connection, member, incident_id)
        inserted = connection.execute(
            """INSERT INTO incident_playbooks (org_id, incident_id, playbook, started_by)
               VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING 1""",
            (member.org_id, incident_id, playbook, member.actor_id),
        ).fetchone()
        if not inserted:
            raise problem(409, "playbook_already_started")
        event(connection, member, incident_id, "playbook", playbook)
    return {"ok": True}


@router.post("/{incident_id}/playbooks/{playbook}/steps")
def tick_step(incident_id: UUID, playbook: str, payload: StepInput, member: Admin):
    template = playbooks.PLAYBOOKS.get(playbook)
    if not template:
        raise problem(404, "unknown_playbook")
    if payload.step >= len(template["steps"]):
        raise problem(422, "unknown_step")
    with connect_postgres() as connection:
        locked(connection, member, incident_id)
        row = connection.execute(
            """SELECT completed FROM incident_playbooks
               WHERE org_id = %s AND incident_id = %s AND playbook = %s FOR UPDATE""",
            (member.org_id, incident_id, playbook),
        ).fetchone()
        if not row:
            raise problem(404, "playbook_not_started")
        completed = set(row[0])
        changed = (payload.step in completed) != payload.done
        if changed:
            completed.symmetric_difference_update({payload.step})
            connection.execute(
                """UPDATE incident_playbooks SET completed = %s
                   WHERE org_id = %s AND incident_id = %s AND playbook = %s""",
                (sorted(completed), member.org_id, incident_id, playbook),
            )
            event(
                connection,
                member,
                incident_id,
                "step",
                f"{playbook} #{payload.step + 1} {'done' if payload.done else 'undone'}",
            )
    return {"completed": sorted(completed), "total": len(template["steps"])}


reference_router = APIRouter(tags=["incidents"], dependencies=[Depends(no_cache)])


@reference_router.get("/mitre")
def mitre_coverage(member: Member):
    """ATT&CK techniques with how often each technique is tagged on incidents, and which playbooks cover it."""
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        rows = cursor.execute(
            """SELECT t AS technique, count(*) AS total,
                      count(*) FILTER (WHERE status NOT IN ('resolved', 'closed')) AS active
               FROM incidents, unnest(techniques) AS t WHERE org_id = %s GROUP BY t""",
            (member.org_id,),
        ).fetchall()
        data = mitre.catalog(connection)
    used = {row["technique"]: row for row in rows}
    covered: dict[str, list[str]] = {}
    for key, value in playbooks.PLAYBOOKS.items():
        for technique in value["techniques"]:
            covered.setdefault(technique, []).append(key)
    for technique in data["techniques"]:
        hit = used.get(technique["id"])
        technique["incidents"] = hit["total"] if hit else 0
        technique["active"] = hit["active"] if hit else 0
        technique["playbooks"] = covered.get(technique["id"], [])
    return data


@reference_router.get("/playbooks")
def playbook_library(member: Member):
    """Built-in playbooks with how many incidents use each and how many of those runs are complete."""
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        rows = cursor.execute(
            """SELECT playbook, completed FROM incident_playbooks WHERE org_id = %s""",
            (member.org_id,),
        ).fetchall()
    usage: dict[str, dict] = {}
    for row in rows:
        entry = usage.setdefault(row["playbook"], {"runs": 0, "finished": 0})
        entry["runs"] += 1
        total = len(playbooks.PLAYBOOKS.get(row["playbook"], {}).get("steps", []))
        entry["finished"] += int(total > 0 and len(row["completed"]) >= total)
    return [
        {**item, **usage.get(item["key"], {"runs": 0, "finished": 0})}
        for item in playbooks.catalog()
    ]
