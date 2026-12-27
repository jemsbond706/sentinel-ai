"""User-built dashboards (`/custom-dashboards`): a person arranges widgets from a fixed catalog
into a saved layout, Kibana-style, and the widgets always draw live figures Nazar already holds.

Only the layout is stored (which widgets, how drawn, order and size). Every number is read live
through `GET /custom-dashboards/metrics`, which reuses the existing dashboard summary plus two small
severity breakdowns; nothing is estimated and no security data is copied into the layout table.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .dashboard_api import security as dashboard_security
from .inventory import Admin, Member
from .storage import connect_postgres


class LayoutRoute(BoundedBodyRoute):
    limit = 64 * 1024  # a layout with every widget it may have


router = APIRouter(
    prefix="/custom-dashboards",
    tags=["custom-dashboards"],
    route_class=LayoutRoute,
    dependencies=[Depends(no_cache)],
)

# The catalog is the contract: a saved layout may only name a widget here, drawn with one of its
# allowed viz types. The web catalog mirrors these keys.
WIDGETS: dict[str, dict[str, object]] = {
    "events_timeline": {"viz": ["bars", "line"], "default": "bars"},
    "posture": {"viz": ["gauge"], "default": "gauge"},
    "open_incidents": {"viz": ["stat"], "default": "stat"},
    "attackers": {"viz": ["stat"], "default": "stat"},
    "log_sources": {"viz": ["stat"], "default": "stat"},
    "attacks_severity": {"viz": ["donut", "bars"], "default": "donut"},
    "vulns_severity": {"viz": ["bars", "donut"], "default": "bars"},
    "risk_assets": {"viz": ["table"], "default": "table"},
    "automation_rules": {"viz": ["stat"], "default": "stat"},
    "active_playbooks": {"viz": ["stat"], "default": "stat"},
}
SIZES = {"sm", "md", "lg"}
MAX_WIDGETS = 24
MAX_DASHBOARDS = 40


class Widget(BaseModel):
    model_config = {"extra": "forbid"}

    id: Annotated[str, Field(min_length=1, max_length=40)]
    widget: str
    viz: str
    size: str = "md"


class DashboardInput(BaseModel):
    model_config = {"extra": "forbid"}

    name: Annotated[str, Field(min_length=1, max_length=120)]
    layout: Annotated[list[Widget], Field(max_length=MAX_WIDGETS)] = []


def _validate(layout: list[Widget]) -> list[dict]:
    seen: set[str] = set()
    out: list[dict] = []
    for item in layout:
        spec = WIDGETS.get(item.widget)
        if spec is None:
            raise HTTPException(422, f"Unknown widget: {item.widget}")
        if item.viz not in spec["viz"]:
            raise HTTPException(
                422, f"Widget {item.widget} cannot be drawn as {item.viz}"
            )
        if item.size not in SIZES:
            raise HTTPException(422, f"Invalid size: {item.size}")
        if item.id in seen:
            raise HTTPException(422, f"Duplicate widget id: {item.id}")
        seen.add(item.id)
        out.append(
            {"id": item.id, "widget": item.widget, "viz": item.viz, "size": item.size}
        )
    return out


def _band(score: int) -> str:
    return "healthy" if score >= 85 else "attention" if score >= 60 else "critical"


SEVERITY = ("critical", "high", "medium", "low")


@router.get("/catalog")
def catalog(member: Member) -> dict:
    """The widgets a person may place, and how each may be drawn."""
    return {
        "widgets": [
            {"key": key, "viz": spec["viz"], "default": spec["default"]}
            for key, spec in WIDGETS.items()
        ],
        "sizes": sorted(SIZES),
        "max_widgets": MAX_WIDGETS,
    }


@router.get("/metrics")
def metrics(member: Member) -> dict:
    """Live figures for every catalog widget, read in one call."""
    data = dashboard_security(member)
    counts = data["counts"]
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            attacks = cursor.execute(
                """SELECT severity, count(*) AS n FROM security_events
                   WHERE org_id = %s AND family = 'attack'
                     AND occurred_at > now() - interval '24 hours'
                   GROUP BY severity""",
                (member.org_id,),
            ).fetchall()
            vulns = cursor.execute(
                """SELECT severity, count(*) AS n FROM vulnerabilities
                   WHERE org_id = %s AND status IN ('open', 'in_progress')
                   GROUP BY severity""",
                (member.org_id,),
            ).fetchall()
            rules = cursor.execute(
                "SELECT count(*) FILTER (WHERE enabled) AS n FROM automation_rules WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()["n"]
            playbooks = cursor.execute(
                "SELECT count(*) AS n FROM incident_playbooks WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()["n"]
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error

    def by_sev(rows) -> dict:
        found = {row["severity"]: int(row["n"]) for row in rows}
        return {level: found.get(level, 0) for level in SEVERITY}

    return {
        "generated_at": datetime.now(UTC),
        "events_timeline": {
            "by_hour": [
                {"hour": row["hour"].isoformat(), "events": int(row["events"])}
                for row in data["events"]["by_hour"]
            ],
            "total": int(data["events"]["last_24_hours"] or 0),
        },
        "posture": {
            "score": data["posture"]["score"],
            "band": _band(data["posture"]["score"]),
        },
        "open_incidents": {
            "open": int(counts.get("open_incidents") or 0),
            "critical": int(counts.get("critical_incidents") or 0),
            "high": int(counts.get("high_incidents") or 0),
        },
        "attackers": {"count": int(counts.get("attackers") or 0)},
        "log_sources": {"active": int(data["events"]["sources"] or 0)},
        "attacks_severity": by_sev(attacks),
        "vulns_severity": by_sev(vulns),
        "automation_rules": {"enabled": int(rules or 0)},
        "active_playbooks": {"running": int(playbooks or 0)},
        "risk_assets": [
            {
                "name": row["name"],
                "critical": int(row["critical"]),
                "high": int(row["high"]),
                "kev": bool(row["kev"]),
            }
            for row in data["risk_matrix"][:8]
        ],
    }


def _row(row: dict) -> dict:
    return {
        "id": str(row["id"]),
        "name": row["name"],
        "layout": row["layout"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


@router.get("")
def list_dashboards(member: Member) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            rows = cursor.execute(
                """SELECT id, name, layout, created_at, updated_at FROM custom_dashboards
                   WHERE org_id = %s ORDER BY updated_at DESC""",
                (member.org_id,),
            ).fetchall()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    return {"dashboards": [_row(r) for r in rows]}


@router.get("/{dashboard_id}")
def get_dashboard(dashboard_id: UUID, member: Member) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            row = cursor.execute(
                """SELECT id, name, layout, created_at, updated_at FROM custom_dashboards
                   WHERE org_id = %s AND id = %s""",
                (member.org_id, dashboard_id),
            ).fetchone()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    if row is None:
        raise HTTPException(404, "Dashboard not found")
    return _row(row)


@router.post("", status_code=201)
def create_dashboard(payload: DashboardInput, member: Admin) -> dict:
    layout = _validate(payload.layout)
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            count = cursor.execute(
                "SELECT count(*) AS n FROM custom_dashboards WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()["n"]
            if count >= MAX_DASHBOARDS:
                raise HTTPException(429, "Dashboard limit reached")
            row = cursor.execute(
                """INSERT INTO custom_dashboards (org_id, name, created_by, layout)
                   VALUES (%s, %s, %s, %s)
                   RETURNING id, name, layout, created_at, updated_at""",
                (member.org_id, payload.name, member.actor_id, json.dumps(layout)),
            ).fetchone()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    write_event(
        member.org_id,
        "automation",
        "dashboard.create",
        f"Custom dashboard created: {payload.name}",
        actor=member.username,
        details={"widgets": len(layout)},
    )
    return _row(row)


@router.put("/{dashboard_id}")
def update_dashboard(
    dashboard_id: UUID, payload: DashboardInput, member: Admin
) -> dict:
    layout = _validate(payload.layout)
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            row = cursor.execute(
                """UPDATE custom_dashboards SET name = %s, layout = %s, updated_at = now()
                   WHERE org_id = %s AND id = %s
                   RETURNING id, name, layout, created_at, updated_at""",
                (payload.name, json.dumps(layout), member.org_id, dashboard_id),
            ).fetchone()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    if row is None:
        raise HTTPException(404, "Dashboard not found")
    write_event(
        member.org_id,
        "automation",
        "dashboard.update",
        f"Custom dashboard updated: {payload.name}",
        actor=member.username,
        details={"widgets": len(layout)},
    )
    return _row(row)


@router.delete("/{dashboard_id}", status_code=204)
def delete_dashboard(dashboard_id: UUID, member: Admin) -> None:
    try:
        with connect_postgres() as connection:
            deleted = connection.execute(
                "DELETE FROM custom_dashboards WHERE org_id = %s AND id = %s",
                (member.org_id, dashboard_id),
            ).rowcount
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    if not deleted:
        raise HTTPException(404, "Dashboard not found")
    write_event(
        member.org_id,
        "automation",
        "dashboard.delete",
        "Custom dashboard deleted",
        actor=member.username,
    )
