from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .monitoring_worker import record_event
from .activity import write_event
from .storage import connect_postgres

router = APIRouter(
    prefix="/monitoring",
    tags=["synthetic monitoring"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)


class ScheduleInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool
    interval_seconds: int = Field(ge=5, le=3600)


@router.put("/schedule")
def save_schedule(payload: ScheduleInput, member: Admin):
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO monitoring_schedules (org_id, enabled, interval_seconds)
               VALUES (%s, %s, %s)
               ON CONFLICT (org_id) DO UPDATE SET enabled = EXCLUDED.enabled,
                   interval_seconds = EXCLUDED.interval_seconds,
                   next_run = clock_timestamp()
               WHERE monitoring_schedules.enabled IS DISTINCT FROM EXCLUDED.enabled
                  OR monitoring_schedules.interval_seconds IS DISTINCT FROM EXCLUDED.interval_seconds""",
            (member.org_id, payload.enabled, payload.interval_seconds),
        )
    write_event(
        member.org_id,
        "monitoring",
        "schedule.saved",
        f"Monitoring schedule {'enabled' if payload.enabled else 'disabled'}, "
        f"every {payload.interval_seconds} s",
        actor=member.username,
        details={"enabled": payload.enabled, "interval": payload.interval_seconds},
    )
    return {"enabled": payload.enabled, "interval_seconds": payload.interval_seconds}


@router.get("")
def overview(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        schedule = cursor.execute(
            """SELECT enabled, interval_seconds, last_run, next_run FROM monitoring_schedules
               WHERE org_id = %s""",
            (member.org_id,),
        ).fetchone()
        assets = cursor.execute(
            """SELECT a.id, a.name, host(a.address) AS address, latest.reachable,
                      latest.latency_ms, latest.observed_at
               FROM assets a LEFT JOIN LATERAL (
                   SELECT reachable, latency_ms, observed_at FROM monitoring_samples
                   WHERE org_id = a.org_id AND asset_id = a.id AND scheduled
                   ORDER BY observed_at DESC LIMIT 1
               ) latest ON true
               WHERE a.org_id = %s AND a.simulated ORDER BY a.address""",
            (member.org_id,),
        ).fetchall()
    return {
        "synthetic": True,
        "role": member.role,
        "schedule": schedule,
        "assets": assets,
    }


@router.get("/alerts")
def alerts(member: Member, limit: Annotated[int, Query(ge=1, le=100)] = 50):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT id, asset_id, device_name, opened_at, acknowledged_at, resolved_at
               FROM monitoring_alerts WHERE org_id = %s
               ORDER BY (resolved_at IS NOT NULL), opened_at DESC, id LIMIT %s""",
            (member.org_id, limit),
        ).fetchall()


@router.get("/alerts/{alert_id}/events")
def alert_events(alert_id: UUID, member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        events = cursor.execute(
            """SELECT kind, occurred_at, actor_id FROM monitoring_alert_events
               WHERE org_id = %s AND alert_id = %s ORDER BY id""",
            (member.org_id, alert_id),
        ).fetchall()
    if not events:
        raise HTTPException(404, "Alert not found")
    return events


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge(alert_id: UUID, member: Admin):
    with connect_postgres() as connection:
        alert = connection.execute(
            """SELECT acknowledged_at, resolved_at FROM monitoring_alerts
               WHERE org_id = %s AND id = %s FOR UPDATE""",
            (member.org_id, alert_id),
        ).fetchone()
        if alert is None:
            raise HTTPException(404, "Alert not found")
        acknowledged, resolved = alert
        if acknowledged is None:
            if resolved is not None:
                raise HTTPException(409, "Alert already resolved")
            acknowledged = connection.execute(
                """UPDATE monitoring_alerts SET acknowledged_at = clock_timestamp()
                   WHERE org_id = %s AND id = %s RETURNING acknowledged_at""",
                (member.org_id, alert_id),
            ).fetchone()[0]
            record_event(
                connection,
                member.org_id,
                alert_id,
                "acknowledged",
                acknowledged,
                member.actor_id,
            )
            write_event(
                member.org_id,
                "monitoring",
                "alert.acknowledged",
                "Alert acknowledged",
                actor=member.username,
                details={"alert_id": alert_id},
            )
    return {"acknowledged_at": acknowledged}
