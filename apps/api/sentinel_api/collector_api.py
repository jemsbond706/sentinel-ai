from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .auth import BoundedBodyRoute, no_cache
from .collector_mock import FIXTURES, Policy
from .inventory import Admin, Member
from .activity import write_event
from .storage import connect_postgres

router = APIRouter(
    prefix="/collector",
    tags=["mock collector"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)


@router.get("")
def collector_status(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        policy = cursor.execute(
            "SELECT enabled, targets FROM collector_policies WHERE org_id = %s",
            (member.org_id,),
        ).fetchone()
        devices = cursor.execute(
            """SELECT a.name, host(a.address) AS address, sample.collector_protocol AS protocol,
                      sample.observed_at, sample.reachable, sample.collector_error AS error
               FROM assets a LEFT JOIN LATERAL (
                   SELECT observed_at, reachable, collector_protocol, collector_error
                   FROM monitoring_samples WHERE org_id = a.org_id
                     AND asset_id = a.id AND collector_protocol IS NOT NULL
                   ORDER BY observed_at DESC LIMIT 1
               ) sample ON true
               WHERE a.org_id = %s AND a.simulated AND a.address = ANY(%s::inet[])
               ORDER BY a.address""",
            (member.org_id, list(FIXTURES)),
        ).fetchall()
    return {
        "mode": "mock",
        "role": member.role,
        "enabled": bool(policy and policy["enabled"]),
        "targets": policy["targets"] if policy else [],
        "devices": devices,
    }


@router.put("")
def save_policy(payload: Policy, member: Admin):
    if payload.enabled and not payload.targets:
        raise HTTPException(422, "Opt-in requires at least one inventory fixture")
    addresses = [target.address for target in payload.targets]
    targets = payload.model_dump()["targets"]
    with connect_postgres() as connection:
        # The worker locks this same row before reading policy and sampling.
        connection.execute(
            "SELECT org_id FROM monitoring_schedules WHERE org_id = %s FOR UPDATE",
            (member.org_id,),
        )
        eligible = connection.execute(
            """SELECT host(address) FROM assets
               WHERE org_id = %s AND simulated AND address = ANY(%s::inet[])""",
            (member.org_id, addresses),
        ).fetchall()
        if set(addresses) != {row[0] for row in eligible}:
            raise HTTPException(
                422, "Every target must be an imported fixture in this organization"
            )
        changed = connection.execute(
            """INSERT INTO collector_policies (org_id, enabled, targets) VALUES (%s, %s, %s)
               ON CONFLICT (org_id) DO UPDATE SET enabled = EXCLUDED.enabled, targets = EXCLUDED.targets
               WHERE (collector_policies.enabled, collector_policies.targets)
                  IS DISTINCT FROM (EXCLUDED.enabled, EXCLUDED.targets)""",
            (member.org_id, payload.enabled, Jsonb(targets)),
        ).rowcount
        if changed:
            connection.execute(
                """INSERT INTO collector_policy_events (org_id, actor_id, enabled, targets)
                   VALUES (%s, %s, %s, %s)""",
                (member.org_id, member.actor_id, payload.enabled, Jsonb(targets)),
            )
    if changed:
        write_event(
            member.org_id,
            "collector",
            "policy.saved",
            f"Collector policy {'enabled' if payload.enabled else 'disabled'} "
            f"for {len(addresses)} targets",
            actor=member.username,
            details={"enabled": payload.enabled, "targets": len(addresses)},
        )
    return payload


@router.get("/audit")
def policy_audit(member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT id, actor_id, enabled, targets, occurred_at
               FROM collector_policy_events WHERE org_id = %s ORDER BY id DESC LIMIT 100""",
            (member.org_id,),
        ).fetchall()
