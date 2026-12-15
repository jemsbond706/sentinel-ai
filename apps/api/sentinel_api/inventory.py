import os
from datetime import datetime
from ipaddress import ip_network
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator
from redis.exceptions import RedisError

from .auth import Account, BoundedBodyRoute, account, increment_attempts, no_cache
from .collector import DEVICES, SimulatedIcmpProvider, discover
from .alerts import resolve_alert
from .storage import connect_postgres, connect_redis

Kind = Literal["server", "router", "switch", "firewall", "vm", "other"]
router = APIRouter(route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])


class Membership(BaseModel):
    actor_id: UUID
    org_id: UUID
    role: Literal["admin", "viewer"]


def membership(user: Annotated[Account, Depends(account)]) -> Membership:
    with connect_postgres() as connection:
        row = connection.execute(
            "SELECT org_id, role FROM memberships WHERE account_id = %s", (user.id,)
        ).fetchone()
    if not row:
        raise HTTPException(403, "Organization membership required")
    return Membership(actor_id=user.id, org_id=row[0], role=row[1])


Member = Annotated[Membership, Depends(membership)]


def admin(member: Member) -> Membership:
    if member.role != "admin":
        raise HTTPException(403, "Administrator role required")
    return member


Admin = Annotated[Membership, Depends(admin)]


class AssetInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=120)
    address: IPvAnyAddress
    kind: Kind

    @field_validator("address", mode="before")
    @classmethod
    def address_must_be_text(cls, value):
        if not isinstance(value, str) or len(value) > 45 or "%" in value:
            raise ValueError("Use an IP address string.")
        return value

    @field_validator("name")
    @classmethod
    def reject_control_characters(cls, value: str) -> str:
        if any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise ValueError("Name cannot contain control characters.")
        return value


class Asset(AssetInput):
    id: UUID
    simulated: bool
    reachable: bool | None
    live: bool = False
    vendor: str | None = None


class Sample(BaseModel):
    observed_at: datetime
    reachable: bool
    latency_ms: int | None
    scheduled: bool
    collector_protocol: Literal["icmp", "snmpv3", "snmpv2c", "tcp"] | None
    collector_error: (
        Literal["unreachable", "timeout", "refused", "auth", "out_of_scope", "error"]
        | None
    )
    detail: dict | None = None


class DiscoveryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cidr: str = Field(min_length=1, max_length=43)
    dry_run: bool = Field(default=True, strict=True)


ASSET_FIELDS = (
    "a.id, a.name, host(a.address) AS address, a.kind, a.simulated, a.live, a.vendor"
)
LATEST = """LEFT JOIN LATERAL (
    SELECT reachable FROM monitoring_samples
    WHERE org_id = a.org_id AND asset_id = a.id
    ORDER BY observed_at DESC LIMIT 1
) AS latest ON true"""


def missing() -> HTTPException:
    return HTTPException(404, "Asset not found")


@router.get("/inventory/access")
def access(member: Member):
    return {"role": member.role}


@router.get("/assets", response_model=list[Asset])
def list_assets(
    member: Member,
    q: Annotated[str, Query(max_length=120)] = "",
    kind: Kind | None = None,
    status: Literal["up", "down", "unknown"] | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=10000)] = 0,
):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            f"""SELECT {ASSET_FIELDS}, latest.reachable FROM assets a {LATEST}
            WHERE a.org_id = %s
              AND (strpos(lower(a.name), lower(%s)) > 0 OR strpos(host(a.address), %s) > 0 OR %s = '')
              AND (%s::text IS NULL OR a.kind = %s)
              AND (%s::text IS NULL OR CASE
                    WHEN latest.reachable THEN 'up'
                    WHEN NOT latest.reachable THEN 'down'
                    ELSE 'unknown' END = %s)
            ORDER BY lower(a.name), a.id LIMIT %s OFFSET %s""",
            (member.org_id, q, q, q, kind, kind, status, status, limit, offset),
        ).fetchall()


@router.get("/assets/{asset_id}", response_model=Asset)
def get_asset(asset_id: UUID, member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        row = cursor.execute(
            f"""SELECT {ASSET_FIELDS}, latest.reachable FROM assets a {LATEST}
                WHERE a.org_id = %s AND a.id = %s""",
            (member.org_id, asset_id),
        ).fetchone()
    if not row:
        raise missing()
    return row


@router.post("/assets", response_model=Asset, status_code=201)
def create_asset(payload: AssetInput, member: Admin):
    asset_id = uuid4()
    try:
        with connect_postgres() as connection:
            connection.execute(
                "INSERT INTO assets (org_id, id, name, address, kind) VALUES (%s, %s, %s, %s, %s)",
                (member.org_id, asset_id, payload.name, payload.address, payload.kind),
            )
    except UniqueViolation as error:
        raise HTTPException(
            409, "Address already exists in this organization"
        ) from error
    return Asset(
        id=asset_id, simulated=False, reachable=None, **payload.model_dump(mode="json")
    )


@router.put("/assets/{asset_id}", response_model=Asset)
def update_asset(asset_id: UUID, payload: AssetInput, member: Admin):
    try:
        with connect_postgres() as connection:
            current = connection.execute(
                "SELECT address FROM assets WHERE org_id = %s AND id = %s FOR UPDATE",
                (member.org_id, asset_id),
            ).fetchone()
            if not current:
                raise missing()
            changed_address = current[0] != payload.address
            connection.execute(
                """UPDATE assets SET name = %s, address = %s, kind = %s,
                   simulated = simulated AND NOT %s, live = live AND NOT %s
                   WHERE org_id = %s AND id = %s""",
                (
                    payload.name,
                    payload.address,
                    payload.kind,
                    changed_address,
                    changed_address,
                    member.org_id,
                    asset_id,
                ),
            )
            if changed_address:
                resolve_alert(
                    connection, member.org_id, asset_id, "retired", member.actor_id
                )
                connection.execute(
                    "DELETE FROM monitoring_samples WHERE org_id = %s AND asset_id = %s",
                    (member.org_id, asset_id),
                )
    except UniqueViolation as error:
        raise HTTPException(
            409, "Address already exists in this organization"
        ) from error
    return get_asset(asset_id, member)


@router.delete("/assets/{asset_id}", status_code=204)
def delete_asset(asset_id: UUID, member: Admin):
    with connect_postgres() as connection:
        asset = connection.execute(
            "SELECT id FROM assets WHERE org_id = %s AND id = %s FOR UPDATE",
            (member.org_id, asset_id),
        ).fetchone()
        if not asset:
            raise missing()
        resolve_alert(connection, member.org_id, asset_id, "retired", member.actor_id)
        connection.execute(
            "DELETE FROM assets WHERE org_id = %s AND id = %s",
            (member.org_id, asset_id),
        )
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@router.get("/assets/{asset_id}/history", response_model=list[Sample])
def history(asset_id: UUID, member: Member):
    get_asset(asset_id, member)
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT observed_at, reachable, latency_ms, scheduled, collector_protocol,
                      collector_error, detail FROM monitoring_samples
               WHERE org_id = %s AND asset_id = %s ORDER BY observed_at DESC LIMIT 100""",
            (member.org_id, asset_id),
        ).fetchall()


@router.get("/topology")
def topology(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        rows = cursor.execute(
            f"""SELECT {ASSET_FIELDS}, latest.reachable FROM assets a {LATEST}
               WHERE a.org_id = %s AND (a.simulated OR a.live) ORDER BY a.address""",
            (member.org_id,),
        ).fetchall()
    ids = {row["address"]: row["id"] for row in rows}
    return {
        "nodes": rows,
        "links": [
            {"source": ids[device.parent], "target": ids[device.address]}
            for device in DEVICES
            if device.parent in ids and device.address in ids
        ],
        "simulated": all(row["simulated"] for row in rows),
    }


def audit(connection, member, payload, scope, outcome, matched):
    connection.execute(
        """INSERT INTO discovery_audit (id, org_id, actor_id, scope, dry_run, outcome, matched)
           VALUES (%s, %s, %s, %s, %s, %s, %s)""",
        (
            uuid4(),
            member.org_id,
            member.actor_id,
            scope,
            payload.dry_run,
            outcome,
            matched,
        ),
    )


@router.get("/discovery/audit")
def discovery_audit(member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT id, actor_id, scope, dry_run, outcome, matched, occurred_at
               FROM discovery_audit WHERE org_id = %s ORDER BY occurred_at DESC LIMIT 100""",
            (member.org_id,),
        ).fetchall()


@router.post("/discovery")
def run_discovery(payload: DiscoveryInput, member: Admin):
    try:
        scope = str(ip_network(payload.cidr))
    except ValueError:
        scope = "invalid"

    try:
        with connect_redis() as cache:
            count = increment_attempts(cache, f"sentinel:discovery:{member.org_id}")
    except RedisError as error:
        raise HTTPException(503, "Discovery temporarily unavailable") from error
    if count > 5:
        if count == 6:
            with connect_postgres() as connection:
                audit(connection, member, payload, scope, "limited", 0)
        raise HTTPException(
            429, "Discovery limit reached", headers={"Retry-After": "60"}
        )

    try:
        devices = discover(scope, os.getenv("DISCOVERY_ALLOWED_CIDRS", ""))
    except ValueError as error:
        with connect_postgres() as connection:
            audit(connection, member, payload, scope, "denied", 0)
        raise HTTPException(422, "Scope is not permitted for simulation") from error

    with connect_postgres() as connection:
        if not payload.dry_run:
            provider = SimulatedIcmpProvider()
            for device in devices:
                row = connection.execute(
                    """INSERT INTO assets (org_id, id, name, address, kind, simulated)
                       VALUES (%s, %s, %s, %s, %s, true)
                       ON CONFLICT (org_id, address) DO UPDATE SET simulated = true
                       WHERE assets.simulated RETURNING id""",
                    (member.org_id, uuid4(), device.name, device.address, device.kind),
                ).fetchone()
                if row:
                    sample = provider.sample(device, count - 1)
                    connection.execute(
                        """INSERT INTO monitoring_samples (org_id, asset_id, reachable, latency_ms)
                           VALUES (%s, %s, %s, %s)""",
                        (member.org_id, row[0], sample.reachable, sample.latency_ms),
                    )
        audit(
            connection,
            member,
            payload,
            scope,
            "preview" if payload.dry_run else "imported",
            len(devices),
        )
    return {"simulated": True, "dry_run": payload.dry_run, "matches": devices}
