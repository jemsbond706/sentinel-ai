import os
from datetime import datetime
from ipaddress import ip_network
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator
from redis.exceptions import RedisError

from .auth import Account, BoundedBodyRoute, account, increment_attempts, no_cache, open_to  # fmt: skip
from . import cache, permissions
from .collector import SimulatedIcmpProvider, discover
from .monitoring_worker import resolve_alert
from .activity import write_event
from .storage import connect_everyone, connect_postgres, connect_redis, narrow

Kind = Literal["server", "router", "switch", "firewall", "vm", "other"]
router = APIRouter(route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])


class Membership(BaseModel):
    actor_id: UUID
    org_id: UUID
    role: Literal["admin", "viewer"]
    username: str = ""
    # Effective rights (module -> actions) after per-person limits; see permissions.py.
    matrix: dict[str, frozenset[str]] = {}
    # True once this request's own permission has been checked against the matrix.
    granted: bool = False
    # None: the whole organization. A list (possibly empty): only these branches/departments.
    units: list[UUID] | None = None

    def can(self, module: str, action: str) -> bool:
        return action in self.matrix.get(module, ())


MEMBERSHIP_SQL = """SELECT m.org_id, m.role, m.role_key, r.permissions, m.scope, m.modules,
       m.allow_export, m.allow_ai, m.custom_role_id, m.workspaces
  FROM memberships m
  LEFT JOIN org_roles r ON r.org_id = m.org_id AND r.id = m.custom_role_id
 WHERE m.account_id = %s"""
# Every unit given to the person and everything below it.
UNITS_SQL = """WITH RECURSIVE mine AS (
    SELECT unit_id AS id FROM member_units WHERE account_id = %(a)s AND org_id = %(o)s
    UNION SELECT u.id FROM org_units u JOIN mine ON u.parent_id = mine.id WHERE u.org_id = %(o)s
) SELECT id FROM mine"""


def membership(
    request: Request, user: Annotated[Account, Depends(account)]
) -> Membership:
    # A one-time password only opens the password-change form, never organization data; so does a missing second factor.
    open_to(user)
    try:
        with connect_everyone() as connection:
            row = connection.execute(MEMBERSHIP_SQL, (user.id,)).fetchone()
            units = None
            if row and row[4] == "units":
                units = [
                    u[0]
                    for u in connection.execute(
                        UNITS_SQL, {"a": user.id, "o": row[0]}
                    ).fetchall()
                ]
    except psycopg.Error as error:
        raise HTTPException(
            503,
            "Service temporarily unavailable",
            headers={"Cache-Control": "no-store"},
        ) from error
    if not row:
        raise HTTPException(403, "Organization membership required")
    narrow(row[0])
    matrix = permissions.restrict(
        permissions.matrix_of(row[2], row[1], row[3] if row[8] else None),
        row[5],
        row[6],
        row[7],
    )
    matrix = permissions.within_workspaces(matrix, row[9])
    path = request.scope["route"].path
    need = permissions.required(request.method, path)
    if need is None:
        raise HTTPException(403, {"code": "permission_unmapped"})
    module, action = need
    if module != "self" and action not in matrix.get(module, ()):
        raise HTTPException(
            403, {"code": "permission_denied", "module": module, "action": action}
        )
    if units is not None and not permissions.scope_aware(request.method, path):
        raise HTTPException(403, {"code": "scope_not_supported", "module": module})
    if request.method != "GET" and cache.changes(module, action):
        request.state.changed_org = row[
            0
        ]  # read by the middleware once the change is made
    return Membership(
        actor_id=user.id,
        org_id=row[0],
        role=row[1],
        username=user.username,
        matrix=matrix,
        granted=module != "self",
        units=units,
    )


Member = Annotated[Membership, Depends(membership)]


def admin(member: Member) -> Membership:
    """Protected operation: the role's matrix must have granted this very route (see membership)."""
    if member.role != "admin" and not member.granted:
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


class Sample(BaseModel):
    observed_at: datetime
    reachable: bool
    latency_ms: int | None
    scheduled: bool
    collector_protocol: Literal["icmp", "snmpv3"] | None
    collector_error: Literal["unreachable", "timeout"] | None


class DiscoveryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cidr: str = Field(min_length=1, max_length=43)
    dry_run: bool = Field(default=True, strict=True)


ASSET_FIELDS = "a.id, a.name, host(a.address) AS address, a.kind, a.simulated"
LATEST = """LEFT JOIN LATERAL (
    SELECT reachable FROM monitoring_samples
    WHERE org_id = a.org_id AND asset_id = a.id
    ORDER BY observed_at DESC LIMIT 1
) AS latest ON true"""


def record_asset_event(connection, member, asset_id, action, name, address) -> None:
    connection.execute(
        """INSERT INTO asset_events (org_id, asset_id, actor_id, action, name, address)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (member.org_id, asset_id, member.actor_id, action, name, str(address)),
    )


def missing() -> HTTPException:
    return HTTPException(404, "Asset not found")


@router.get("/inventory/access")
def access(member: Member):
    return {
        "role": member.role,
        "permissions": {m: sorted(a) for m, a in member.matrix.items()},
        "scoped": member.units is not None,
    }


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
              AND (%s::uuid[] IS NULL OR a.unit_id = ANY(%s::uuid[]))
            ORDER BY lower(a.name), a.id LIMIT %s OFFSET %s""",
            (
                member.org_id,
                q,
                q,
                q,
                kind,
                kind,
                status,
                status,
                member.units,
                member.units,
                limit,
                offset,
            ),
        ).fetchall()


@router.get("/assets/{asset_id}", response_model=Asset)
def get_asset(asset_id: UUID, member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        row = cursor.execute(
            f"""SELECT {ASSET_FIELDS}, latest.reachable FROM assets a {LATEST}
                WHERE a.org_id = %s AND a.id = %s
                  AND (%s::uuid[] IS NULL OR a.unit_id = ANY(%s::uuid[]))""",
            (member.org_id, asset_id, member.units, member.units),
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
            record_asset_event(
                connection, member, asset_id, "created", payload.name, payload.address
            )
    except UniqueViolation as error:
        raise HTTPException(
            409, "Address already exists in this organization"
        ) from error
    write_event(
        member.org_id,
        "inventory",
        "asset.created",
        f"Asset {payload.name} ({payload.address}) added",
        actor=member.username,
        details={"asset_id": asset_id, "kind": payload.kind},
    )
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
                   simulated = simulated AND NOT %s WHERE org_id = %s AND id = %s""",
                (
                    payload.name,
                    payload.address,
                    payload.kind,
                    changed_address,
                    member.org_id,
                    asset_id,
                ),
            )
            record_asset_event(
                connection, member, asset_id, "updated", payload.name, payload.address
            )
            if changed_address:
                resolve_alert(
                    connection, member.org_id, asset_id, "retired", member.actor_id
                )
                # Readings of the old address must not describe the new one.
                connection.execute(
                    "DELETE FROM monitoring_samples WHERE org_id = %s AND asset_id = %s",
                    (member.org_id, asset_id),
                )
                connection.execute(
                    "DELETE FROM asset_snmp_facts WHERE org_id = %s AND asset_id = %s",
                    (member.org_id, asset_id),
                )
    except UniqueViolation as error:
        raise HTTPException(
            409, "Address already exists in this organization"
        ) from error
    write_event(
        member.org_id,
        "inventory",
        "asset.updated",
        f"Asset {payload.name} ({payload.address}) edited",
        actor=member.username,
        details={"asset_id": asset_id, "address_changed": changed_address},
    )
    return get_asset(asset_id, member)


@router.delete("/assets/{asset_id}", status_code=204)
def delete_asset(asset_id: UUID, member: Admin):
    with connect_postgres() as connection:
        asset = connection.execute(
            """SELECT id, name, host(address) FROM assets
               WHERE org_id = %s AND id = %s FOR UPDATE""",
            (member.org_id, asset_id),
        ).fetchone()
        if not asset:
            raise missing()
        record_asset_event(connection, member, asset_id, "deleted", asset[1], asset[2])
        resolve_alert(connection, member.org_id, asset_id, "retired", member.actor_id)
        connection.execute(
            "DELETE FROM assets WHERE org_id = %s AND id = %s",
            (member.org_id, asset_id),
        )
    write_event(
        member.org_id,
        "inventory",
        "asset.deleted",
        f"Asset {asset[1]} ({asset[2]}) deleted",
        level="warning",
        actor=member.username,
        details={"asset_id": asset_id},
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
            """SELECT observed_at, reachable, latency_ms, scheduled, collector_protocol, collector_error FROM monitoring_samples
               WHERE org_id = %s AND asset_id = %s ORDER BY observed_at DESC LIMIT 100""",
            (member.org_id, asset_id),
        ).fetchall()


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


@router.get("/inventory/audit")
def inventory_audit(member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT e.id, e.asset_id, a.username AS actor, e.action, e.name,
                      host(e.address) AS address, e.occurred_at
               FROM asset_events e LEFT JOIN local_accounts a ON a.id = e.actor_id
               WHERE e.org_id = %s ORDER BY e.id DESC LIMIT 100""",
            (member.org_id,),
        ).fetchall()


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
        write_event(
            member.org_id,
            "discovery",
            "discovery.limited",
            "Discovery rate limit reached",
            level="warning",
            actor=member.username,
            details={"scope": scope},
        )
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
        write_event(
            member.org_id,
            "discovery",
            "discovery.denied",
            f"Discovery scope {scope} refused: outside the allowed ranges",
            level="security",
            actor=member.username,
            details={"scope": scope},
        )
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
    write_event(
        member.org_id,
        "discovery",
        "discovery.preview" if payload.dry_run else "discovery.imported",
        f"Simulated discovery of {scope}: {len(devices)} devices"
        + (" previewed" if payload.dry_run else " imported"),
        actor=member.username,
        details={"scope": scope, "matched": len(devices)},
    )
    return {"simulated": True, "dry_run": payload.dry_run, "matches": devices}
