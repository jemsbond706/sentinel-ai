"""REST API for real devices: networks, SNMP profiles, live checks, discovery, logs."""

import os
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from redis.exceptions import RedisError

from .alerts import resolve_alert
from .auth import BoundedBodyRoute, increment_attempts, no_cache
from .inventory import Admin, Member
from .scope import ScopeError, address_in_scope, validate_discovery, validate_network
from .secrets_box import SecretsUnavailable, available, seal
from .storage import connect_postgres, connect_redis
from .vendors import LABELS

router = APIRouter(
    tags=["live devices"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

JOBS_PER_MINUTE = 10
ONLINE_SECONDS = 60


def scope_error(error: ScopeError) -> HTTPException:
    return HTTPException(422, {"code": error.code, "message": str(error)})


def rate_limit_jobs(member) -> None:
    try:
        with connect_redis() as cache:
            count = increment_attempts(cache, f"sentinel:jobs:{member.org_id}")
    except RedisError as error:
        raise HTTPException(503, "Collector queue temporarily unavailable") from error
    if count > JOBS_PER_MINUTE:
        raise HTTPException(429, "Too many jobs", headers={"Retry-After": "60"})


def clean_text(value: str) -> str:
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError("Text cannot contain control characters.")
    return value


# ---------------------------------------------------------------- networks


class NetworkInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=120)
    cidr: str = Field(min_length=1, max_length=49)

    _name = field_validator("name")(clean_text)


@router.get("/networks")
def list_networks(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT n.id, n.name, n.cidr::text AS cidr, n.created_at,
                      (SELECT count(*) FROM assets a
                       WHERE a.org_id = n.org_id AND a.address <<= n.cidr) AS assets
               FROM networks n WHERE n.org_id = %s ORDER BY n.cidr""",
            (member.org_id,),
        ).fetchall()


@router.post("/networks", status_code=201)
def add_network(payload: NetworkInput, member: Admin):
    try:
        network = validate_network(payload.cidr)
    except ScopeError as error:
        raise scope_error(error) from error
    network_id = uuid4()
    try:
        with connect_postgres() as connection:
            connection.execute(
                """INSERT INTO networks (org_id, id, name, cidr, created_by)
                   VALUES (%s, %s, %s, %s, %s)""",
                (
                    member.org_id,
                    network_id,
                    payload.name,
                    str(network),
                    member.actor_id,
                ),
            )
            connection.execute(
                """INSERT INTO network_events (org_id, actor_id, action, cidr)
                   VALUES (%s, %s, 'added', %s)""",
                (member.org_id, member.actor_id, str(network)),
            )
    except UniqueViolation as error:
        raise HTTPException(409, "Network already added") from error
    return {"id": network_id, "name": payload.name, "cidr": str(network)}


@router.delete("/networks/{network_id}", status_code=204)
def remove_network(network_id: UUID, member: Admin):
    with connect_postgres() as connection:
        row = connection.execute(
            """DELETE FROM networks WHERE org_id = %s AND id = %s RETURNING cidr""",
            (member.org_id, network_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Network not found")
        connection.execute(
            """INSERT INTO network_events (org_id, actor_id, action, cidr)
               VALUES (%s, %s, 'removed', %s)""",
            (member.org_id, member.actor_id, row[0]),
        )
        remaining = [
            str(value[0])
            for value in connection.execute(
                "SELECT cidr FROM networks WHERE org_id = %s", (member.org_id,)
            ).fetchall()
        ]
        stranded = connection.execute(
            """SELECT id, host(address) FROM assets
               WHERE org_id = %s AND live FOR UPDATE""",
            (member.org_id,),
        ).fetchall()
        for asset_id, address in stranded:
            if not address_in_scope(address, remaining):
                connection.execute(
                    "UPDATE assets SET live = false WHERE org_id = %s AND id = %s",
                    (member.org_id, asset_id),
                )
                resolve_alert(
                    connection, member.org_id, asset_id, "retired", member.actor_id
                )
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@router.get("/networks/audit")
def network_audit(member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT e.id, e.action, e.cidr::text AS cidr, e.occurred_at, l.username AS actor
               FROM network_events e LEFT JOIN local_accounts l ON l.id = e.actor_id
               WHERE e.org_id = %s ORDER BY e.id DESC LIMIT 50""",
            (member.org_id,),
        ).fetchall()


# ----------------------------------------------------------- SNMP profiles


class SnmpProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=120)
    version: Literal["v2c", "v3"]
    port: int = Field(default=161, ge=1, le=65535)
    community: SecretStr | None = Field(default=None, max_length=128)
    username: str | None = Field(default=None, min_length=1, max_length=64)
    auth_protocol: Literal["SHA", "SHA-256", "SHA-512"] = "SHA-256"
    auth_key: SecretStr | None = Field(default=None, min_length=8, max_length=128)
    priv_protocol: Literal["AES-128", "AES-256"] = "AES-128"
    priv_key: SecretStr | None = Field(default=None, min_length=8, max_length=128)

    _name = field_validator("name", "username")(
        lambda value: clean_text(value) if value is not None else value
    )


PROFILE_FIELDS = """id, name, version, port, username,
    CASE WHEN version = 'v3' THEN auth_protocol END AS auth_protocol,
    CASE WHEN version = 'v3' THEN priv_protocol END AS priv_protocol, created_at"""


@router.get("/snmp-profiles")
def list_profiles(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        profiles = cursor.execute(
            f"SELECT {PROFILE_FIELDS} FROM snmp_profiles WHERE org_id = %s ORDER BY name",
            (member.org_id,),
        ).fetchall()
    return {"secrets_ready": available(), "profiles": profiles}


@router.post("/snmp-profiles", status_code=201)
def add_profile(payload: SnmpProfileInput, member: Admin):
    if payload.version == "v2c" and not payload.community:
        raise HTTPException(422, {"code": "community", "message": "Community required"})
    if payload.version == "v3" and not (
        payload.username and payload.auth_key and payload.priv_key
    ):
        raise HTTPException(
            422, {"code": "v3", "message": "SNMPv3 needs user, auth and privacy keys"}
        )
    secret = lambda value: seal(value.get_secret_value()) if value else None  # noqa: E731
    profile_id = uuid4()
    try:
        values = (
            (secret(payload.community), None, None, None, None, None)
            if payload.version == "v2c"
            else (
                None,
                payload.username,
                payload.auth_protocol,
                secret(payload.auth_key),
                payload.priv_protocol,
                secret(payload.priv_key),
            )
        )
        with connect_postgres() as connection:
            connection.execute(
                """INSERT INTO snmp_profiles (org_id, id, name, version, port, community,
                       username, auth_protocol, auth_key, priv_protocol, priv_key)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    member.org_id,
                    profile_id,
                    payload.name,
                    payload.version,
                    payload.port,
                    *values,
                ),
            )
    except SecretsUnavailable as error:
        raise HTTPException(
            503, {"code": "secrets", "message": "SENTINEL_SECRET_KEY is not set"}
        ) from error
    except UniqueViolation as error:
        raise HTTPException(409, "Profile name already used") from error
    return {"id": profile_id, "name": payload.name, "version": payload.version}


@router.delete("/snmp-profiles/{profile_id}", status_code=204)
def remove_profile(profile_id: UUID, member: Admin):
    with connect_postgres() as connection:
        if not connection.execute(
            "DELETE FROM snmp_profiles WHERE org_id = %s AND id = %s RETURNING id",
            (member.org_id, profile_id),
        ).fetchone():
            raise HTTPException(404, "Profile not found")
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


# ------------------------------------------------------- asset live checks


class MonitoringInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    live: bool
    check_icmp: bool = True
    tcp_ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(
        default_factory=list, max_length=8
    )
    snmp_profile_id: UUID | None = None
    syslog_enabled: bool = False

    @field_validator("snmp_profile_id", mode="before")
    @classmethod
    def uuid_text(cls, value):
        return UUID(value) if isinstance(value, str) and value else value or None

    @field_validator("tcp_ports")
    @classmethod
    def unique_ports(cls, ports: list[int]) -> list[int]:
        return sorted(set(ports))


def asset_monitoring(connection, org_id, asset_id):
    with connection.cursor(row_factory=dict_row) as cursor:
        row = cursor.execute(
            """SELECT a.id, a.name, host(a.address) AS address, a.kind, a.simulated,
                      a.live, a.check_icmp, a.tcp_ports, a.snmp_profile_id, a.syslog_enabled,
                      a.vendor, a.sys_name, a.sys_descr, a.sys_object_id, a.uptime_seconds,
                      a.facts_at,
                      (SELECT max(received_at) FROM syslog_messages s
                       WHERE s.org_id = a.org_id AND s.asset_id = a.id) AS last_log_at,
                      latest.detail, latest.observed_at, latest.reachable
               FROM assets a LEFT JOIN LATERAL (
                   SELECT detail, observed_at, reachable FROM monitoring_samples
                   WHERE org_id = a.org_id AND asset_id = a.id
                   ORDER BY observed_at DESC LIMIT 1
               ) latest ON true
               WHERE a.org_id = %s AND a.id = %s""",
            (org_id, asset_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Asset not found")
        networks = [
            str(value["cidr"])
            for value in cursor.execute(
                "SELECT cidr FROM networks WHERE org_id = %s", (org_id,)
            ).fetchall()
        ]
    row["in_scope"] = address_in_scope(row["address"], networks)
    row["vendor_label"] = LABELS.get(row["vendor"] or "")
    return row


@router.get("/assets/{asset_id}/monitoring")
def get_monitoring(asset_id: UUID, member: Member):
    with connect_postgres() as connection:
        return asset_monitoring(connection, member.org_id, asset_id)


@router.put("/assets/{asset_id}/monitoring")
def set_monitoring(asset_id: UUID, payload: MonitoringInput, member: Admin):
    with connect_postgres() as connection:
        current = asset_monitoring(connection, member.org_id, asset_id)
        if current["simulated"] and (payload.live or payload.syslog_enabled):
            raise HTTPException(
                422,
                {"code": "simulated", "message": "Synthetic devices stay simulated"},
            )
        if payload.live and not current["in_scope"]:
            raise HTTPException(
                422,
                {
                    "code": "outside",
                    "message": "Add a network that contains this address first.",
                },
            )
        if payload.live and not (
            payload.check_icmp or payload.tcp_ports or payload.snmp_profile_id
        ):
            raise HTTPException(
                422, {"code": "no_checks", "message": "Choose at least one check"}
            )
        if (
            payload.snmp_profile_id
            and not connection.execute(
                "SELECT 1 FROM snmp_profiles WHERE org_id = %s AND id = %s",
                (member.org_id, payload.snmp_profile_id),
            ).fetchone()
        ):
            raise HTTPException(422, {"code": "profile", "message": "Unknown profile"})
        connection.execute(
            """UPDATE assets SET live = %s, check_icmp = %s, tcp_ports = %s,
                   snmp_profile_id = %s, syslog_enabled = %s
               WHERE org_id = %s AND id = %s""",
            (
                payload.live,
                payload.check_icmp,
                payload.tcp_ports,
                payload.snmp_profile_id,
                payload.syslog_enabled,
                member.org_id,
                asset_id,
            ),
        )
        if current["live"] and not payload.live:
            resolve_alert(
                connection, member.org_id, asset_id, "retired", member.actor_id
            )
        return asset_monitoring(connection, member.org_id, asset_id)


def queue_job(connection, member, kind, **values) -> UUID:
    job_id = uuid4()
    connection.execute(
        """INSERT INTO collector_jobs (org_id, id, kind, cidr, asset_id, snmp_profile_id,
               tcp_ports, requested_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            member.org_id,
            job_id,
            kind,
            values.get("cidr"),
            values.get("asset_id"),
            values.get("snmp_profile_id"),
            values.get("tcp_ports", []),
            member.actor_id,
        ),
    )
    return job_id


@router.post("/assets/{asset_id}/probe", status_code=202)
def probe_now(asset_id: UUID, member: Admin):
    with connect_postgres() as connection:
        current = asset_monitoring(connection, member.org_id, asset_id)
        if current["simulated"] or not current["in_scope"]:
            raise HTTPException(
                422, {"code": "outside", "message": "Address is not in scope"}
            )
    rate_limit_jobs(member)
    with connect_postgres() as connection:
        job_id = queue_job(connection, member, "probe", asset_id=asset_id)
    return {"job_id": job_id, "status": "queued"}


# --------------------------------------------------------------- discovery


class DiscoveryJobInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    cidr: str = Field(min_length=1, max_length=49)
    tcp_ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(
        default_factory=lambda: [22, 80, 443], max_length=8
    )
    snmp_profile_id: UUID | None = None

    @field_validator("snmp_profile_id", mode="before")
    @classmethod
    def uuid_text(cls, value):
        return UUID(value) if isinstance(value, str) and value else value or None


@router.post("/discovery/jobs", status_code=202)
def start_discovery(payload: DiscoveryJobInput, member: Admin):
    with connect_postgres() as connection:
        networks = [
            str(row[0])
            for row in connection.execute(
                "SELECT cidr FROM networks WHERE org_id = %s", (member.org_id,)
            ).fetchall()
        ]
        try:
            network = validate_discovery(payload.cidr, networks)
        except ScopeError as error:
            raise scope_error(error) from error
        if (
            payload.snmp_profile_id
            and not connection.execute(
                "SELECT 1 FROM snmp_profiles WHERE org_id = %s AND id = %s",
                (member.org_id, payload.snmp_profile_id),
            ).fetchone()
        ):
            raise HTTPException(422, {"code": "profile", "message": "Unknown profile"})
    rate_limit_jobs(member)
    with connect_postgres() as connection:
        job_id = queue_job(
            connection,
            member,
            "discovery",
            cidr=str(network),
            snmp_profile_id=payload.snmp_profile_id,
            tcp_ports=sorted(set(payload.tcp_ports)),
        )
    return {"job_id": job_id, "status": "queued", "cidr": str(network)}


JOB_FIELDS = """j.id, j.kind, j.cidr::text AS cidr, j.asset_id, j.status, j.created_at,
    j.started_at, j.finished_at, j.scanned, jsonb_array_length(j.results) AS found,
    j.error, j.tcp_ports, l.username AS requested_by"""


@router.get("/discovery/jobs")
def list_jobs(member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            f"""SELECT {JOB_FIELDS} FROM collector_jobs j
                LEFT JOIN local_accounts l ON l.id = j.requested_by
                WHERE j.org_id = %s ORDER BY j.created_at DESC LIMIT 20""",
            (member.org_id,),
        ).fetchall()


@router.get("/discovery/jobs/{job_id}")
def get_job(job_id: UUID, member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        job = cursor.execute(
            f"""SELECT {JOB_FIELDS}, j.results FROM collector_jobs j
                LEFT JOIN local_accounts l ON l.id = j.requested_by
                WHERE j.org_id = %s AND j.id = %s""",
            (member.org_id, job_id),
        ).fetchone()
    if not job:
        raise HTTPException(404, "Job not found")
    return job


class ImportInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    addresses: list[str] = Field(min_length=1, max_length=256)


@router.post("/discovery/jobs/{job_id}/import")
def import_job(job_id: UUID, payload: ImportInput, member: Admin):
    wanted = set(payload.addresses)
    imported = 0
    with connect_postgres() as connection:
        job = connection.execute(
            """SELECT results, snmp_profile_id, status FROM collector_jobs
               WHERE org_id = %s AND id = %s AND kind = 'discovery'""",
            (member.org_id, job_id),
        ).fetchone()
        if not job or job[2] != "done":
            raise HTTPException(404, "Finished discovery job not found")
        networks = [
            str(row[0])
            for row in connection.execute(
                "SELECT cidr FROM networks WHERE org_id = %s", (member.org_id,)
            ).fetchall()
        ]
        for result in job[0]:
            address = result.get("address")
            if address not in wanted or not address_in_scope(address, networks):
                continue
            name = (
                result.get("sys_name")
                or (
                    f"{result['vendor_label']} {address}"
                    if result.get("vendor_label")
                    else None
                )
                or address
            )[:120]
            row = connection.execute(
                """INSERT INTO assets (org_id, id, name, address, kind, live, check_icmp,
                       tcp_ports, snmp_profile_id, vendor, sys_name, sys_descr, facts_at)
                   VALUES (%s, %s, %s, %s, %s, true, %s, %s, %s, %s, %s, %s,
                           CASE WHEN %s THEN clock_timestamp() END)
                   ON CONFLICT (org_id, address) DO NOTHING RETURNING id""",
                (
                    member.org_id,
                    uuid4(),
                    name,
                    address,
                    result.get("kind") or "other",
                    bool(result.get("icmp")),
                    list(result.get("open_ports") or [])[:8],
                    job[1] if result.get("snmp") else None,
                    result.get("vendor"),
                    result.get("sys_name"),
                    result.get("sys_descr"),
                    bool(result.get("snmp")),
                ),
            ).fetchone()
            if row:
                imported += 1
    return {"imported": imported}


# -------------------------------------------------------------------- logs

SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")


@router.get("/logs")
def list_logs(
    member: Member,
    q: Annotated[str, Query(max_length=200)] = "",
    severity: Annotated[int, Query(ge=0, le=7)] = 7,
    asset_id: UUID | None = None,
    vendor: Annotated[str, Query(max_length=40)] = "",
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT s.id, s.received_at, host(s.source) AS source, s.asset_id,
                      a.name AS asset_name, s.transport, s.facility, s.severity, s.hostname,
                      s.app, s.vendor, s.event_type, s.message, s.fields
               FROM syslog_messages s
               LEFT JOIN assets a ON a.org_id = s.org_id AND a.id = s.asset_id
               WHERE s.org_id = %s
                 AND (s.severity IS NULL OR s.severity <= %s)
                 AND (%s::uuid IS NULL OR s.asset_id = %s)
                 AND (%s = '' OR s.vendor = %s)
                 AND (%s::bigint IS NULL OR s.id < %s)
                 AND (%s = '' OR strpos(lower(s.message), lower(%s)) > 0)
               ORDER BY s.id DESC LIMIT %s""",
            (
                member.org_id,
                severity,
                asset_id,
                asset_id,
                vendor,
                vendor,
                before,
                before,
                q,
                q,
                limit,
            ),
        ).fetchall()


# ---------------------------------------------------------------- overview


def service_status(cursor) -> dict:
    rows = cursor.execute(
        """SELECT name, seen_at, detail,
                  seen_at > clock_timestamp() - %s * interval '1 second' AS online
           FROM service_heartbeats""",
        (ONLINE_SECONDS,),
    ).fetchall()
    services = {row["name"]: row for row in rows}
    syslog = services.get("syslog")
    return {
        "collector": services.get("collector"),
        "syslog": {
            **(syslog or {}),
            "port": int(os.getenv("SYSLOG_PUBLIC_PORT", "514")),
        }
        if syslog
        else None,
    }


@router.get("/overview")
def overview(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        counts = cursor.execute(
            """SELECT count(*) AS total,
                      count(*) FILTER (WHERE a.live) AS live,
                      count(*) FILTER (WHERE a.simulated) AS simulated,
                      count(*) FILTER (WHERE latest.reachable) AS up,
                      count(*) FILTER (WHERE latest.reachable = false) AS down,
                      count(*) FILTER (WHERE latest.reachable IS NULL) AS unknown,
                      count(*) FILTER (WHERE a.syslog_enabled) AS syslog
               FROM assets a LEFT JOIN LATERAL (
                   SELECT reachable FROM monitoring_samples
                   WHERE org_id = a.org_id AND asset_id = a.id
                   ORDER BY observed_at DESC LIMIT 1
               ) latest ON true WHERE a.org_id = %s""",
            (member.org_id,),
        ).fetchone()
        alerts = cursor.execute(
            """SELECT id, device_name, opened_at, acknowledged_at FROM monitoring_alerts
               WHERE org_id = %s AND resolved_at IS NULL ORDER BY opened_at DESC LIMIT 5""",
            (member.org_id,),
        ).fetchall()
        open_alerts = cursor.execute(
            """SELECT count(*) AS n FROM monitoring_alerts
               WHERE org_id = %s AND resolved_at IS NULL""",
            (member.org_id,),
        ).fetchone()["n"]
        logs = cursor.execute(
            """SELECT count(*) AS total,
                      count(*) FILTER (WHERE severity <= 3) AS errors
               FROM syslog_messages
               WHERE org_id = %s AND received_at > clock_timestamp() - interval '24 hours'""",
            (member.org_id,),
        ).fetchone()
        hourly = cursor.execute(
            """SELECT date_trunc('hour', received_at) AS hour, count(*) AS total,
                      count(*) FILTER (WHERE severity <= 3) AS errors
               FROM syslog_messages
               WHERE org_id = %s AND received_at > clock_timestamp() - interval '24 hours'
               GROUP BY 1 ORDER BY 1""",
            (member.org_id,),
        ).fetchall()
        vendors = cursor.execute(
            """SELECT vendor, count(*) AS n FROM assets
               WHERE org_id = %s AND vendor IS NOT NULL GROUP BY vendor ORDER BY n DESC""",
            (member.org_id,),
        ).fetchall()
        networks = cursor.execute(
            "SELECT count(*) AS n FROM networks WHERE org_id = %s", (member.org_id,)
        ).fetchone()["n"]
        schedule = cursor.execute(
            """SELECT enabled, interval_seconds, last_run FROM monitoring_schedules
               WHERE org_id = %s""",
            (member.org_id,),
        ).fetchone()
        services = service_status(cursor)
    for vendor in vendors:
        vendor["label"] = LABELS.get(vendor["vendor"], vendor["vendor"])
    return {
        "role": member.role,
        "assets": counts,
        "open_alerts": open_alerts,
        "alerts": alerts,
        "logs": logs,
        "hourly": hourly,
        "vendors": vendors,
        "networks": networks,
        "schedule": schedule,
        "services": services,
        "secrets_ready": available(),
        "generated_at": datetime.now().astimezone(),
    }
