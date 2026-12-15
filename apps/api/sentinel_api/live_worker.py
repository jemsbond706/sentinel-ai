"""Collector side of live monitoring: scheduled checks, discovery and probe jobs.

Network I/O never runs inside a database transaction. Work is claimed in one
short transaction, executed, then written back in another.
"""

import asyncio
import logging
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

from psycopg.types.json import Jsonb

from .alerts import open_alert, resolve_alert
from .exposure import assess, score
from .live_probe import ProbeReport, SnmpCredentials, probe, sweep
from .scope import ScopeError, address_in_scope, hosts, validate_discovery
from .secrets_box import SecretsUnavailable, unseal
from .storage import connect_postgres
from .vendors import LABELS, suggested_kind

logger = logging.getLogger(__name__)

MAX_LIVE_ASSETS = 500
_last_heartbeat = 0.0


def concurrency() -> int:
    try:
        return min(max(int(os.getenv("LIVE_CONCURRENCY", "32")), 1), 256)
    except ValueError:
        return 32


@dataclass
class LiveAsset:
    id: UUID
    name: str
    address: str
    check_icmp: bool
    tcp_ports: list[int]
    snmp_profile_id: UUID | None


@dataclass
class LiveWork:
    org_id: UUID
    networks: list[str]
    assets: list[LiveAsset] = field(default_factory=list)
    credentials: dict[UUID, SnmpCredentials | None] = field(default_factory=dict)


def load_credentials(connection, org_id, profile_ids) -> dict:
    if not profile_ids:
        return {}
    rows = connection.execute(
        """SELECT id, version, port, community, username, auth_protocol, auth_key,
                  priv_protocol, priv_key
           FROM snmp_profiles WHERE org_id = %s AND id = ANY(%s)""",
        (org_id, list(profile_ids)),
    ).fetchall()
    result = {}
    for row in rows:
        try:
            result[row[0]] = SnmpCredentials(
                version=row[1],
                port=row[2],
                community=unseal(row[3]),
                username=row[4],
                auth_protocol=row[5],
                auth_key=unseal(row[6]),
                priv_protocol=row[7],
                priv_key=unseal(row[8]),
            )
        except SecretsUnavailable:
            logger.warning(
                "SNMP profile cannot be decrypted; check SENTINEL_SECRET_KEY"
            )
            result[row[0]] = None
    return result


def org_networks(connection, org_id) -> list[str]:
    return [
        str(row[0])
        for row in connection.execute(
            "SELECT cidr FROM networks WHERE org_id = %s", (org_id,)
        ).fetchall()
    ]


def load_live_work(connection, org_id) -> LiveWork | None:
    rows = connection.execute(
        """SELECT id, name, host(address), check_icmp, tcp_ports, snmp_profile_id
           FROM assets WHERE org_id = %s AND live AND NOT simulated
           ORDER BY address LIMIT %s""",
        (org_id, MAX_LIVE_ASSETS),
    ).fetchall()
    if not rows:
        return None
    work = LiveWork(org_id, org_networks(connection, org_id))
    for row in rows:
        asset = LiveAsset(row[0], row[1], row[2], row[3], list(row[4] or []), row[5])
        if not address_in_scope(asset.address, work.networks):
            logger.warning("Skipping live asset outside approved networks")
            continue
        work.assets.append(asset)
    work.credentials = load_credentials(
        connection,
        org_id,
        {asset.snmp_profile_id for asset in work.assets if asset.snmp_profile_id},
    )
    return work


async def run_checks(work: LiveWork) -> list[tuple[LiveAsset, ProbeReport]]:
    limit = asyncio.Semaphore(concurrency())

    async def one(asset: LiveAsset):
        async with limit:
            credentials = (
                work.credentials.get(asset.snmp_profile_id)
                if asset.snmp_profile_id
                else None
            )
            report = await probe(
                asset.address,
                check_icmp=asset.check_icmp,
                tcp_ports=asset.tcp_ports,
                snmp_credentials=credentials,
            )
            if asset.snmp_profile_id and credentials is None:
                from .live_probe import SnmpFacts

                report.snmp = SnmpFacts(False, "auth")
            return asset, report

    return list(await asyncio.gather(*(one(asset) for asset in work.assets)))


def store_report(connection, org_id, asset_id, name, report: ProbeReport, scheduled):
    protocol, outcome = report.primary
    if protocol is None:
        return None
    reachable = report.reachable
    error = None if reachable else getattr(outcome, "error", None) or "unreachable"
    observed = connection.execute(
        """INSERT INTO monitoring_samples
           (org_id, asset_id, reachable, latency_ms, scheduled, collector_protocol,
            collector_error, detail)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING observed_at""",
        (
            org_id,
            asset_id,
            reachable,
            report.latency_ms,
            scheduled,
            protocol,
            error,
            Jsonb(report.detail()),
        ),
    ).fetchone()[0]
    if report.snmp and report.snmp.ok:
        connection.execute(
            """UPDATE assets SET vendor = COALESCE(%s, vendor), sys_name = %s,
                   sys_descr = %s, sys_object_id = %s, uptime_seconds = %s,
                   facts_at = clock_timestamp()
               WHERE org_id = %s AND id = %s""",
            (
                report.snmp.vendor,
                report.snmp.sys_name,
                report.snmp.sys_descr,
                report.snmp.sys_object_id,
                report.snmp.uptime_seconds,
                org_id,
                asset_id,
            ),
        )
    if reachable:
        resolve_alert(connection, org_id, asset_id)
    else:
        open_alert(connection, org_id, asset_id, name, observed)
    return observed


def run_live_work(work: LiveWork | None) -> None:
    if not work or not work.assets:
        return
    results = asyncio.run(run_checks(work))
    with connect_postgres() as connection:
        for asset, report in results:
            # The asset may have been deleted or switched off while checks ran.
            still_live = connection.execute(
                """SELECT 1 FROM assets WHERE org_id = %s AND id = %s AND live
                   AND host(address) = %s FOR UPDATE""",
                (work.org_id, asset.id, asset.address),
            ).fetchone()
            if still_live:
                store_report(
                    connection, work.org_id, asset.id, asset.name, report, True
                )


def _discovery_result(report: ProbeReport, existing: dict[str, UUID]) -> dict:
    snmp = report.snmp if report.snmp and report.snmp.ok else None
    open_ports = sorted(port for port, outcome in report.tcp.items() if outcome.ok)
    vendor = snmp.vendor if snmp else None
    return {
        "address": report.address,
        "latency_ms": report.latency_ms,
        "icmp": bool(report.icmp and report.icmp.ok),
        "open_ports": open_ports,
        "snmp": bool(snmp),
        "sys_name": snmp.sys_name if snmp else None,
        "sys_descr": snmp.sys_descr if snmp else None,
        "vendor": vendor,
        "vendor_label": LABELS.get(vendor or "", None),
        "kind": suggested_kind(vendor, open_ports),
        "asset_id": str(existing[report.address])
        if report.address in existing
        else None,
    }


def process_collector_job() -> bool:
    with connect_postgres() as connection:
        job = connection.execute(
            """SELECT org_id, id, kind, cidr, asset_id, snmp_profile_id, tcp_ports
               FROM collector_jobs WHERE status = 'queued'
               ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED"""
        ).fetchone()
        if not job:
            return False
        org_id, job_id, kind, cidr, asset_id, profile_id, ports = job
        connection.execute(
            """UPDATE collector_jobs SET status = 'running', started_at = clock_timestamp()
               WHERE org_id = %s AND id = %s""",
            (org_id, job_id),
        )
        networks = org_networks(connection, org_id)
        credentials = load_credentials(
            connection, org_id, {profile_id} if profile_id else set()
        ).get(profile_id)
        asset = None
        if kind == "probe":
            asset = connection.execute(
                """SELECT id, name, host(address), check_icmp, tcp_ports, snmp_profile_id
                   FROM assets WHERE org_id = %s AND id = %s""",
                (org_id, asset_id),
            ).fetchone()
            if asset and asset[5]:
                credentials = load_credentials(connection, org_id, {asset[5]}).get(
                    asset[5]
                )
        existing = {
            row[0]: row[1]
            for row in connection.execute(
                "SELECT host(address), id FROM assets WHERE org_id = %s", (org_id,)
            ).fetchall()
        }

    error, results, scanned = None, [], 0
    try:
        if kind == "exposure":
            scanned, results = run_exposure(org_id, networks)
        elif kind == "discovery":
            network = validate_discovery(str(cidr), networks)
            addresses = hosts(network)
            scanned = len(addresses)
            reports = asyncio.run(
                sweep(
                    addresses,
                    tcp_ports=list(ports or []),
                    snmp_credentials=credentials,
                    concurrency=max(concurrency(), 32),
                )
            )
            results = [_discovery_result(report, existing) for report in reports]
        elif asset is None:
            error = "Asset no longer exists"
        elif not address_in_scope(asset[2], networks):
            raise ScopeError(
                "outside", "The address is outside your approved networks."
            )
        else:
            scanned = 1
            report = asyncio.run(
                probe(
                    asset[2],
                    check_icmp=asset[3],
                    tcp_ports=list(asset[4] or []),
                    snmp_credentials=credentials,
                )
            )
            if asset[5] and credentials is None:
                from .live_probe import SnmpFacts

                report.snmp = SnmpFacts(False, "auth")
            results = [{"address": asset[2], **report.detail()}]
            with connect_postgres() as connection:
                store_report(connection, org_id, asset[0], asset[1], report, False)
    except ScopeError as scope_error:
        error = str(scope_error)
    except Exception:  # keep the worker alive; record a safe message
        logger.exception("Collector job failed")
        error = "The collector could not finish this job."

    with connect_postgres() as connection:
        connection.execute(
            """UPDATE collector_jobs SET status = %s, finished_at = clock_timestamp(),
                   scanned = %s, results = %s, error = %s
               WHERE org_id = %s AND id = %s""",
            (
                "failed" if error else "done",
                scanned,
                Jsonb(results),
                error,
                org_id,
                job_id,
            ),
        )
    return True


def run_exposure(org_id, networks) -> tuple[int, list]:
    with connect_postgres() as connection:
        assets = [
            row
            for row in connection.execute(
                """SELECT a.id, host(a.address), p.version, a.syslog_enabled
                   FROM assets a LEFT JOIN snmp_profiles p
                     ON p.org_id = a.org_id AND p.id = a.snmp_profile_id
                   WHERE a.org_id = %s AND a.live AND NOT a.simulated
                   ORDER BY a.address LIMIT %s""",
                (org_id, MAX_LIVE_ASSETS),
            ).fetchall()
            if address_in_scope(row[1], networks)
        ]

    async def everything():
        limit = asyncio.Semaphore(concurrency())

        async def one(asset):
            async with limit:
                return asset, await assess(
                    asset[1], snmp_version=asset[2], syslog=asset[3]
                )

        return await asyncio.gather(*(one(asset) for asset in assets))

    outcome = asyncio.run(everything())
    summary = []
    with connect_postgres() as connection:
        for (asset_id, address, _version, _syslog), findings in outcome:
            keys = [finding.check_key for finding in findings]
            for finding in findings:
                connection.execute(
                    """INSERT INTO exposure_findings (org_id, id, asset_id, check_key, severity, detail)
                       VALUES (%s, gen_random_uuid(), %s, %s, %s, %s)
                       ON CONFLICT (org_id, asset_id, check_key) DO UPDATE SET
                           severity = EXCLUDED.severity, detail = EXCLUDED.detail,
                           last_seen = clock_timestamp(),
                           status = CASE WHEN exposure_findings.status = 'fixed'
                                         THEN 'open' ELSE exposure_findings.status END""",
                    (
                        org_id,
                        asset_id,
                        finding.check_key,
                        finding.severity,
                        Jsonb(finding.detail),
                    ),
                )
            connection.execute(
                """UPDATE exposure_findings SET status = 'fixed', last_seen = clock_timestamp()
                   WHERE org_id = %s AND asset_id = %s AND status = 'open'
                     AND NOT (check_key = ANY(%s))""",
                (org_id, asset_id, keys),
            )
            summary.append(
                {
                    "address": address,
                    "findings": len(findings),
                    "score": score([finding.severity for finding in findings]),
                }
            )
    return len(assets), summary


def heartbeat(name: str, detail: dict | None = None, every: float = 10.0) -> None:
    global _last_heartbeat
    now = datetime.now(UTC).timestamp()
    if name == "collector" and now - _last_heartbeat < every:
        return
    if name == "collector":
        _last_heartbeat = now
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO service_heartbeats (name, seen_at, detail)
               VALUES (%s, clock_timestamp(), %s)
               ON CONFLICT (name) DO UPDATE SET seen_at = EXCLUDED.seen_at,
                   detail = EXCLUDED.detail""",
            (name, Jsonb(detail or {})),
        )
