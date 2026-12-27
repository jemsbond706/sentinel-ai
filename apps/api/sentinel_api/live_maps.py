"""Live maps, one per zone, and the coverage of the organization's infrastructure.

- /live/system: the channels Nazar depends on (collector agents, monitored devices, syslog sources, edge events)
  with how much is flowing through each right now. A channel with nothing flowing is shown as down, never faked.
- /live/red: Red Team radar. Which assets are inside an approved, valid scope, when they were last tested in a
  pentest engagement and which confirmed findings or open vulnerabilities they carry. Read-only: nothing here
  starts a test.
- /live/coverage: for every asset, whether monitoring, log analysis and authorized testing reach it, plus the
  state of AI protection; the gaps are listed so they can be closed.

Every query is scoped to the caller's organization.
"""

from datetime import UTC, datetime, timedelta
from ipaddress import ip_network

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row

from . import scope_policy, vendors
from .auth import BoundedBodyRoute, no_cache
from .inventory import Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/live",
    tags=["live maps"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

MAX_ASSETS = 120  # drawn on a map; every count and the coverage score use all assets (up to MAX_COUNTED)
MAX_COUNTED = 5000
FRESH = timedelta(
    minutes=15
)  # a device sample or a log newer than this counts as "flowing now"
LOGS_FRESH = timedelta(hours=24)
TESTED_RECENTLY = timedelta(days=90)
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

ASSETS_SQL = """
SELECT a.id, a.name, a.kind, host(a.address) AS ip, a.simulated,
       s.reachable, s.latency_ms, s.observed_at, s.collector_id,
       f.vendor AS snmp_vendor, f.sys_name
FROM assets a
LEFT JOIN LATERAL (
    SELECT reachable, latency_ms, observed_at, collector_id FROM monitoring_samples m
    WHERE m.org_id = a.org_id AND m.asset_id = a.id ORDER BY observed_at DESC LIMIT 1
) s ON true
LEFT JOIN asset_snmp_facts f ON f.org_id = a.org_id AND f.asset_id = a.id
WHERE a.org_id = %(o)s ORDER BY a.name LIMIT %(limit)s"""

# The vendor the analyzer recognised in a drawn device's own recent logs. Only the given addresses are looked at,
# and only their latest messages, through syslog_messages_sender (migration 028): a busy firewall's day of logs
# is never scanned on a poll.
LOG_VENDORS_SQL = """
SELECT host(s.sender) AS ip, (
    SELECT e.vendor FROM (
        SELECT id FROM syslog_messages m
        WHERE m.org_id = %(o)s AND m.sender = s.sender AND m.received_at > now() - interval '24 hours'
        ORDER BY m.received_at DESC LIMIT 500
    ) m
    JOIN security_events e ON e.org_id = %(o)s AND e.syslog_id = m.id
    WHERE e.vendor IS NOT NULL ORDER BY e.id DESC LIMIT 1
) AS vendor
FROM unnest(%(ips)s::inet[]) AS s(sender)"""


def attach_log_vendors(cursor, org_id, rows: list[dict]) -> None:
    """Sets log_vendor on the first MAX_ASSETS rows (the ones that are drawn)."""
    drawn = rows[:MAX_ASSETS]
    if not drawn:
        return
    found = {
        r["ip"]: r["vendor"]
        for r in cursor.execute(
            LOG_VENDORS_SQL, {"o": org_id, "ips": [a["ip"] for a in drawn]}
        ).fetchall()
    }
    for a in drawn:
        a["log_vendor"] = found.get(a["ip"])


def load_assets(cursor, org_id) -> list[dict]:
    rows = cursor.execute(ASSETS_SQL, {"o": org_id, "limit": MAX_COUNTED}).fetchall()
    attach_log_vendors(cursor, org_id, rows)
    return rows


def unavailable(error: Exception):
    raise HTTPException(503, "Service temporarily unavailable") from error


def vendor_of(row: dict) -> str | None:
    """A key of vendors.LABELS: SNMP first (it identifies the device), else the vendor seen in its logs."""
    if row.get("snmp_vendor") in vendors.LABELS:
        return row["snmp_vendor"]
    text = (row.get("log_vendor") or "").lower().replace(" ", "")
    if not text:
        return None
    for needle, key in (
        ("forti", "fortinet"),
        ("palo", "paloalto"),
        ("checkpoint", "checkpoint"),
        ("asa", "cisco"),
        ("ftd", "cisco"),
        ("firepower", "cisco"),
    ):
        if needle in text:
            return key
    return next((key for key in vendors.LABELS if key in text), None)


def device_state(row: dict, now: datetime) -> str:
    if row["observed_at"] is None:
        return "unknown"
    if now - row["observed_at"] > FRESH:
        return "stale"
    return "up" if row["reachable"] else "down"


def query(
    sql_by_name: dict[str, tuple[str, dict]], org_id=None
) -> dict[str, list[dict]]:
    """Runs the named queries; with org_id, also loads the organization's assets as "assets"."""
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            rows = {
                name: cursor.execute(sql, params).fetchall()
                for name, (sql, params) in sql_by_name.items()
            }
            if org_id is not None:
                rows["assets"] = load_assets(cursor, org_id)
            return rows
    except psycopg.Error as error:
        unavailable(error)


@router.get("/system")
def system(member: Member) -> dict:
    o = {"o": member.org_id}
    rows = query(
        {
            "collectors": (
                """SELECT c.id, c.name, c.state, c.interval_seconds, c.last_seen_at,
                          (SELECT count(*) FROM monitoring_samples m WHERE m.org_id = c.org_id
                             AND m.collector_id = c.id AND m.observed_at > now() - interval '5 minutes') AS recent
                   FROM collector_agents c WHERE c.org_id = %(o)s AND c.state <> 'revoked' ORDER BY c.name""",
                o,
            ),
            "server": (
                """SELECT count(*) AS recent FROM monitoring_samples WHERE org_id = %(o)s AND collector_id IS NULL
                   AND observed_at > now() - interval '5 minutes'""",
                o,
            ),
            "sources": (
                """SELECT s.id, s.name, s.asset_id, s.enabled, s.last_seen,
                          (SELECT count(*) FROM syslog_messages m WHERE m.org_id = s.org_id AND m.source_id = s.id
                             AND m.received_at > now() - interval '5 minutes') AS recent
                   FROM syslog_sources s WHERE s.org_id = %(o)s ORDER BY s.name""",
                o,
            ),
            "edge": (
                """SELECT count(*) FILTER (WHERE family = 'attack') AS attacks, count(*) AS events
                   FROM security_events WHERE org_id = %(o)s AND occurred_at > now() - interval '5 minutes'""",
                o,
            ),
        },
        org_id=member.org_id,
    )
    now = datetime.now(UTC)
    collectors = []
    for c in rows["collectors"]:
        grace = timedelta(seconds=max(180, 3 * c["interval_seconds"]))
        alive = (
            c["state"] == "active"
            and c["last_seen_at"] is not None
            and now - c["last_seen_at"] < grace
        )
        collectors.append(
            {
                "id": str(c["id"]),
                "name": c["name"],
                "state": c["state"],
                "alive": alive,
                "last_seen": c["last_seen_at"],
                "per_minute": round(c["recent"] / 5, 1),
            }
        )
    devices = [
        {
            "id": str(a["id"]),
            "name": a["name"],
            "kind": a["kind"],
            "ip": a["ip"],
            "simulated": a["simulated"],
            "vendor": vendor_of(a),
            "sys_name": a["sys_name"],
            "state": device_state(a, now),
            "latency_ms": a["latency_ms"],
            "observed_at": a["observed_at"],
            "via": str(a["collector_id"]) if a["collector_id"] else None,
        }
        for a in rows["assets"]
    ]
    states = [d["state"] for d in devices]
    sources = [
        {
            "id": str(s["id"]),
            "name": s["name"],
            "asset_id": str(s["asset_id"]) if s["asset_id"] else None,
            "enabled": s["enabled"],
            "last_seen": s["last_seen"],
            "per_minute": round(s["recent"] / 5, 1),
            "alive": s["enabled"]
            and s["last_seen"] is not None
            and now - s["last_seen"] < FRESH,
        }
        for s in rows["sources"]
    ]
    edge = rows["edge"][0]
    return {
        "observed_at": now,
        "collectors": collectors,
        "devices": devices[:MAX_ASSETS],
        "truncated": len(devices) > MAX_ASSETS,
        "sources": sources,
        "server_per_minute": round(rows["server"][0]["recent"] / 5, 1),
        "edge": {
            "per_minute": round(edge["events"] / 5, 1),
            "attacks_per_minute": round(edge["attacks"] / 5, 1),
        },
        "totals": {
            "devices": len(devices),
            **{s: states.count(s) for s in ("up", "down", "stale", "unknown")},
            "channels_alive": sum(c["alive"] for c in collectors)
            + sum(s["alive"] for s in sources),
            "channels": len(collectors) + len(sources),
        },
    }


def approved_scopes(cursor, org_id) -> list[scope_policy.Authorization]:
    auths = cursor.execute(
        """SELECT id, state, valid_from, valid_to FROM scope_authorizations
           WHERE org_id = %(o)s AND state = 'approved' AND now() BETWEEN valid_from AND valid_to""",
        {"o": org_id},
    ).fetchall()
    by_id = {
        str(a["id"]): scope_policy.Authorization(
            str(a["id"]), a["state"], a["valid_from"], a["valid_to"]
        )
        for a in auths
    }
    if by_id:
        for t in cursor.execute(
            """SELECT authorization_id, kind, value, excluded FROM scope_targets
               WHERE org_id = %(o)s AND authorization_id = ANY(%(ids)s)""",
            {"o": org_id, "ids": list(by_id)},
        ).fetchall():
            try:
                target = scope_policy.parse_target(t["value"])
            except scope_policy.TargetError:
                continue
            auth = by_id[str(t["authorization_id"])]
            (auth.exclude if t["excluded"] else auth.include).append(target)
    return list(by_id.values())


def in_scope(scopes: list[scope_policy.Authorization], ip: str) -> bool:
    network = ip_network(ip)
    target = scope_policy.Target("network", str(network), network)
    return any(
        any(scope_policy.covers(t, target) for t in a.include)
        and not any(scope_policy.touches(t, target) for t in a.exclude)
        for a in scopes
    )


def red_rows(
    org_id,
) -> tuple[list[dict], list[scope_policy.Authorization], dict, list[dict]]:
    o = {"o": org_id}
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            scopes = approved_scopes(cursor, org_id)
            assets = load_assets(cursor, org_id)
            tests = {
                r["asset_id"]: r
                for r in cursor.execute(
                    """SELECT ea.asset_id,
                              max(coalesce(e.closed_at, LEAST(e.ends_at, now())))
                                  FILTER (WHERE e.state IN ('active', 'reporting', 'closed')) AS last_tested,
                              bool_or(e.state = 'active' AND now() BETWEEN e.starts_at AND e.ends_at) AS active
                       FROM pentest_engagement_assets ea
                       JOIN pentest_engagements e ON e.org_id = ea.org_id AND e.id = ea.engagement_id
                       WHERE ea.org_id = %(o)s GROUP BY ea.asset_id""",
                    o,
                ).fetchall()
            }
            findings: dict = {}
            for r in cursor.execute(
                """SELECT asset_id, severity, count(*) AS n FROM pentest_findings
                   WHERE org_id = %(o)s AND status = 'confirmed' AND asset_id IS NOT NULL GROUP BY asset_id, severity
                   UNION ALL
                   SELECT asset_id, severity, count(*) FROM vulnerabilities
                   WHERE org_id = %(o)s AND status IN ('open', 'in_progress') AND asset_id IS NOT NULL
                   GROUP BY asset_id, severity""",
                o,
            ).fetchall():
                bucket = findings.setdefault(
                    r["asset_id"], dict.fromkeys(SEVERITY_ORDER, 0)
                )
                bucket[r["severity"]] += r["n"]
            stats = cursor.execute(
                """SELECT (SELECT count(*) FROM pentest_engagements WHERE org_id = %(o)s AND state = 'active'
                             AND now() BETWEEN starts_at AND ends_at) AS active_engagements,
                          (SELECT count(*) FROM web_scans WHERE org_id = %(o)s
                             AND requested_at > now() - interval '30 days') AS web_scans_30d,
                          (SELECT count(*) FROM web_scans WHERE org_id = %(o)s AND state = 'running') AS web_scans_running""",
                o,
            ).fetchone()
    except psycopg.Error as error:
        unavailable(error)
    now = datetime.now(UTC)
    targets = []
    for a in assets:
        test = tests.get(a["id"], {})
        sev = findings.get(a["id"], dict.fromkeys(SEVERITY_ORDER, 0))
        last = test.get("last_tested")
        targets.append(
            {
                "id": str(a["id"]),
                "name": a["name"],
                "kind": a["kind"],
                "ip": a["ip"],
                "vendor": vendor_of(a),
                "in_scope": in_scope(scopes, a["ip"]),
                "last_tested": last,
                "days_since_test": (now - last).days if last else None,
                "active": bool(test.get("active")),
                "findings": sev,
                "worst": next((s for s in SEVERITY_ORDER if sev[s]), None),
                "device": device_state(a, now),
            }
        )
    return targets, scopes, stats, assets


@router.get("/red")
def red(member: Member, full: bool = False) -> dict:
    """The radar. full=true lists every asset (up to MAX_COUNTED) instead of the drawn MAX_ASSETS: the operator
    console looks assets up by name and ranks the whole surface."""
    targets, scopes, stats, _ = red_rows(member.org_id)
    hostnames = sorted(
        {t.value for a in scopes for t in a.include if t.kind == "hostname"}
    )
    findings = dict.fromkeys(SEVERITY_ORDER, 0)
    for t in targets:
        for s in SEVERITY_ORDER:
            findings[s] += t["findings"][s]
    scoped = [t for t in targets if t["in_scope"]]
    return {
        "observed_at": datetime.now(UTC),
        "targets": targets if full else targets[:MAX_ASSETS],
        "truncated": not full and len(targets) > MAX_ASSETS,
        "hostnames": hostnames[:40],
        "totals": {
            "assets": len(targets),
            "in_scope": len(scoped),
            "out_of_scope": len(targets) - len(scoped),
            "tested_90d": sum(
                t["days_since_test"] is not None and t["days_since_test"] <= 90
                for t in scoped
            ),
            "never_tested": sum(t["last_tested"] is None for t in scoped),
            "active_engagements": stats["active_engagements"],
            "web_scans_30d": stats["web_scans_30d"],
            "web_scans_running": stats["web_scans_running"],
            "scopes": len(scopes),
            "findings": findings,
        },
    }


@router.get("/coverage")
def coverage(member: Member) -> dict:
    targets, _, _, assets = red_rows(member.org_id)
    o = {"o": member.org_id}
    rows = query(
        {
            # A source is a network that many devices log through, so a device counts when its own address sent
            # a message in the last day (one index probe each), or when a live source is tied to it.
            "logs": (
                """SELECT a.id FROM assets a WHERE a.org_id = %(o)s AND (
                       EXISTS (SELECT 1 FROM syslog_messages m WHERE m.org_id = a.org_id
                               AND m.sender = a.address AND m.received_at > now() - interval '24 hours')
                       OR EXISTS (SELECT 1 FROM syslog_sources s WHERE s.org_id = a.org_id AND s.enabled
                                  AND s.asset_id = a.id AND s.last_seen > now() - interval '24 hours'))""",
                o,
            ),
            "ai": (
                """SELECT (SELECT mode FROM ai_firewall_policy WHERE org_id = %(o)s) AS firewall_mode,
                          (SELECT count(*) FROM ai_assets WHERE org_id = %(o)s) AS ai_assets,
                          (SELECT count(*) FROM ai_assets WHERE org_id = %(o)s AND NOT approved) AS unapproved,
                          (SELECT count(*) FROM ai_events WHERE org_id = %(o)s AND status = 'open'
                             AND NOT is_demo) AS open_threats,
                          (SELECT count(*) FROM ai_events WHERE org_id = %(o)s AND source = 'ai_firewall'
                             AND created_at > now() - interval '24 hours') AS checked_24h,
                          EXISTS (SELECT 1 FROM ai_settings WHERE org_id = %(o)s) AS assistant_configured,
                          (SELECT count(*) FROM agent_proposals WHERE org_id = %(o)s AND state = 'pending')
                             AS pending_proposals""",
                o,
            ),
        }
    )
    logs = {str(r["id"]) for r in rows["logs"]}
    now = datetime.now(UTC)
    layers = []
    for t in targets:
        asset_id = t["id"]
        monitored = t["device"] in ("up", "down")
        tested = (
            t["in_scope"]
            and t["days_since_test"] is not None
            and t["days_since_test"] <= 90
        )
        missing = [
            name
            for name, ok in (
                ("monitoring", monitored),
                ("logs", asset_id in logs),
                ("testing", tested),
            )
            if not ok
        ]
        layers.append(
            {
                **{k: t[k] for k in ("id", "name", "ip", "kind", "in_scope")},
                "missing": missing,
            }
        )
    count = len(layers)
    full = [x for x in layers if not x["missing"]]
    return {
        "observed_at": now,
        "assets": count,
        "layers": {
            "monitoring": sum("monitoring" not in x["missing"] for x in layers),
            "logs": sum("logs" not in x["missing"] for x in layers),
            "testing": sum("testing" not in x["missing"] for x in layers),
            "in_scope": sum(x["in_scope"] for x in layers),
        },
        "full": len(full),
        "score": round(100 * sum(3 - len(x["missing"]) for x in layers) / (3 * count))
        if count
        else 0,
        "gaps": sorted(
            (x for x in layers if x["missing"]), key=lambda x: -len(x["missing"])
        )[:12],
        "ai": rows["ai"][0],
    }
