"""SIEM and threat hunting: summary, event list and raw log search over the organization's own data.

All queries are bounded (time window, row limits) and scoped to the member's organization.
"""

from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row

from . import threat_intel
from .auth import BoundedBodyRoute, no_cache
from .inventory import Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/siem",
    tags=["siem"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

ANALYZER_STALE_SECONDS = 60
Severity = Literal["critical", "high", "medium", "low", "information"]
EVENT_FIELDS = """e.id, e.occurred_at, e.family, e.vendor, e.category, e.state, e.severity, e.name, e.subject,
    e.device, host(e.src_ip) AS src_ip, host(e.dst_ip) AS dst_ip, e.src_port, e.dst_port, e.src_country,
    e.action, e.repeats, e.message, s.name AS source"""
EVENT_JOIN = "LEFT JOIN syslog_sources s ON s.org_id = e.org_id AND s.id = e.source_id"


def like(text: str) -> str:
    """A literal ILIKE pattern: % and _ typed by a person are not wildcards."""
    return (
        "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    )


def analyzer(cursor) -> dict:
    row = cursor.execute(
        """SELECT heartbeat_at, processed, extract(epoch FROM clock_timestamp() - heartbeat_at)::int AS age
           FROM analyzer_status WHERE id = 1"""
    ).fetchone()
    if not row:
        return {"online": False, "heartbeat_at": None, "processed": 0}
    age = row.pop("age")
    return {**row, "online": age <= ANALYZER_STALE_SECONDS}


def unavailable(error: Exception) -> HTTPException:
    return HTTPException(503, "Service temporarily unavailable")


@router.get("/summary")
def summary(member: Member, hours: int = Query(24, ge=1, le=720)) -> dict:
    window = {"o": member.org_id, "h": hours}
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            totals = cursor.execute(
                """SELECT family, severity, count(*) AS n FROM security_events
                   WHERE org_id = %(o)s AND occurred_at > now() - make_interval(hours => %(h)s)
                   GROUP BY family, severity""",
                window,
            ).fetchall()
            timeline = cursor.execute(
                """SELECT date_trunc('hour', occurred_at) AS hour,
                          count(*) FILTER (WHERE family = 'attack') AS attacks,
                          count(*) FILTER (WHERE family = 'attack' AND severity IN ('critical', 'high')) AS severe,
                          count(*) FILTER (WHERE family = 'system' AND state = 'problem') AS problems
                   FROM security_events
                   WHERE org_id = %(o)s AND occurred_at > now() - make_interval(hours => %(h)s)
                   GROUP BY 1 ORDER BY 1""",
                window,
            ).fetchall()
            attackers = cursor.execute(
                """SELECT host(src_ip) AS ip, count(*) AS events, coalesce(sum(repeats), 0) AS repeats,
                          max(occurred_at) AS last_seen, max(src_country) AS country,
                          (array_agg(name ORDER BY occurred_at DESC))[1:3] AS attacks,
                          max(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                                            ELSE 1 END) AS rank
                   FROM security_events
                   WHERE org_id = %(o)s AND family = 'attack' AND src_ip IS NOT NULL
                     AND occurred_at > now() - make_interval(hours => %(h)s)
                   GROUP BY src_ip ORDER BY rank DESC, events DESC LIMIT 10""",
                window,
            ).fetchall()
            top_attacks = cursor.execute(
                """SELECT name, vendor, count(*) AS events, count(DISTINCT src_ip) AS sources FROM security_events
                   WHERE org_id = %(o)s AND family = 'attack'
                     AND occurred_at > now() - make_interval(hours => %(h)s)
                   GROUP BY name, vendor ORDER BY events DESC LIMIT 10""",
                window,
            ).fetchall()
            # Device problems with no later recovery for the same source, kind and subject.
            open_problems = cursor.execute(
                f"""SELECT {EVENT_FIELDS} FROM security_events e {EVENT_JOIN}
                   WHERE e.org_id = %(o)s AND e.family = 'system' AND e.state = 'problem'
                     AND e.occurred_at > now() - make_interval(hours => %(h)s)
                     AND NOT EXISTS (
                       SELECT 1 FROM security_events r
                       WHERE r.org_id = e.org_id AND r.family = 'system' AND r.state = 'recovered'
                         AND r.category = e.category AND r.source_id IS NOT DISTINCT FROM e.source_id
                         AND r.subject IS NOT DISTINCT FROM e.subject AND r.id > e.id)
                     AND e.id = (
                       SELECT max(p.id) FROM security_events p
                       WHERE p.org_id = e.org_id AND p.family = 'system' AND p.state = 'problem'
                         AND p.category = e.category AND p.source_id IS NOT DISTINCT FROM e.source_id
                         AND p.subject IS NOT DISTINCT FROM e.subject)
                   ORDER BY e.occurred_at DESC LIMIT 20""",
                window,
            ).fetchall()
            status = analyzer(cursor)
            for row in attackers:
                known = threat_intel.lookup(connection, row["ip"], online=False)
                row["intel"] = (
                    {
                        "verdict": known["verdict"],
                        "feeds": [f["label"] for f in known["feeds"]],
                        "summary": threat_intel.short(known),
                    }
                    if known
                    else None
                )
    except psycopg.Error as error:
        raise unavailable(error) from error
    counts = {"attack": {}, "system": {}}
    for row in totals:
        counts[row["family"]][row["severity"]] = row["n"]
    for row in attackers:
        row.pop("rank")
    return {
        "hours": hours,
        "counts": counts,
        "timeline": timeline,
        "attackers": attackers,
        "attacks": top_attacks,
        "open_problems": open_problems,
        "analyzer": status,
    }


@router.get("/events")
def events(
    member: Member,
    family: Literal["attack", "system"] | None = None,
    severity: Severity | None = None,
    category: list[str] = Query(default=[], max_length=5),
    ip: str | None = Query(None, max_length=45),
    q: str | None = Query(None, min_length=2, max_length=100),
    hours: int = Query(24, ge=1, le=720),
    before: int | None = Query(None, ge=1),
    limit: int = Query(100, ge=1, le=200),
) -> dict:
    clauses = [
        "e.org_id = %(o)s",
        "e.occurred_at > now() - make_interval(hours => %(h)s)",
    ]
    params: dict = {"o": member.org_id, "h": hours, "limit": limit}
    if family:
        clauses.append("e.family = %(family)s")
        params["family"] = family
    if severity:
        clauses.append("e.severity = %(severity)s")
        params["severity"] = severity
    if category:
        clauses.append("e.category = ANY(%(category)s)")
        params["category"] = [c[:40] for c in category]
    if ip:
        clauses.append("(host(e.src_ip) = %(ip)s OR host(e.dst_ip) = %(ip)s)")
        params["ip"] = ip.strip()
    if q:
        clauses.append(
            "(e.name ILIKE %(q)s OR e.message ILIKE %(q)s OR e.subject ILIKE %(q)s OR e.device ILIKE %(q)s)"
        )
        params["q"] = like(q.strip())
    if before:
        clauses.append("e.id < %(before)s")
        params["before"] = before
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            rows = cursor.execute(
                f"""SELECT {EVENT_FIELDS} FROM security_events e {EVENT_JOIN}
                    WHERE {" AND ".join(clauses)} ORDER BY e.id DESC LIMIT %(limit)s""",
                params,
            ).fetchall()
    except psycopg.Error as error:
        raise unavailable(error) from error
    return {"events": rows, "next": rows[-1]["id"] if len(rows) == limit else None}


@router.get("/search")
def search(
    member: Member,
    q: str = Query(min_length=2, max_length=100),
    hours: int = Query(24, ge=1, le=720),
    limit: int = Query(100, ge=1, le=200),
) -> dict:
    """Threat hunting over the raw syslog lines kept for this organization (literal text match)."""
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            rows = cursor.execute(
                """SELECT m.id, m.received_at, host(m.sender) AS sender, m.severity, m.hostname, m.app,
                          m.message, s.name AS source
                   FROM syslog_messages m
                   LEFT JOIN syslog_sources s ON s.org_id = m.org_id AND s.id = m.source_id
                   WHERE m.org_id = %(o)s AND m.received_at > now() - make_interval(hours => %(h)s)
                     AND (m.message ILIKE %(q)s OR m.hostname ILIKE %(q)s OR host(m.sender) = %(raw)s)
                   ORDER BY m.id DESC LIMIT %(limit)s""",
                {
                    "o": member.org_id,
                    "h": hours,
                    "q": like(q.strip()),
                    "raw": q.strip(),
                    "limit": limit,
                },
            ).fetchall()
    except psycopg.Error as error:
        raise unavailable(error) from error
    return {"lines": rows, "truncated": len(rows) == limit}
