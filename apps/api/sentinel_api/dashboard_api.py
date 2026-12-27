"""One read-only summary of an organization's security data for the dashboards (`GET /dashboard/security`).

Everything is computed from data Nazar already holds (vulnerability register, incidents, SIEM events from
syslog, the AI agent, web checks). Nothing is estimated: when a figure has no data, it is null and the
dashboard says so.

Security posture is a transparent score: 100 minus capped penalties, each returned with its count so a person
can see why the score is what it is (docs/DASHBOARDS.md).
"""

from datetime import UTC, datetime

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row

from .auth import BoundedBodyRoute, no_cache
from .inventory import Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/dashboard",
    tags=["dashboard"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

# (factor, points per item, cap). Order is the order shown.
PENALTIES = (
    ("kev", 15, 30),  # active vulnerabilities exploited in real attacks (CISA KEV)
    ("critical_vulns", 10, 30),
    ("high_vulns", 4, 16),
    ("overdue_vulns", 3, 12),
    ("critical_incidents", 12, 24),
    ("high_incidents", 6, 18),
    ("attackers", 2, 10),  # distinct sources of high/critical attacks in the last 24 h
    (
        "device_problems",
        3,
        12,
    ),  # unresolved device problems (link, VPN, HA, power, disk, ...)
)
SERVICE_TOPICS = ("link", "vpn", "ha", "routing", "license")
RESOURCE_TOPICS = ("cpu", "memory", "disk", "temperature", "power", "fan")


def posture(counts: dict) -> dict:
    factors = []
    score = 100
    for key, points, cap in PENALTIES:
        n = int(counts.get(key) or 0)
        penalty = min(cap, n * points)
        score -= penalty
        factors.append({"key": key, "count": n, "penalty": penalty})
    score = max(0, score)
    grade = "good" if score >= 85 else "fair" if score >= 60 else "poor"
    return {"score": score, "grade": grade, "factors": factors}


OPEN_PROBLEMS = """
    SELECT e.category, e.device, e.subject, e.name, e.occurred_at, e.severity FROM security_events e
    WHERE e.org_id = %(o)s AND e.family = 'system' AND e.state = 'problem' AND e.category = ANY(%(topics)s)
      AND e.occurred_at > now() - interval '7 days'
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
    ORDER BY e.occurred_at DESC LIMIT 50"""

# Detection time: from the first evidence to the incident. For agent incidents the evidence is the first event
# from the correlated attacker in the hour before; for monitoring incidents it is the alert's opening.
MTTD = """
    SELECT count(*) AS n, avg(extract(epoch FROM i.created_at - first.at)) AS seconds FROM incidents i
    CROSS JOIN LATERAL (
        SELECT CASE
          WHEN i.alert_id IS NOT NULL THEN
            (SELECT opened_at FROM monitoring_alerts a WHERE a.org_id = i.org_id AND a.id = i.alert_id)
          WHEN i.correlation_key LIKE 'attack:%%' THEN
            (SELECT min(occurred_at) FROM security_events s
             WHERE s.org_id = i.org_id AND s.family = 'attack'
               AND host(s.src_ip) = substr(i.correlation_key, 8)
               AND s.occurred_at BETWEEN i.created_at - interval '1 hour' AND i.created_at)
        END AS at
    ) first
    WHERE i.org_id = %(o)s AND i.created_at > now() - interval '30 days' AND first.at IS NOT NULL
      AND first.at <= i.created_at"""


@router.get("/security")
def security(member: Member) -> dict:
    params = {"o": member.org_id, "topics": list(SERVICE_TOPICS + RESOURCE_TOPICS)}
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            vulns = cursor.execute(
                """SELECT
                     count(*) FILTER (WHERE severity = 'critical') AS critical_vulns,
                     count(*) FILTER (WHERE severity = 'high') AS high_vulns,
                     count(*) FILTER (WHERE due_at < now()) AS overdue_vulns,
                     count(*) FILTER (WHERE EXISTS (SELECT 1 FROM kev k WHERE k.cve = ANY(v.cve))) AS kev
                   FROM vulnerabilities v
                   WHERE org_id = %(o)s AND status IN ('open', 'in_progress')""",
                params,
            ).fetchone()
            incidents = cursor.execute(
                """SELECT count(*) FILTER (WHERE severity = 'critical') AS critical_incidents,
                          count(*) FILTER (WHERE severity = 'high') AS high_incidents,
                          count(*) AS open_incidents
                   FROM incidents WHERE org_id = %(o)s AND status NOT IN ('resolved', 'closed')""",
                params,
            ).fetchone()
            rate = cursor.execute(
                """SELECT count(*) FILTER (WHERE occurred_at > now() - interval '5 minutes') AS last5,
                          count(*) AS last24,
                          count(DISTINCT src_ip) FILTER (
                              WHERE family = 'attack' AND severity IN ('high', 'critical')) AS attackers
                   FROM security_events
                   WHERE org_id = %(o)s AND occurred_at > now() - interval '24 hours'""",
                params,
            ).fetchone()
            timeline = cursor.execute(
                """SELECT date_trunc('hour', occurred_at) AS hour, count(*) AS events
                   FROM security_events
                   WHERE org_id = %(o)s AND occurred_at > now() - interval '24 hours'
                   GROUP BY 1 ORDER BY 1""",
                params,
            ).fetchall()
            problems = cursor.execute(OPEN_PROBLEMS, params).fetchall()
            mttd = cursor.execute(MTTD, params).fetchone()
            matrix = cursor.execute(
                """SELECT a.id AS asset_id, a.name, host(a.address) AS address,
                          count(*) FILTER (WHERE v.severity = 'critical') AS critical,
                          count(*) FILTER (WHERE v.severity = 'high') AS high,
                          count(*) FILTER (WHERE v.severity = 'medium') AS medium,
                          count(*) FILTER (WHERE v.severity = 'low') AS low,
                          bool_or(EXISTS (SELECT 1 FROM kev k WHERE k.cve = ANY(v.cve))) AS kev
                   FROM vulnerabilities v JOIN assets a ON a.org_id = v.org_id AND a.id = v.asset_id
                   WHERE v.org_id = %(o)s AND v.status IN ('open', 'in_progress')
                   GROUP BY a.id, a.name, a.address
                   ORDER BY critical DESC, high DESC, medium DESC, a.name LIMIT 12""",
                params,
            ).fetchall()
            unassigned = cursor.execute(
                """SELECT count(*) FROM vulnerabilities
                   WHERE org_id = %(o)s AND status IN ('open', 'in_progress') AND asset_id IS NULL""",
                params,
            ).fetchone()["count"]
            sources = cursor.execute(
                "SELECT count(*) FILTER (WHERE enabled) AS n FROM syslog_sources WHERE org_id = %(o)s",
                params,
            ).fetchone()["n"]
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error

    by_topic: dict[str, list] = {}
    for problem in problems:
        by_topic.setdefault(problem["category"], []).append(problem)
    counts = {
        **vulns,
        **incidents,
        "attackers": rate["attackers"],
        "device_problems": len(problems),
    }
    return {
        "generated_at": datetime.now(UTC),
        "posture": posture(counts),
        "counts": counts,
        "events": {
            "per_second": round(rate["last5"] / 300, 3),
            "last_5_minutes": rate["last5"],
            "last_24_hours": rate["last24"],
            "by_hour": timeline,
            "sources": sources,
        },
        "mttd": {
            "seconds": round(float(mttd["seconds"]))
            if mttd["seconds"] is not None
            else None,
            "incidents": mttd["n"],
        },
        "services": {
            topic: [_problem(p) for p in by_topic.get(topic, [])]
            for topic in SERVICE_TOPICS
        },
        "resources": {
            topic: [_problem(p) for p in by_topic.get(topic, [])]
            for topic in RESOURCE_TOPICS
        },
        "risk_matrix": matrix,
        "unassigned_vulns": unassigned,
    }


def _problem(row: dict) -> dict:
    return {
        "device": row["device"],
        "subject": row["subject"],
        "name": row["name"],
        "severity": row["severity"],
        "since": row["occurred_at"],
    }
