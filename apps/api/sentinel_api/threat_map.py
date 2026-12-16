"""Attack map: where the attacks in the organization's own firewall logs come from.

Sources are the public source addresses of SIEM attack events (security_events, family 'attack'). Their place is
looked up in an offline GeoIP database (geoip.py, no network); without the database, events are only counted by
the country the firewall itself wrote, and nothing is drawn as a point. Private addresses are never placed.
The organization's own place comes from NAZAR_MAP_HOME ("name,latitude,longitude"; default Tashkent).
"""

import os
from typing import Annotated

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row

from . import geoip
from .auth import no_cache
from .inventory import Member
from .storage import connect_postgres

router = APIRouter(prefix="/siem", tags=["siem"], dependencies=[Depends(no_cache)])

SEVERITIES = ("critical", "high", "medium", "low")
MAX_SOURCES = 2000
MAX_EVENTS = 200
DEFAULT_HOME = ("Tashkent", 41.311, 69.279)


def home() -> dict:
    raw = os.getenv("NAZAR_MAP_HOME", "")
    try:
        name, lat, lon = (part.strip() for part in raw.split(","))
        place = (name[:60] or DEFAULT_HOME[0], float(lat), float(lon))
        if not (-90 <= place[1] <= 90 and -180 <= place[2] <= 180):
            raise ValueError
    except ValueError:
        place = DEFAULT_HOME
    return {"name": place[0], "lat": place[1], "lon": place[2]}


def severity_of(value: str) -> str:
    return value if value in SEVERITIES else "low"


@router.get("/geo")
def geo(
    member: Member,
    hours: Annotated[int, Query(ge=1, le=720)] = 24,
    since: Annotated[int, Query(ge=0)] = 0,
) -> dict:
    window = {"o": member.org_id, "h": hours, "since": since}
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            sources = cursor.execute(
                """SELECT host(src_ip) AS ip, severity, max(src_country) AS country, count(*) AS events
                   FROM security_events
                   WHERE org_id = %(o)s AND family = 'attack' AND src_ip IS NOT NULL
                     AND occurred_at > now() - make_interval(hours => %(h)s)
                   GROUP BY src_ip, severity ORDER BY count(*) DESC LIMIT %(limit)s""",
                {**window, "limit": MAX_SOURCES},
            ).fetchall()
            events = cursor.execute(
                """SELECT id, occurred_at, severity, name, action, host(src_ip) AS ip, dst_port, src_country
                   FROM security_events
                   WHERE org_id = %(o)s AND family = 'attack' AND src_ip IS NOT NULL AND id > %(since)s
                     AND occurred_at > now() - make_interval(hours => %(h)s)
                   ORDER BY id DESC LIMIT %(limit)s""",
                {**window, "limit": MAX_EVENTS},
            ).fetchall()
            targets = cursor.execute(
                """SELECT host(e.dst_ip) AS ip, a.name, a.kind, f.vendor, count(*) AS events,
                          count(*) FILTER (WHERE e.severity IN ('critical', 'high')) AS serious,
                          count(*) FILTER (WHERE e.action ~* '(block|drop|deny|reset|reject)') AS blocked
                   FROM security_events e
                   LEFT JOIN assets a ON a.org_id = e.org_id AND a.address = e.dst_ip
                   LEFT JOIN asset_snmp_facts f ON f.org_id = a.org_id AND f.asset_id = a.id
                   WHERE e.org_id = %(o)s AND e.family = 'attack' AND e.dst_ip IS NOT NULL
                     AND e.occurred_at > now() - make_interval(hours => %(h)s)
                   GROUP BY e.dst_ip, a.name, a.kind, f.vendor ORDER BY count(*) DESC LIMIT 8""",
                window,
            ).fetchall()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error

    totals = {"total": 0, "unlocated": 0, **dict.fromkeys(SEVERITIES, 0)}
    countries: dict[str, dict] = {}
    for row in sources:
        place = geoip.lookup(row["ip"])
        severity, count = severity_of(row["severity"]), row["events"]
        totals["total"] += count
        totals[severity] += count
        if place is None:
            totals["unlocated"] += count
        # The firewall's own country text is used only when there is no database answer.
        key = (
            (place.country if place else None)
            or (row["country"] or "").strip()[:60]
            or "—"
        )
        entry = countries.setdefault(
            key, {"country": key, "events": 0, **dict.fromkeys(SEVERITIES, 0)}
        )
        entry["events"] += count
        entry[severity] += count

    placed = []
    for row in reversed(events):  # oldest first, so a client can animate them in order
        place = geoip.lookup(row["ip"])
        if place is None:
            continue
        placed.append(
            {
                "id": row["id"],
                "occurred_at": row["occurred_at"],
                "severity": severity_of(row["severity"]),
                "name": row["name"],
                "action": row["action"],
                "ip": row["ip"],
                "dst_port": row["dst_port"],
                "country": place.country,
                "city": place.city,
                "lat": round(place.lat, 3),
                "lon": round(place.lon, 3),
            }
        )
    return {
        "hours": hours,
        "home": home(),
        "geoip": geoip.database_info(),
        "totals": totals,
        "countries": sorted(countries.values(), key=lambda c: -c["events"])[:20],
        "events": placed,
        "targets": targets,
        "last_id": max((row["id"] for row in events), default=since),
    }
