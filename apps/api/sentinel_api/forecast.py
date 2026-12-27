"""Where the measurements are heading (`/forecasts`).

A straight robust line (Theil-Sen) through hourly medians, tried first on data it has not seen: when it does not beat
"nothing changes", no date is given. Every forecast says how much data it stands on, how wrong it was in that trial and
how sure it is. A date in a calendar is a known fact, shown apart from the guesses.
"""

from __future__ import annotations

from datetime import timedelta
from statistics import median

from fastapi import APIRouter, Depends, HTTPException
from psycopg.types.json import Jsonb

from . import datacenter, insight, metrics
from .auth import BoundedBodyRoute, no_cache
from .common import database, now
from .documents import plain_json
from .inventory import Member

router = APIRouter(tags=["forecasts"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
PAST, AHEAD = 14, 14  # days
LEAST_HOURS, LEAST_DAYS = 48, 3
WATCHED = ("temperature", "inlet_temperature", "supply_temperature", "humidity", "battery_temperature", "battery_charge", "runtime", "fuel", "load", "power")  # fmt: skip


def line(points: list[tuple[float, float]]) -> tuple[float, float]:
    """Slope per day and level at time 0. The median of slopes is not moved by a few wild readings."""
    step = max(len(points) // 120, 1)  # 120 points give 7140 pairs: enough, and quick
    p = points[::step]
    slopes = [(b[1] - a[1]) / (b[0] - a[0]) for i, a in enumerate(p) for b in p[i + 1 :] if b[0] - a[0] >= 0.25]  # fmt: skip
    slope = median(slopes) if slopes else 0.0
    return slope, median(y - slope * x for x, y in points)


def look_ahead(points: list[tuple[float, float]], limits: dict) -> dict:
    """`points` are (days, value), oldest first, the last at day 0."""
    span = points[-1][0] - points[0][0] if points else 0
    base = {"hours": len(points), "days": round(span, 1), "current": round(points[-1][1], 2) if points else None}  # fmt: skip
    if len(points) < LEAST_HOURS or span < LEAST_DAYS:
        return {**base, "state": "little_data", "needs": {"hours": LEAST_HOURS, "days": LEAST_DAYS}}  # fmt: skip
    # The trial: the last quarter is hidden from the line and then compared with it.
    cut = points[0][0] + span * 0.75
    known, hidden = (
        [p for p in points if p[0] <= cut],
        [p for p in points if p[0] > cut],
    )
    if len(known) < 24 or len(hidden) < 6:
        return {**base, "state": "little_data", "needs": {"hours": LEAST_HOURS, "days": LEAST_DAYS}}  # fmt: skip
    slope, level = line(known)
    still = median(y for _, y in known[-24:])
    # Medians, so a single wild reading decides neither.
    error = median(abs(level + slope * x - y) for x, y in hidden)
    naive = median(abs(still - y) for _, y in hidden)
    slope, level = line(points)
    noise = median(abs(level + slope * x - y) for x, y in points)
    out = {**base, "error": round(max(error, noise), 3), "naive_error": round(naive, 3), "per_day": round(slope, 3)}  # fmt: skip
    if abs(slope) * span < 3 * max(noise, 1e-9) or error > naive * 0.8:
        return {**out, "state": "no_trend"}
    # Up to 80: a line cannot know what will be done to the equipment tomorrow.
    trust = round(min(80, 30 + 25 * (1 - error / naive) + 25 * min(span / PAST, 1)))
    # The farther ahead, the wider: the error of the trial grows with the distance beyond what was tried.
    reach = max(span * 0.25, 0.5)
    margin = lambda d: max(error, noise) * (1 + d / reach)  # noqa: E731
    out |= {"state": "trend", "confidence": trust, "path": [{"day": d, "value": round(level + slope * d, 2), "low": round(level + slope * d - margin(d), 2), "high": round(level + slope * d + margin(d), 2)} for d in (0, 1, 2, 3, 5, 7, 10, 14)]}  # fmt: skip
    ends = ("high_warning", "high_critical") if slope > 0 else ("low_warning", "low_critical")  # fmt: skip
    for key in ends:
        limit = limits.get(key)
        if limit is None:
            continue
        gap = (limit - level) / slope
        if gap <= 0:
            continue
        if gap <= AHEAD:
            early = max(gap - margin(gap) / abs(slope), 0)
            out["limit"] = {"key": key, "value": limit, "days": round(gap, 1), "earliest": round(early, 1), "latest": round(gap + margin(gap) / abs(slope), 1)}  # fmt: skip
        break
    return out


def compute(org_id) -> dict:
    def work(c):
        c.execute("SET LOCAL statement_timeout = '60s'")
        points = c.execute("SELECT p.equipment_id, p.metric, p.low_critical, p.low_warning, p.high_warning, p.high_critical, p.at, p.origin, s.interval_seconds, e.name FROM dc_points p JOIN dc_equipment e ON e.org_id = p.org_id AND e.id = p.equipment_id LEFT JOIN dc_sources s ON s.org_id = p.org_id AND s.id = p.source_id WHERE p.origin IN ('production', 'synthetic') AND p.org_id = %s AND p.metric = ANY(%s)", (org_id, list(WATCHED))).fetchall()  # fmt: skip
        rows: dict = {}
        for r in c.execute(
            """SELECT equipment_id, metric, origin, date_trunc('hour', at) AS h, percentile_cont(0.5) WITHIN GROUP (ORDER BY value) AS v FROM dc_readings
               WHERE org_id = %s AND metric = ANY(%s) AND at > now() - make_interval(days => %s) GROUP BY 1, 2, 3, 4 ORDER BY 4""",
            (org_id, list(WATCHED), PAST),
        ):
            rows.setdefault((r["equipment_id"], r["metric"], r["origin"]), []).append(
                (r["h"], r["v"])
            )
        c.execute("DELETE FROM forecasts WHERE org_id = %s", (org_id,))
        kept = 0
        for p in points:
            # One origin only: a line through real and simulated values would describe neither.
            got = rows.get((p["equipment_id"], p["metric"], p["origin"]), [])
            if not got or not datacenter.fresh(p, now()):
                continue  # a sensor that is silent now says nothing about tomorrow
            last = got[-1][0]
            f = look_ahead([((h - last) / timedelta(days=1), v) for h, v in got], p)
            f |= {"name": p["name"], "unit": datacenter.METRICS[p["metric"]][0], "until": last, "history": [[round((h - last) / timedelta(days=1), 2), round(v, 2)] for h, v in got[:: max(len(got) // 60, 1)]]}  # fmt: skip
            c.execute("INSERT INTO forecasts (org_id, kind, subject, subject_id, metric, body, origin) VALUES (%s, 'datacenter', %s, %s, %s, %s, %s)", (org_id, str(p["equipment_id"]), p["equipment_id"], p["metric"], Jsonb(plain_json(f)), p["origin"]))  # fmt: skip
            kept += 1
        return {"forecasts": kept}

    return database(work)


@router.get("/forecasts")
def read(member: Member) -> dict:
    def work(c):
        rows = c.execute("SELECT f.subject_id AS id, f.metric, f.made_at, f.body, f.origin FROM forecasts f LEFT JOIN dc_equipment e ON e.org_id = f.org_id AND e.id = f.subject_id LEFT JOIN dc_rooms r ON r.org_id = e.org_id AND r.id = e.room_id WHERE f.org_id = %(o)s AND (%(u)s::uuid[] IS NULL OR r.unit_id = ANY(%(u)s))", {"o": member.org_id, "u": member.units}).fetchall()  # fmt: skip
        dates = []
        if member.can("assets", "view") and member.units is None:
            dates = c.execute("SELECT id, title, kind, due_on, due_on - current_date AS days FROM calendar_items WHERE org_id = %s AND done_at IS NULL AND due_on <= current_date + 90 ORDER BY due_on LIMIT 50", (member.org_id,)).fetchall()  # fmt: skip
        return rows, dates

    rows, dates = database(work)
    items = [{**r.pop("body"), **r} for r in rows]
    order = {"trend": 0, "no_trend": 1, "little_data": 2}
    items.sort(key=lambda x: (order[x["state"]], x.get("limit", {}).get("days", 999), x["name"], x["metric"]))  # fmt: skip
    disks, why = [], None
    if member.can("monitoring", "view") and member.units is None:
        try:
            for x in metrics.query(metrics.available(member), insight.DISK):
                disks.append({"name": x["metric"].get("name") or x["metric"].get("instance", "?"), "mount": x["metric"].get("mountpoint", ""), "days": metrics.number(x["value"][1])})  # fmt: skip
        except HTTPException as error:
            why = error.detail["code"]
        except metrics.ERRORS:
            why = "metrics_unavailable"
    return {"items": items, "dates": dates, "disks": sorted(disks, key=lambda d: d["days"] or 999), "disks_missing": why, "past_days": PAST, "ahead_days": AHEAD}  # fmt: skip
