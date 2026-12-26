"""Which dashboard deserves attention first: a deterministic 0-100 score with its evidence.

No model is involved, so the ranking keeps working when AI is off, and every point can be explained. Figures
are read through the data set engine, so a person's role and branch scope limit them like any other query.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from statistics import mean, pstdev

from fastapi import HTTPException

from . import datasets
from .datasets import Aggregate, Metric, Query, TimeRange
from .inventory import Membership
from .storage import carried

WEIGHTS = {
    "severity": 25,
    "impact": 20,
    "anomaly": 15,
    "affected": 10,
    "availability": 10,
    "recency": 10,
    "relevance": 5,
    "deviation": 5,
}
SEVERITY = {
    "critical": 1.0,
    "high": 0.7,
    "medium": 0.4,
    "low": 0.2,
    "information": 0.05,
}
# The inventory has no business-criticality field yet: the kind of device stands in for it.
IMPACT = {
    "firewall": 1.0,
    "router": 1.0,
    "switch": 0.9,
    "server": 0.8,
    "vm": 0.6,
    "other": 0.5,
}
Z_ALARM = 3.0
# Changes smaller than this wait for the cool-down, so the list does not reorder every few seconds.
HYSTERESIS = 5
COOLDOWN = timedelta(minutes=10)

LEVELS = (
    (90, "critical"),
    (75, "high"),
    (50, "attention"),
    (25, "monitor"),
    (0, "normal"),
)


def level(score: int) -> str:
    return next(name for floor, name in LEVELS if score >= floor)


def clean_weights(value: dict) -> dict[str, int]:
    if set(value) != set(WEIGHTS) or any(
        isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 100
        for v in value.values()
    ):
        raise ValueError("weights")
    if sum(value.values()) != 100:
        raise ValueError("sum")
    return value


def zscore(hourly: list[int], now: int) -> float:
    """Distance of the last hour from the usual hour. Needs a day of history to say anything."""
    if len(hourly) < 24:
        return 0.0
    spread = max(pstdev(hourly), 1.0)
    return (now - mean(hourly)) / spread


def ago(value, now: datetime) -> float | None:
    return None if value is None else max((now - value).total_seconds() / 3600, 0)


def recency(hours: float | None) -> float:
    return (
        0.0
        if hours is None
        else 1.0
        if hours <= 1
        else 0.7
        if hours <= 6
        else 0.4
        if hours <= 24
        else 0.1
    )


def signal(severity=0.0, impact=0.0, anomaly=0.0, affected=0, availability=0.0, hours=None, z=0.0, floor=0,
           reasons=(), first=None, last=None, action=None, total=1) -> dict:  # fmt: skip
    return {
        "parts": {
            "severity": severity,
            "impact": impact,
            "anomaly": anomaly,
            "affected": min(affected / max(total * 0.25, 1), 1.0),
            "availability": availability,
            "recency": recency(hours),
            "deviation": min(max(z, 0) / 6, 1.0),
        },
        "floor": floor,
        "reasons": list(reasons),
        "affected": affected,
        "first": first,
        "last": last,
        "action": action,
    }


def _rows(member, dataset, query, columns, sort, last="90d", limit=100) -> dict:
    return datasets.search(
        member,
        Query(dataset=dataset, query=query, time=TimeRange(last=last), real=True),
        columns,
        sort,
        True,
        limit,
        0,
    )


def _hourly(member, query: str, now: datetime) -> tuple[list[int], int, dict]:
    """Events per clock hour for seven days (silent hours count as zero), and the last sixty minutes."""
    start = (now - timedelta(days=7)).replace(minute=0, second=0, microsecond=0)
    week = datasets.aggregate(
        member,
        Aggregate(
            dataset="events",
            real=True,
            query=query,
            time=TimeRange(start=start, end=now),
            over_time=True,
        ),
    )
    got = datasets.aggregate(
        member,
        Aggregate(dataset="events", real=True, query=query, time=TimeRange(last="1h")),
    )
    per_bucket = {r["t"]: r["v"] for r in week["rows"]}
    if not per_bucket:
        return [], got["total"], week
    hours = max(week["bucket"] / 3600, 1)
    first, slots = min(per_bucket), []
    at = first
    while at < now - timedelta(seconds=week["bucket"]):
        slots.extend([per_bucket.get(at, 0) / hours] * int(hours))
        at += timedelta(seconds=week["bucket"])
    return slots, got["total"], week


def collect(member: Membership, now: datetime | None = None) -> dict[str, dict]:
    """Every signal the person may see. A source that fails is reported, never read as calm."""
    now = now or datetime.now(UTC)
    out: dict[str, dict] = {}

    def attempt(name, module, build):
        if not member.can(module, "view"):
            return
        try:
            out[name] = build()
        except HTTPException as error:
            code = (
                error.detail.get("code", "error")
                if isinstance(error.detail, dict)
                else "error"
            )
            out[name] = {**signal(), "unavailable": code}

    total = [1]

    def availability():
        got = _rows(
            member,
            "assets",
            "",
            ["device.name", "device.kind", "status"],
            "status",
            limit=200,
        )
        total[0] = max(got["total"], 1)
        down = [r for r in got["rows"] if r["status"] == "offline"]
        if not down:
            return signal(total=total[0])
        alerts = (
            _rows(member, "alerts", "status:(open OR acknowledged)", ["time"], "time")[
                "rows"
            ]
            if member.can("monitoring", "view")
            else []
        )
        times = [r["time"] for r in alerts]
        impact = max(IMPACT.get(r["device.kind"], 0.5) for r in down)
        first = min(times, default=None)
        return signal(
            severity=0.8 if impact >= 0.8 else 0.5, impact=impact, affected=len(down), availability=1.0,
            hours=ago(max(times, default=None), now), first=first, last=max(times, default=None), total=total[0],
            floor=75 if impact >= 0.8 else 50,
            reasons=[{"code": "offline", "n": len(down), "names": [r["device.name"] for r in down[:3]]}], action="check_devices",
        )  # fmt: skip

    def incidents():
        got = _rows(
            member,
            "incidents",
            "incident.active:true",
            ["severity", "incident.title", "device.name", "time"],
            "severity",
        )
        rows = got["rows"]
        if not rows:
            return signal()
        worst = rows[0]["severity"]
        names = {r["device.name"] for r in rows if r["device.name"]}
        same = [r for r in rows if r["severity"] == worst]
        times = [r["time"] for r in rows]
        return signal(
            severity=SEVERITY[worst], impact={"critical": 1.0, "high": 0.7}.get(worst, 0.4), affected=len(names),
            hours=ago(max(times), now), first=min(r["time"] for r in same), last=max(times), total=total[0],
            floor={"critical": 90, "high": 60}.get(worst, 0),
            reasons=[{"code": "incidents", "n": got["total"], "severity": worst, "same": len(same), "names": [same[0]["incident.title"]]}],
            action="triage_incident",
        )  # fmt: skip

    def vulns():
        got = _rows(
            member,
            "vulnerabilities",
            "finding.active:true",
            ["severity", "finding.title", "device.name", "finding.overdue", "time"],
            "severity",
        )
        rows = got["rows"]
        if not rows:
            return signal()
        late = [r for r in rows if r["finding.overdue"]]
        worst = rows[0]["severity"]
        reasons = [
            {
                "code": "findings",
                "n": got["total"],
                "severity": worst,
                "same": sum(r["severity"] == worst for r in rows),
            }
        ]
        if late:
            reasons.append(
                {
                    "code": "overdue",
                    "n": len(late),
                    "names": [r["finding.title"] for r in late[:2]],
                }
            )
        return signal(
            severity=SEVERITY[worst] * (1.0 if late else 0.7), impact=0.7 if worst == "critical" else 0.4,
            affected=len({r["device.name"] for r in rows if r["device.name"]}), hours=ago(max(r["time"] for r in rows), now),
            first=min(r["time"] for r in rows), last=max(r["time"] for r in rows), total=total[0],
            floor=50 if late and worst == "critical" else 0, reasons=reasons, action="fix_findings",
        )  # fmt: skip

    def overdue():
        rows = _rows(
            member,
            "vulnerabilities",
            "finding.overdue:true",
            ["severity", "finding.title", "device.name", "finding.due"],
            "severity",
        )
        if not rows["rows"]:
            return signal()
        worst = rows["rows"][0]["severity"]
        return signal(
            severity=SEVERITY[worst], impact=0.7, affected=len({r["device.name"] for r in rows["rows"]}), hours=24, total=total[0],
            floor=75 if worst == "critical" else 50, action="fix_overdue",
            reasons=[{"code": "overdue", "n": rows["total"], "names": [r["finding.title"] for r in rows["rows"][:2]]}],
        )  # fmt: skip

    def unowned():
        rows = _rows(
            member,
            "vulnerabilities",
            "finding.active:true AND NOT finding.assignee:*",
            ["severity", "device.name"],
            "severity",
        )
        if not rows["rows"]:
            return signal()
        worst = rows["rows"][0]["severity"]
        return signal(
            severity=SEVERITY[worst] * 0.6, impact=0.4, affected=len({r["device.name"] for r in rows["rows"]}), total=total[0],
            floor=30, action="assign_owner", reasons=[{"code": "unowned", "n": rows["total"], "severity": worst}],
        )  # fmt: skip

    def ai_errors():
        got = datasets.aggregate(
            member,
            Aggregate(
                dataset="ai_requests",
                real=True,
                by=["ai.outcome"],
                time=TimeRange(last="24h"),
            ),
        )
        counts = {r["k"][0]: r["v"] for r in got["rows"]}
        failed, every = counts.get("error", 0), got["total"] or 0
        if not failed:
            return signal()
        share = failed / every
        return signal(
            severity=min(share * 2, 1.0), impact=0.5, hours=ago(got.get("latest"), now), last=got.get("latest"),
            floor=75 if share >= 0.5 else 50 if share >= 0.1 else 25, action="check_ai",
            reasons=[{"code": "ai_errors", "n": failed, "total": every}],
        )  # fmt: skip

    def ai_threats():
        rows = _rows(
            member,
            "ai_events",
            "status:(open OR acknowledged)",
            ["severity", "event.name", "time"],
            "severity",
        )
        if not rows["rows"]:
            return signal()
        worst = rows["rows"][0]["severity"]
        return signal(
            severity=SEVERITY[worst], impact=0.6, hours=ago(max(r["time"] for r in rows["rows"]), now), action="review_ai_events",
            floor={"critical": 75, "high": 60}.get(worst, 25),
            reasons=[{"code": "ai_threats", "n": rows["total"], "severity": worst, "names": [rows["rows"][0]["event.name"]]}],
        )  # fmt: skip

    def ai_agents():
        rows = _rows(
            member, "ai_agents", "status:unapproved", ["agent.name"], "agent.name"
        )
        if not rows["rows"]:
            return signal()
        return signal(severity=0.4, impact=0.4, floor=30, action="approve_agents",
                      reasons=[{"code": "ai_unapproved", "n": rows["total"], "names": [r["agent.name"] for r in rows["rows"][:3]]}])  # fmt: skip

    def events(query, code, action):
        def build():
            slots, hour, week = _hourly(member, query, now)
            z = zscore(slots, hour)
            day = datasets.aggregate(
                member,
                Aggregate(
                    dataset="events",
                    real=True,
                    query=query,
                    time=TimeRange(last="24h"),
                    by=["severity"],
                    metric=Metric(),
                ),
            )
            counts = {r["k"][0]: r["v"] for r in day["rows"]}
            if not day["total"]:
                return signal()
            worst = next(
                (s for s in datasets.SEVERITIES if counts.get(s)), "information"
            )
            targets = datasets.aggregate(
                member,
                Aggregate(
                    dataset="events",
                    real=True,
                    query=query,
                    metric=Metric(op="unique", field="destination.ip"),
                ),
            )["total"]
            reasons = [
                {
                    "code": code,
                    "n": day["total"],
                    "severity": worst,
                    "same": counts.get(worst, 0),
                }
            ]
            if z >= Z_ALARM:
                reasons.append(
                    {
                        "code": "anomaly",
                        "n": hour,
                        "usual": round(mean(slots), 1),
                        "z": round(z, 1),
                    }
                )
            # Attack events are attempts, not incidents: alone they never reach the critical band.
            return signal(
                severity=SEVERITY[worst] * 0.6, impact=0.5, anomaly=min(max(z, 0) / (2 * Z_ALARM), 1.0), affected=targets or 0,
                hours=ago(day.get("latest"), now), z=z, reasons=reasons, last=day.get("latest"), total=total[0],
                floor=50 if z >= 2 * Z_ALARM else 0, action=action,
            )  # fmt: skip

        return build

    def logs():
        got = _rows(member, "logs", "", ["time"], "time", last="7d", limit=1)["rows"]
        if not got:
            return {
                **signal(),
                "reasons": [{"code": "no_logs"}],
                "action": "connect_syslog",
            }
        silent = ago(got[0]["time"], now) or 0
        if silent < 1:
            return signal(last=got[0]["time"])
        return signal(
            severity=0.4, impact=0.4, availability=min(silent / 6, 1.0), hours=0, last=got[0]["time"],
            reasons=[{"code": "logs_silent", "n": round(silent)}], action="check_syslog", floor=50,
        )  # fmt: skip

    # First, because the others compare with the number of devices it finds. The rest do not wait for each other.
    attempt("availability", "assets", availability)
    others = (
        ("incident", "incidents", incidents),
        ("vuln", "vulnerabilities", vulns),
        ("attack", "siem", events("event.family:attack", "attacks", "review_attacks")),
        ("auth", "siem", events("event.category:login", "auth", "review_logins")),
        ("vpn", "siem", events("event.category:vpn AND event.state:problem", "vpn", "check_vpn")),
        ("logs", "logs", logs),
        ("overdue", "vulnerabilities", overdue),
        ("unowned", "vulnerabilities", unowned),
        ("ai_errors", "ai", ai_errors),
        ("ai_agents", "ai", ai_agents),
        ("ai_threats", "ai_defense", ai_threats),
    )  # fmt: skip
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(carried(lambda job: attempt(*job)), others))
    return out


def score(
    signals: list[str],
    facts: dict[str, dict],
    weights: dict[str, int],
    relevance: float,
) -> dict:
    """Score of one dashboard from the signals it shows; the first signal is what it is mainly about."""
    seen = [(name, facts[name]) for name in signals if name in facts]
    parts = {key: 0.0 for key in WEIGHTS}
    for index, (_, fact) in enumerate(seen):
        share = 1.0 if index == 0 else 0.6  # a side topic counts, but does not lead
        for key, value in fact["parts"].items():
            parts[key] = max(parts[key], value * share)
    problem = any(fact["reasons"] for _, fact in seen)
    # Relevance only orders dashboards that show a problem; habits never raise a calm one or sink a critical one.
    parts["relevance"] = relevance if problem else 0.0
    points = {key: round(weights[key] * value, 1) for key, value in parts.items()}
    floor = seen[0][1]["floor"] if seen else 0
    total = max(round(sum(points.values())), floor)
    main = [f for _, f in seen if f["reasons"]]
    firsts = [f["first"] for f in main if f["first"]]
    lasts = [f["last"] for f in main if f["last"]]
    return {
        "score": min(total, 100),
        "level": level(min(total, 100)),
        "points": points,
        "floor": floor or None,
        "reasons": [r for f in main for r in f["reasons"]][:4],
        "affected": max((f["affected"] for f in main), default=0),
        "first": min(firsts, default=None),
        "last": max(lasts, default=None),
        "action": main[0]["action"] if main else None,
        "unavailable": sorted(n for n, f in seen if f.get("unavailable")),
    }


def steady(
    shown: int | None, shown_at: datetime | None, fresh: int, now: datetime
) -> int:
    """The score to display: jumps at once when things get worse, otherwise moves only after the cool-down."""
    if shown is None or shown_at is None:
        return fresh
    if level(fresh) != level(shown) and fresh > shown:
        return fresh
    if abs(fresh - shown) >= HYSTERESIS and (
        fresh > shown or now - shown_at >= COOLDOWN
    ):
        return fresh
    return fresh if now - shown_at >= COOLDOWN else shown


SIGNAL_OF = {
    "incidents": "incident",
    "vulnerabilities": "vuln",
    "events": "attack",
    "logs": "logs",
    "assets": "availability",
    "availability": "availability",
    "alerts": "availability",
}


def signals_of(layout: list[dict]) -> list[str]:
    """What a user-built dashboard is about: the subjects of its panels, most frequent first."""
    count: dict[str, int] = {}
    for panel in layout:
        name = SIGNAL_OF.get(panel.get("dataset", ""))
        query = panel.get("query", "")
        if name == "attack" and "vpn" in query:
            name = "vpn"
        elif name == "attack" and "login" in query:
            name = "auth"
        if name:
            count[name] = count.get(name, 0) + 1
    return sorted(count, key=lambda n: -count[n])
