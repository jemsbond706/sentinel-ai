"""Blind spots, data quality and explainable scores (`/coverage`).

Coverage is measured against the devices Nazar knows. Devices nobody has registered cannot be counted, so the
answer always says what it was measured against. An unknown value is listed as unknown: it never becomes 0 or 100.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from psycopg.types.json import Jsonb
from pydantic import Field

from . import passport
from .auth import BoundedBodyRoute, no_cache
from .cache import cached
from .common import Strict, database, fail, log, now
from .inventory import Member

router = APIRouter(
    prefix="/coverage",
    tags=["coverage"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
BACKUP_DAYS = 7
ENDPOINT_KINDS = ("server", "vm")
LIST = 100

# key -> (action code, what the check compares)
CHECKS = {
    "unmonitored": ("connect_monitoring", "inventory, monitoring"),
    "stale": ("check_collector", "monitoring"),
    "no_logs": ("send_logs", "inventory, logs"),
    "stale_logs": ("check_log_source", "logs"),
    "no_agent": ("install_agent", "device profiles"),
    "unknown_agent": ("record_agent", "device profiles"),
    "unknown_senders": ("register_device", "logs, inventory"),
    "offline_collectors": ("check_collector", "collectors"),
    "outdated_collectors": ("update_collector", "collectors"),
    "failing_connectors": ("check_connector", "connectors"),
    "duplicates": ("decide_identity", "asset identifiers"),
    "no_owner": ("set_owner", "passports"),
    "incomplete": ("complete_passport", "passports"),
    "no_backup_info": ("record_backup", "passports"),
    "failed_backup": ("fix_backup", "passports"),
    "unmapped_services": ("map_service", "digital twin"),
}


# Rows of the asked branches only, for a table with asset_id. Without units (None) every row of the organization.
# Audits, incidents and findings of demonstration devices, unless there are only such devices.
REAL = "(%(sim)s OR asset_id IS NULL OR asset_id NOT IN (SELECT id FROM assets WHERE org_id = %(o)s AND simulated))"
MINE = "(%(u)s::uuid[] IS NULL OR asset_id IN (SELECT id FROM assets WHERE org_id = %(o)s AND unit_id = ANY(%(u)s::uuid[])))"
# What no branch owns: only someone who sees the whole organization is told about it.
SHARED = ("unknown_senders", "offline_collectors", "outdated_collectors", "failing_connectors", "duplicates", "unmapped_services")  # fmt: skip


def item(r: dict, detail=None) -> dict:
    return {
        "id": r["id"],
        "name": r["name"],
        "address": r["address"],
        "unit": r["unit"],
        "detail": detail,
    }


def blind_spots(c, org_id, rows: list[dict], units=None) -> list[dict]:
    p = {"o": org_id}
    at = now()
    known = passport.live(rows)
    ends = [r for r in known if r["kind"] in ENDPOINT_KINDS]
    kinds: dict = {}
    for i in c.execute(
        "SELECT asset_id, kind FROM asset_identifiers WHERE org_id = %(o)s", p
    ):
        kinds.setdefault(i["asset_id"], []).append({"kind": i["kind"]})
    weak = []
    for r in known:
        full = passport.completeness(r, kinds.get(r["id"], []))
        if full["percent"] < 50:
            weak.append(item(r, full["percent"]))
    senders = c.execute(
        """SELECT host(m.sender) AS address, count(*) AS n, max(m.received_at) AS last FROM syslog_messages m
           WHERE m.org_id = %(o)s AND m.received_at > now() - interval '7 days'
             AND NOT EXISTS (SELECT 1 FROM assets a WHERE a.org_id = m.org_id AND a.address = m.sender)
             AND NOT EXISTS (SELECT 1 FROM syslog_sources s WHERE s.org_id = m.org_id AND s.asset_id IS NOT NULL AND m.sender <<= s.network)
           GROUP BY 1 ORDER BY 2 DESC LIMIT 200""",
        p,
    ).fetchall()
    agents = c.execute(
        "SELECT id, name, agent_version, last_seen_at, state FROM collector_agents WHERE org_id = %(o)s AND revoked_at IS NULL AND enrolled_at IS NOT NULL",
        p,
    ).fetchall()
    newest = max((version_key(a["agent_version"]) for a in agents), default=())
    links = c.execute(
        "SELECT id, name, last_error, last_ok_at FROM connectors WHERE org_id = %(o)s AND enabled AND last_error IS NOT NULL",
        p,
    ).fetchall()
    services = c.execute(
        """SELECT n.id, n.name FROM twin_nodes n WHERE n.org_id = %(o)s AND n.kind IN ('service', 'application')
           AND NOT EXISTS (SELECT 1 FROM twin_links l WHERE l.org_id = n.org_id AND l.source_id = n.id AND l.valid_to IS NULL)""",
        p,
    ).fetchall()
    plain = lambda x, d=None: {"id": x["id"], "name": x["name"], "address": None, "unit": None, "detail": d}  # noqa: E731  # fmt: skip
    found = {
        "unmonitored": [item(r) for r in known if r["monitoring"] == "none"],
        "stale": [item(r, r["observed_at"]) for r in known if r["monitoring"] == "stale"],
        "no_logs": [item(r) for r in known if r["logging"] == "none"],
        "stale_logs": [item(r, r["last_log_at"]) for r in known if r["logging"] == "stale"],
        "no_agent": [item(r) for r in ends if r["endpoint"] is False],
        "unknown_agent": [item(r) for r in ends if r["endpoint"] is None],
        "unknown_senders": [{"id": None, "name": s["address"], "address": s["address"], "unit": None, "detail": s["n"]} for s in senders],
        "offline_collectors": [plain(a, a["last_seen_at"]) for a in agents if not a["last_seen_at"] or at - a["last_seen_at"] > timedelta(minutes=15)],
        "outdated_collectors": [plain(a, a["agent_version"]) for a in agents if version_key(a["agent_version"]) < newest],
        "failing_connectors": [plain(x, x["last_error"]) for x in links],
        "duplicates": [{"id": x["a"], "name": f"{x['a_name']} = {x['b_name']}", "address": x["a_address"], "unit": None, "detail": x["confidence"]} for x in passport.candidates(c, org_id)],
        "no_owner": [item(r) for r in known if not r["owner"]],
        "incomplete": weak,
        "no_backup_info": [item(r) for r in ends if r["backup"] is None and r["backup_required"] is not False],
        "failed_backup": [item(r, r["last_backup_at"]) for r in known if r["backup"] is False],
        "unmapped_services": [plain(s) for s in services],
    }  # fmt: skip
    return [
        {
            "key": k,
            "action": CHECKS[k][0],
            "compares": CHECKS[k][1],
            "count": len(v),
            "items": v[:LIST],
        }
        for k, v in found.items()
        if units is None or k not in SHARED
    ]


def version_key(value: str | None) -> tuple:
    return tuple(int(x) for x in (value or "").split(".") if x.isdigit())


def percent(part: int, whole: int) -> int | None:
    return round(100 * part / whole) if whole else None


def quality(c, org_id, rows: list[dict], spots: list[dict], units=None) -> dict:
    known = passport.live(rows)
    counts = {s["key"]: s["count"] for s in spots}
    kinds: dict = {}
    for i in c.execute(
        "SELECT asset_id, kind FROM asset_identifiers WHERE org_id = %s", (org_id,)
    ):
        kinds.setdefault(i["asset_id"], []).append({"kind": i["kind"]})
    full = [passport.completeness(r, kinds.get(r["id"], []))["percent"] for r in known]
    # A device whose own clock is wrong, or a log that arrived long after it was written.
    clock = c.execute(
        """SELECT count(*) AS n, count(*) FILTER (WHERE abs(extract(epoch FROM received_at - event_time)) > 300) AS off
           FROM syslog_messages WHERE org_id = %s AND received_at > now() - interval '24 hours' AND event_time IS NOT NULL""",
        (org_id,),
    ).fetchone()
    feed = c.execute(
        "SELECT coalesce(sum(received), 0) AS received, coalesce(sum(duplicates), 0) AS duplicates, coalesce(sum(rejected), 0) AS rejected FROM connectors WHERE org_id = %s",
        (org_id,),
    ).fetchone()
    seen = [r for r in known if r["monitoring"] != "none"]
    own = {
        "completeness": round(sum(full) / len(full)) if full else None,
        "freshness": percent(sum(r["monitoring"] == "fresh" for r in seen), len(seen)),
    }
    if (
        units is not None
    ):  # clocks, feeds and duplicates are measured for the whole organization only
        return {**own, "unique": None, "on_time": None, "accepted": None, "clock_errors": 0, "logs_checked": 0, "feed": {"received": 0, "duplicates": 0, "rejected": 0}}  # fmt: skip
    return {
        **own,
        "unique": None
        if not known
        else 100 - percent(min(counts["duplicates"], len(known)), len(known)),
        "on_time": percent(clock["n"] - clock["off"], clock["n"]),
        "accepted": percent(
            feed["received"] - feed["rejected"], int(feed["received"])
        ),  # fmt: skip
        "clock_errors": clock["off"],
        "logs_checked": clock["n"],
        "feed": {k: int(v) for k, v in feed.items()},
    }


# ---------- scores ----------

WEIGHTS = {"health": 15, "monitoring": 15, "logging": 12, "endpoint": 8, "detection": 12, "backup": 10, "compliance": 8, "response": 8, "remediation": 8, "ai": 4}  # fmt: skip
RESPONSE_HOURS = {"critical": 24, "high": 72, "medium": 168, "low": 336}


def measured(value: int | None, inputs: dict, base: int, whole: int) -> dict:
    """`base` of `whole` objects could be judged; the rest are unknown and lower the confidence."""
    share = base / whole if whole else 0
    return {
        "score": value,
        "inputs": inputs,
        "quality": round(100 * share),
        "confidence": "high" if share >= 0.9 else "medium" if share >= 0.5 else "low",
    }


def scores(c, org_id, rows: list[dict], units=None) -> dict[str, dict]:
    known = passport.live(rows)
    n = len(known)
    p = {"o": org_id, "u": units, "sim": all(r["simulated"] for r in rows)}
    fresh = [r for r in known if r["monitoring"] == "fresh"]
    up = sum(bool(r["reachable"]) for r in fresh)
    logs = sum(r["logging"] == "fresh" for r in known)
    ends = [r for r in known if r["kind"] in ENDPOINT_KINDS]
    judged = [r for r in ends if r["endpoint"] is not None]
    protected = sum(bool(r["endpoint"]) for r in judged)
    need = [r for r in ends if r["backup_required"] is not False]
    told = [r for r in need if r["backup"] is not None]
    limit = now() - timedelta(days=BACKUP_DAYS)
    good = sum(
        bool(r["backup"])
        and (r["last_backup_at"] is None or r["last_backup_at"] >= limit)
        for r in told
    )
    rules = c.execute(
        """SELECT count(*) AS active, count(*) FILTER (WHERE test_ok AND tested_version = version) AS proven,
                  count(*) FILTER (WHERE tested_version = version) AS tested FROM detection_rules WHERE org_id = %(o)s AND state = 'active'""",
        p,
    ).fetchone()
    audits = c.execute(
        f"SELECT score FROM (SELECT DISTINCT ON (coalesce(asset_id::text, name)) score FROM control_audits WHERE org_id = %(o)s AND {MINE} AND {REAL} ORDER BY coalesce(asset_id::text, name), created_at DESC) x",
        p,
    ).fetchall()
    cases = c.execute(
        f"""SELECT severity, extract(epoch FROM coalesce(resolved_at, now()) - created_at) / 3600 AS hours, resolved_at IS NOT NULL AS done
           FROM incidents WHERE org_id = %(o)s AND {MINE} AND {REAL} AND created_at > now() - interval '90 days'""",
        p,
    ).fetchall()
    due = [x for x in cases if x["done"] or x["hours"] > RESPONSE_HOURS[x["severity"]]]
    timely = sum(x["done"] and x["hours"] <= RESPONSE_HOURS[x["severity"]] for x in due)
    fixes = c.execute(
        f"""SELECT count(*) AS all, count(*) FILTER (WHERE status = 'fixed') AS fixed, count(*) FILTER (WHERE status = 'fixed' AND resolved_at <= due_at) AS timely,
                  count(*) FILTER (WHERE status IN ('open', 'in_progress') AND due_at < now()) AS late FROM vulnerabilities WHERE org_id = %(o)s AND {MINE} AND {REAL}""",
        p,
    ).fetchone()
    ai = c.execute(
        """SELECT (SELECT count(*) FROM ai_assets WHERE org_id = %(o)s) AS assets, (SELECT count(*) FROM ai_assets WHERE org_id = %(o)s AND approved) AS approved,
                  (SELECT count(*) FROM ai_events WHERE org_id = %(o)s AND created_at > now() - interval '30 days') AS events,
                  (SELECT count(*) FROM ai_events WHERE org_id = %(o)s AND created_at > now() - interval '30 days' AND status IN ('open', 'acknowledged') AND severity IN ('critical', 'high')) AS open""",
        p,
    ).fetchone()
    ai_score = (
        round(
            50 * ai["approved"] / ai["assets"]
            + 50 * (1 - (ai["open"] / ai["events"] if ai["events"] else 0))
        )
        if ai["assets"] and units is None
        else None
    )
    late = fixes["fixed"] + fixes["late"]
    return {
        "health": measured(percent(up, len(fresh)), {"up": up, "fresh": len(fresh), "assets": n}, len(fresh), n),
        "monitoring": measured(percent(len(fresh), n), {"fresh": len(fresh), "assets": n}, n, n),
        "logging": measured(percent(logs, n), {"sending": logs, "assets": n}, n, n),
        "endpoint": measured(percent(protected, len(judged)), {"protected": protected, "known": len(judged), "servers": len(ends)}, len(judged), len(ends)),
        "detection": measured(percent(rules["proven"], rules["active"]), dict(rules), rules["tested"], rules["active"]),
        "backup": measured(percent(good, len(told)), {"recent": good, "known": len(told), "required": len(need)}, len(told), len(need)),
        "compliance": measured(round(sum(a["score"] for a in audits) / len(audits)) if audits else None, {"audits": len(audits)}, min(len(audits), n), n),
        "response": measured(percent(timely, len(due)), {"on_time": timely, "due": len(due), "incidents": len(cases)}, len(due), len(cases)),
        "remediation": measured(percent(fixes["timely"], late), dict(fixes), late, fixes["all"]),
        "ai": measured(ai_score, dict(ai) if units is None else {}, ai["assets"] if units is None else 0, ai["assets"]),
    }  # fmt: skip


def weights(c, org_id) -> dict[str, int]:
    row = c.execute(
        "SELECT weights FROM score_weights WHERE org_id = %s", (org_id,)
    ).fetchone()
    return {**WEIGHTS, **row["weights"]} if row else dict(WEIGHTS)


def overall(parts: dict[str, dict], weight: dict[str, int]) -> dict:
    """Weighted mean of what is known. Below 60 of 100 known points there is no overall figure."""
    known = {k: v for k, v in parts.items() if v["score"] is not None}
    points = sum(weight[k] for k in known)
    trusted = sum(weight[k] * v["quality"] / 100 for k, v in known.items())
    return {
        "score": round(sum(weight[k] * v["score"] for k, v in known.items()) / points)
        if points >= 60
        else None,
        "inputs": {"known_weight": points, "missing": [k for k in parts if k not in known]},
        "quality": round(trusted),
        "confidence": "high" if trusted >= 85 else "medium" if trusted >= 60 else "low",
    }  # fmt: skip


def snapshot(c, org_id, every: dict[str, dict]) -> None:
    for key, s in every.items():
        if s["score"] is not None:
            c.execute(
                """INSERT INTO score_history (org_id, day, score, value, inputs) VALUES (%s, (now() AT TIME ZONE 'utc')::date, %s, %s, %s)
                   ON CONFLICT (org_id, day, score) DO UPDATE SET value = EXCLUDED.value, inputs = EXCLUDED.inputs""",
                (org_id, key, s["score"], Jsonb(s["inputs"])),
            )


def computed(c, org_id, rows: list[dict], units=None) -> dict[str, dict]:
    parts = scores(c, org_id, rows, units)
    return {"overall": overall(parts, weights(c, org_id)), **parts}


def everything(member) -> tuple[list[dict], dict[str, dict]]:
    """The devices and every score for what this person may see. Shared: do not change it.

    Demonstration devices are not among them, unless there is nothing else (passport.actual)."""

    def work(c):
        rows = passport.actual(passport.fleet(member))[0]
        return rows, computed(c, member.org_id, rows, member.units)

    return cached(member, "scores", lambda: database(work), shared=True)


@router.get("")
def overview(member: Member) -> dict:
    def work(c):
        rows, every = everything(member)
        spots = blind_spots(c, member.org_id, rows, member.units)
        known = passport.live(rows)
        watched = sum(r["monitoring"] == "fresh" for r in known)
        whole = member.units is None
        return {
            "assets": len(known),
            "monitored": watched,
            "unmonitored": len(known) - watched,
            "percent": {
                k: every[k]["score"]
                for k in ("monitoring", "logging", "endpoint", "backup")
            },
            "spots": spots,
            "quality": quality(c, member.org_id, rows, spots, member.units),
            "unregistered_senders": next((s["count"] for s in spots if s["key"] == "unknown_senders"), None),
            # The stored history is the organization's.
            "trend": history(c, member.org_id, ["monitoring", "logging", "endpoint"]) if whole else [],
            "branch_only": not whole,
            "at": now(),
        }  # fmt: skip

    return cached(member, "coverage", lambda: database(work), shared=True)


def history(c, org_id, keys: list[str], days: int = 90) -> list[dict]:
    return c.execute(
        "SELECT day, score, value FROM score_history WHERE org_id = %s AND score = ANY(%s) AND day > current_date - %s::int ORDER BY day",
        (org_id, keys, days),
    ).fetchall()


@router.get("/scores")
def score_board(member: Member, days: Annotated[int, Query(ge=7, le=365)] = 90) -> dict:
    def work(c):
        _, every = everything(member)
        whole = member.units is None
        if whole:  # a branch's figures must not overwrite the organization's history
            snapshot(c, member.org_id, every)
        past = {
            r["score"]: r
            for r in c.execute(
                "SELECT DISTINCT ON (score) score, value, day FROM score_history WHERE org_id = %s AND day < (now() AT TIME ZONE 'utc')::date ORDER BY score, day DESC",
                (member.org_id,),
            )
            if whole
        }
        weight = weights(c, member.org_id)
        return {
            "scores": [
                {
                    "key": k,
                    **s,
                    "weight": weight.get(k),
                    "previous": past[k]["value"] if k in past else None,
                    "previous_day": past[k]["day"] if k in past else None,
                }
                for k, s in every.items()
            ],
            "history": history(c, member.org_id, list(every), days) if whole else [],
            "branch_only": not whole,
            "can_configure": whole and member.can("dashboards", "configure"),
        }

    return database(work)


class WeightsInput(Strict):
    weights: dict[str, Annotated[int, Field(ge=0, le=100)]]


@router.put("/scores/weights", status_code=204)
def set_weights(payload: WeightsInput, member: Member) -> None:
    if set(payload.weights) != set(WEIGHTS) or sum(payload.weights.values()) != 100:
        raise fail(422, "weights_sum")
    database(
        lambda c: c.execute(
            """INSERT INTO score_weights (org_id, weights, updated_by) VALUES (%s, %s, %s)
               ON CONFLICT (org_id) DO UPDATE SET weights = EXCLUDED.weights, updated_by = EXCLUDED.updated_by, updated_at = now()""",
            (member.org_id, Jsonb(payload.weights), member.actor_id),
        )
    )
    log(member, "security", "scores.weights", "Score weights changed", level="security")
