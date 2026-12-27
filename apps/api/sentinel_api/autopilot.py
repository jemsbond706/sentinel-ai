"""Alert groups and automatic investigations (`/alert-groups`, `/maintenance`).

New signals (attack events, outages, data centre alarms, AI alarms) are grouped when they share a device or an address, or
when one subject depends on the other in the digital twin. Being close in time is never enough to join or to name a cause.
Each group gets an explained 0-100 score; a serious one gets an investigation whose conclusion is rewritten as evidence
arrives. Everything is a rule over stored data: nothing leaves Nazar, nothing is executed on a device, no critical group
is closed or hidden by the machine, and the original records stay where they are.
"""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, Query
from psycopg.types.json import Jsonb
from pydantic import Field

from . import datacenter, documents, passport, twin
from .auth import BoundedBodyRoute, no_cache
from .common import (
    RANK,
    SEVERITIES,
    Strict,
    Text,
    checkpoint,
    database,
    fail,
    log,
    now,
    one,
    person,
)
from .inventory import Member

router = APIRouter(tags=["alerts"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
NEAR = timedelta(
    minutes=60
)  # signals further apart than this do not start a common group
SAME = timedelta(hours=24)  # the same signal within this time is a repeat
AGAIN = timedelta(
    days=7
)  # the same signal after closing reopens the case within this time
CASE_FROM = 60
SLA = (
    (80, 15),
    (60, 60),
    (40, 240),
    (0, 1440),
)  # score -> minutes until someone must have looked
# One transaction takes this many events; a run goes on with the next ones for 10 seconds, so a flood is worked off
# piece by piece and a run that is cut short keeps what it has done.
MOST_EVENTS = 10_000
RUN_SECONDS = 10
DOMAIN = {"event": "siem", "outage": "monitoring", "slow": "monitoring", "datacenter": "datacenter", "ai": "ai_defense"}  # fmt: skip
BLOCKED = "('deny','denied','blocked','block','drop','dropped','reset','quarantined')"
PASSED = "('accept','allow','allowed','pass','passthrough','detected','monitored')"


# ---------- signals ----------


def key_of(*parts) -> str:
    return hashlib.sha256("|".join(str(p or "") for p in parts).encode()).hexdigest()[:32]  # fmt: skip


# Records younger than the newest one seen may still be on their way: a transaction that began earlier can end later.
BEHIND = 20_000
KEPT_DAYS = 7
SLOW_NEEDS = 50


def take(c, org_id, source: str, refs: list[str]) -> set[str]:
    """Those of `refs` that nobody has taken yet. The primary key decides, not a comparison made a moment before."""
    return {r["ref"] for r in c.execute("INSERT INTO alert_refs (org_id, source, ref) SELECT %s, %s, unnest(%s::text[]) ON CONFLICT DO NOTHING RETURNING ref", (org_id, source, refs))}  # fmt: skip


def owners(c, org_id):
    """Whose address it was at that moment, by the inventory of that moment."""
    past: dict = {}
    for r in c.execute("SELECT asset_id, host(address) AS address, action, occurred_at AS at FROM asset_events WHERE org_id = %s ORDER BY id", (org_id,)):  # fmt: skip
        past.setdefault(r["asset_id"], []).append(r)
    today = {r["address"]: r["id"] for r in c.execute("SELECT id, host(address) AS address FROM assets WHERE org_id = %s", (org_id,))}  # fmt: skip
    by_address: dict = {}
    for asset, rows in past.items():
        for i, r in enumerate(rows):
            if r["action"] != "deleted":
                until = rows[i + 1]["at"] if i + 1 < len(rows) else None
                by_address.setdefault(r["address"], []).append((r["at"], until, asset))

    def owner(address, at):
        if not address:
            return None
        spans = by_address.get(str(address))
        if not spans:
            return today.get(str(address))  # it was never changed since it was recorded
        got = next(
            (a for a0, a1, a in spans if a0 <= at and (a1 is None or at < a1)), None
        )
        # Before the first record of an address there is nothing better than the first owner, if it is still theirs.
        return got or (
            today.get(str(address)) if at < min(x[0] for x in spans) else None
        )

    return owner, [*today, *(x for x in by_address if x not in today)]


def slow_services(c, org_id) -> list[dict]:
    """Devices directly under a business service that answer much slower than they usually do."""
    return c.execute(
        """WITH w AS (SELECT DISTINCT l.target_id AS id FROM twin_links l JOIN twin_nodes n ON n.org_id = l.org_id AND n.id = l.source_id WHERE l.org_id = %(o)s AND l.valid_to IS NULL AND n.kind IN ('service', 'application') LIMIT 500),
             x AS (SELECT s.asset_id, percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE observed_at < now() - interval '15 minutes') AS usual,
                percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE observed_at < now() - interval '15 minutes') AS high, count(*) FILTER (WHERE observed_at < now() - interval '15 minutes') AS n,
                percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE observed_at >= now() - interval '15 minutes') AS current, count(*) FILTER (WHERE observed_at >= now() - interval '15 minutes') AS recent,
                max(observed_at) AS last_at FROM monitoring_samples s JOIN w ON w.id = s.asset_id WHERE s.org_id = %(o)s AND s.reachable AND s.latency_ms IS NOT NULL AND s.observed_at > now() - interval '7 days' GROUP BY 1)
           SELECT a.id, a.name, a.simulated, x.usual, x.current, x.last_at, (SELECT min(observed_at) FROM monitoring_samples m WHERE m.org_id = %(o)s AND m.asset_id = a.id AND m.observed_at >= now() - interval '15 minutes' AND m.latency_ms > greatest(x.high * 1.5, x.usual + 20)) AS since
           FROM x JOIN assets a ON a.org_id = %(o)s AND a.id = x.asset_id WHERE x.n >= %(n)s AND x.recent >= 3 AND x.current > greatest(x.high * 1.5, x.usual + 20)""",
        {"o": org_id, "n": SLOW_NEEDS},
    ).fetchall()


def fresh_signals(c, org_id) -> tuple[list[dict], dict, int]:
    """What has arrived since the last run, already counted together where it is the same signal."""
    p = {"o": org_id}
    mark = c.execute("SELECT last_id FROM alert_marks WHERE org_id = %(o)s AND source = 'event'", p).fetchone()  # fmt: skip
    # The first run looks at one day, not at years of history.
    since = mark["last_id"] if mark else c.execute("SELECT coalesce(min(id), 1) - 1 AS n FROM security_events WHERE org_id = %(o)s AND occurred_at > now() - interval '1 day'", p).fetchone()["n"]  # fmt: skip
    owner, addresses = owners(c, org_id)
    want = "org_id = %(o)s AND family = 'attack' AND severity IN ('critical', 'high', 'medium')"
    rows = c.execute(f"""SELECT * FROM ((SELECT id, occurred_at > now() - make_interval(days => {KEPT_DAYS}) AS ok FROM security_events e WHERE {want} AND id > %(a)s AND id <= %(b)s AND NOT EXISTS (SELECT 1 FROM alert_refs f WHERE f.org_id = %(o)s AND f.source = 'event' AND f.ref = e.id::text))
                          UNION ALL (SELECT id, occurred_at > now() - make_interval(days => {KEPT_DAYS}) FROM security_events WHERE {want} AND id > %(b)s ORDER BY id LIMIT {MOST_EVENTS})) x ORDER BY id""", {**p, "a": since - BEHIND, "b": since}).fetchall()  # fmt: skip
    new = take(c, org_id, "event", [str(r["id"]) for r in rows]) if rows else set()
    old = sum(not r["ok"] and str(r["id"]) in new for r in rows)
    use = [r["id"] for r in rows if r["ok"] and str(r["id"]) in new]
    marks = {"event": max(rows[-1]["id"], since)} if rows else {"event": since}
    out = []
    for r in c.execute(
        f"""SELECT category, name, severity, src_ip, lower(device) AS device, CASE WHEN dst_ip = ANY(%(k)s::inet[]) THEN dst_ip END AS target, count(*) AS count, min(occurred_at) AS first_at, max(occurred_at) AS last_at,
                   count(*) FILTER (WHERE lower(action) IN {BLOCKED}) AS blocked, count(*) FILTER (WHERE lower(action) IN {PASSED}) AS passed, (array_agg(id::text ORDER BY occurred_at DESC))[1:20] AS refs
            FROM security_events WHERE org_id = %(o)s AND id = ANY(%(i)s) GROUP BY 1, 2, 3, 4, 5, 6""",
        {**p, "k": addresses, "i": use},
    ) if use else ():  # fmt: skip
        target = r.pop("target")
        out.append({**r, "source": "event", "key": key_of(r["category"], r["name"], r["src_ip"], r["device"], target), "asset_id": owner(target, r["first_at"]), "node_id": None, "origin": "production"})  # fmt: skip
    simple = {
        "outage": "SELECT x.id::text AS ref, 'outage' AS category, x.device_name AS name, 'high' AS severity, x.device_name AS device, x.asset_id, x.asset_id AS node_id, x.opened_at AS at, CASE WHEN a.simulated THEN 'synthetic' ELSE 'production' END AS origin FROM monitoring_alerts x LEFT JOIN assets a ON a.org_id = x.org_id AND a.id = x.asset_id WHERE x.org_id = %(o)s AND x.opened_at > now() - interval '7 days'",
        "datacenter": "SELECT x.id::text AS ref, x.metric AS category, e.name, x.severity, NULL AS device, e.asset_id, e.id AS node_id, x.opened_at AS at, x.origin FROM dc_alarms x JOIN dc_equipment e ON e.org_id = x.org_id AND e.id = x.equipment_id WHERE x.org_id = %(o)s AND x.opened_at > now() - interval '7 days'",
        "ai": "SELECT x.id::text AS ref, x.category, x.title AS name, x.severity, NULL AS device, NULL::uuid AS asset_id, NULL::uuid AS node_id, x.created_at AS at, 'production' AS origin FROM ai_events x WHERE x.org_id = %(o)s AND NOT x.is_demo AND x.severity IN ('critical', 'high') AND x.created_at > now() - interval '7 days'",
    }  # fmt: skip
    for source, sql in simple.items():
        rows = c.execute(f"SELECT s.* FROM ({sql}) s WHERE NOT EXISTS (SELECT 1 FROM alert_refs f WHERE f.org_id = %(o)s AND f.source = '{source}' AND f.ref = s.ref) ORDER BY at LIMIT 2000", p).fetchall()  # fmt: skip
        new = take(c, org_id, source, [r["ref"] for r in rows]) if rows else set()
        for r in rows:
            if r["ref"] in new:
                out.append(single(source, r, r["at"], r["ref"]))
    # A slow answer is a state, not a record: it counts once per hour while it lasts.
    slow = slow_services(c, org_id)
    new = take(c, org_id, "slow", [f"{r['id']}:{r['last_at']:%Y%m%d%H}" for r in slow]) if slow else set()  # fmt: skip
    for r in slow:
        ref = f"{r['id']}:{r['last_at']:%Y%m%d%H}"
        if ref in new:
            out.append(single("slow", {"category": f"{r['usual']:.0f} → {r['current']:.0f} ms", "name": r["name"], "severity": "medium", "device": r["name"], "asset_id": r["id"], "node_id": r["id"], "origin": "synthetic" if r["simulated"] else "production"}, r["since"] or r["last_at"], ref, key_of("slow", r["id"])))  # fmt: skip
    names = {r["name"]: r["id"] for r in c.execute("SELECT id, lower(name) AS name FROM assets WHERE org_id = %(o)s", p)}  # fmt: skip
    for s in out:
        if s["source"] == "event":
            # Without a target of ours the event is about the device that wrote it.
            s["asset_id"] = s["node_id"] = s["asset_id"] or names.get(s["device"])
    return sorted(out, key=lambda s: s["first_at"]), marks, old


def single(
    source: str, r: dict, at: datetime, ref: str, key: str | None = None
) -> dict:
    return {**{k: r[k] for k in ("category", "name", "severity", "device", "asset_id", "node_id", "origin")}, "source": source, "key": key or key_of(source, r["category"], r["node_id"] or r["name"]),
        "src_ip": None, "count": 1, "blocked": 0, "passed": 0, "first_at": at, "last_at": at, "refs": [ref]}  # fmt: skip


# ---------- grouping ----------


def upstream(need: dict, start) -> dict:
    """node -> how many steps away, for everything `start` depends on."""
    seen, queue = {start: 0}, [start]
    while queue:
        at = queue.pop(0)
        if seen[at] >= 8:
            continue
        for group in need.get(at, ()):
            for link in group:
                if link["target"] not in seen:
                    seen[link["target"]] = seen[at] + 1
                    queue.append(link["target"])
    seen.pop(start)
    return seen


def relation(s: dict, m: dict, above) -> str | None:
    """Why the new signal belongs with a member of an open group. Neither the time nor an address alone is a reason."""
    same = s["asset_id"] and s["asset_id"] == m["asset_id"]
    if s["source"] == m["source"] == "event":
        # Two attacks are one matter when they are after the same device in the same way or from the same address.
        return "same_target" if same and (s["category"] == m["category"] or (s["src_ip"] and s["src_ip"] == m["src_ip"])) else None  # fmt: skip
    if same:
        return "same_device"
    a, b = s["node_id"], m["node_id"]
    if a and b and a != b and "event" not in (s["source"], m["source"]):
        if b in above(a) or a in above(b):
            return "depends"
        if set(above(a)) & set(above(b)) & m.get("troubled", set()):
            return "common_cause"  # both rest on something that is itself in trouble in this group
    return None


def under_maintenance(c, org_id) -> list[dict]:
    return c.execute(
        """SELECT w.id, w.title, w.starts_at, w.ends_at, w.assets || coalesce((SELECT array_agg(i.asset_id) FROM dc_rack_items i JOIN dc_racks r ON r.org_id = i.org_id AND r.id = i.rack_id WHERE i.org_id = w.org_id AND r.room_id = w.room_id), '{}')
                  || coalesce((SELECT array_agg(e.id) FROM dc_equipment e WHERE e.org_id = w.org_id AND e.room_id = w.room_id), '{}') AS nodes
           FROM maintenance_windows w WHERE w.org_id = %s AND w.ends_at > now() - interval '2 days'""",
        (org_id,),
    ).fetchall()


def note(c, org_id, group_id, action: str, detail: str = "", actor=None) -> None:
    c.execute("INSERT INTO alert_log (org_id, group_id, actor_id, action, detail) VALUES (%s, %s, %s, %s, %s)", (org_id, group_id, actor, action, detail[:1000]))  # fmt: skip


def correlate(org_id) -> dict:
    """One run for one organization. Called by the schedule; running it twice changes nothing the second time."""

    def work(c):
        c.execute("SET LOCAL statement_timeout = '60s'")
        if not c.execute("SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 44))", (str(org_id),)).fetchone()["pg_try_advisory_xact_lock"]:  # fmt: skip
            return {"busy": True}
        before = (c.execute("SELECT last_id FROM alert_marks WHERE org_id = %s AND source = 'event'", (org_id,)).fetchone() or {"last_id": -1})["last_id"]  # fmt: skip
        signals, marks, old = fresh_signals(c, org_id)
        signals += waiting(c, org_id)
        count = {"signals": sum(s["count"] for s in signals), "repeats": 0, "groups": 0, "cases": 0, "too_old": old, "errors": 0}  # fmt: skip
        touched: dict = {}
        if signals:
            m = twin.model(c, org_id, inferred=False)
            need, memory = twin.needs(m["links"]), {}

            def above(node):
                if node not in memory:
                    memory[node] = upstream(need, node)
                return memory[node]

            groups = Groups()
            groups |= {g["id"]: g for g in c.execute("SELECT * FROM alert_groups WHERE org_id = %s AND (state <> 'closed' OR closed_at > now() - %s) AND last_at > now() - interval '9 days'", (org_id, AGAIN))}  # fmt: skip
            for g in groups.values():
                g["members"] = []
            for r in c.execute("SELECT * FROM alert_members WHERE org_id = %s AND group_id = ANY(%s)", (org_id, list(groups))):  # fmt: skip
                groups[r["group_id"]]["members"].append(r)
                groups.note(groups[r["group_id"]], r)
            quiet = under_maintenance(c, org_id)
            for s in signals:
                try:
                    with c.connection.transaction():
                        place(c, org_id, s, groups, above, quiet, count, touched)
                except psycopg.Error as error:
                    count["errors"] += 1
                    refuse(c, org_id, s, type(error).__name__)
            checkpoint(c)
            if (
                len(touched) > 500
            ):  # the planner knows nothing yet of what this run has written
                c.execute("ANALYZE alert_groups, alert_members")
            for g in touched.values():
                count["cases"] += settle(c, org_id, g, m, above)
            checkpoint(c)
        for source, last in marks.items():
            c.execute("INSERT INTO alert_marks VALUES (%s, %s, %s) ON CONFLICT (org_id, source) DO UPDATE SET last_id = EXCLUDED.last_id", (org_id, source, last))  # fmt: skip
        return {**count, "touched": len(touched), "more": marks["event"] > before and len(c.execute("SELECT 1 FROM security_events WHERE org_id = %s AND id > %s LIMIT 1", (org_id, marks["event"])).fetchall()) > 0}  # fmt: skip

    until, total = time.monotonic() + RUN_SECONDS, {}
    while True:
        got = database(work)
        if got.get("busy"):
            return total or got
        total = {k: v if k == "more" else total.get(k, 0) + v for k, v in got.items()}
        if not got["more"] or time.monotonic() > until:
            return total


def waiting(c, org_id) -> list[dict]:
    """Signals that failed before and whose pause is over."""
    rows = c.execute("DELETE FROM alert_errors WHERE org_id = %s AND next_try_at <= now() RETURNING signal, attempts", (org_id,)).fetchall()  # fmt: skip
    for r in rows:
        r["signal"] |= {k: datetime.fromisoformat(r["signal"][k]) for k in ("first_at", "last_at")} | {k: UUID(v) if (v := r["signal"][k]) else None for k in ("asset_id", "node_id")}  # fmt: skip
        r["signal"]["attempts"] = r["attempts"]
        r["signal"].setdefault("origin", "unknown")  # queued before signals had one
    return [r["signal"] for r in rows]


def refuse(c, org_id, s: dict, error: str) -> None:
    """Kept with its place in the queue: 5, 25 and 125 minutes later once more, then only by hand."""
    tries = s.get("attempts", 0) + 1
    c.execute(
        "INSERT INTO alert_errors (org_id, source, key, signal, error, attempts, next_try_at) VALUES (%s, %s, %s, %s, %s, %s, CASE WHEN %s <= 3 THEN now() + make_interval(mins => %s) END) ON CONFLICT (org_id, source, key) DO UPDATE SET signal = EXCLUDED.signal, error = EXCLUDED.error, attempts = EXCLUDED.attempts, next_try_at = EXCLUDED.next_try_at",
        (org_id, s["source"], s["key"], Jsonb(documents.plain_json({k: v for k, v in s.items() if k != "attempts"})), error, tries, tries, 5 ** min(tries, 3)),
    )  # fmt: skip


def place(
    c,
    org_id,
    s: dict,
    groups: dict,
    above,
    quiet: list[dict],
    count: dict,
    touched: dict,
) -> None:
    """Put one signal into its group, or open a new one."""
    g, why = find(s, groups, above)
    if not g:
        g = {"id": uuid4(), "state": "new", "members": [], "last_at": s["last_at"], "first_at": s["first_at"], "closed_at": None, "severity": s["severity"], "origin": s["origin"]}  # fmt: skip
        c.execute("INSERT INTO alert_groups (org_id, id, severity, first_at, last_at, origin) VALUES (%s, %s, %s, %s, %s, %s)", (org_id, g["id"], s["severity"], s["first_at"], s["last_at"], s["origin"]))  # fmt: skip
        note(c, org_id, g["id"], "created")
        fresh = True
    else:
        fresh = False
    state = g["state"]
    if state == "closed":
        state = "new"
        c.execute("UPDATE alert_groups SET state = 'new', closed_at = NULL, classification = NULL, acknowledged_at = NULL WHERE org_id = %s AND id = %s", (org_id, g["id"]))  # fmt: skip
        note(c, org_id, g["id"], "reopened", s["name"])
    window = next((w for w in quiet if w["starts_at"] <= s["first_at"] < w["ends_at"] and s["node_id"] in w["nodes"]), None)  # fmt: skip
    # An attack during planned work is still an attack.
    planned = window and s["source"] != "event" and all(x["source"] != "event" for x in g["members"])  # fmt: skip
    if planned and state == "new" and all(x["source"] != "event" for x in g["members"]):
        state = "suppressed"
        note(c, org_id, g["id"], "suppressed", f"maintenance: {window['title']}")
    elif state == "suppressed" and not planned:
        state = "new"
        note(c, org_id, g["id"], "unsuppressed", s["name"])
    row = add(c, org_id, g, s, why or "first")
    # Only now, when the database has accepted all of it, does the memory change.
    late = bool(g["members"]) and s["first_at"] < g["last_at"] - timedelta(minutes=10)
    if line_of(g, row):
        g["members"][g["lines"][row["source"], row["key"]]] = row
    else:
        g["lines"][row["source"], row["key"]] = len(g["members"])
        g["members"].append(row)
    g |= {"state": state, "first_at": min(g["first_at"], s["first_at"]), "last_at": max(g["last_at"], s["last_at"]), "late": g.get("late") or late}  # fmt: skip
    groups.note(g, row)
    touched[g["id"]] = g
    count["groups"] += fresh
    count["repeats"] += s["count"] if why == "repeat" else 0


class Groups(dict):
    """The open groups by id, and which of them a signal can belong to at all, so that ten thousand are not all read."""

    def __init__(self):
        super().__init__()
        self.by_line: dict = {}  # (source, key) -> groups that hold this signal
        self.by_asset: dict = {}
        self.placed: dict = {}  # groups with a node that others may depend on

    def note(self, g: dict, row: dict) -> None:
        """Called for every line of a group. Dictionaries keep the order in which the groups came."""
        self[g["id"]] = g
        self.by_line.setdefault((row["source"], row["key"]), {})[g["id"]] = g
        if row["asset_id"]:
            self.by_asset.setdefault(row["asset_id"], {})[g["id"]] = g
        if row["node_id"] and row["source"] != "event":
            self.placed[g["id"]] = g

    def candidates(self, s: dict) -> list[dict]:
        """relation() can only say yes for a group of the same device or, for a part of the plant, of another part."""
        some = dict(self.by_asset.get(s["asset_id"], ()))
        if s["node_id"] and s["source"] != "event":
            some |= self.placed
        return sorted(
            (g for g in some.values() if g["origin"] == s["origin"]),
            key=lambda g: g["last_at"],
            reverse=True,
        )


def line_of(g: dict, s: dict) -> dict | None:
    """The line of the group that already holds this signal."""
    if "lines" not in g or len(g["lines"]) != len(g["members"]):
        g["lines"] = {(m["source"], m["key"]): i for i, m in enumerate(g["members"])}
    i = g["lines"].get((s["source"], s["key"]))
    return None if i is None else g["members"][i]


def find(s: dict, groups: Groups, above) -> tuple[dict | None, str | None]:
    """A group holds signals of one origin: a simulator is never part of a real case, and never explains one."""
    for g in groups.by_line.get((s["source"], s["key"]), {}).values():
        if g["origin"] != s["origin"]:
            continue
        gap = AGAIN if g["state"] == "closed" else SAME
        if s["first_at"] - line_of(g, s)["last_at"] <= gap:
            return g, "repeat"
    for g in groups.candidates(s):
        if g["state"] == "closed":
            continue
        troubled = {m["node_id"] for m in g["members"] if m["node_id"]}
        for m in g["members"]:
            if s["first_at"] - m["last_at"] <= NEAR and m["first_at"] - s["last_at"] <= NEAR:  # fmt: skip
                why = relation(s, {**m, "troubled": troubled}, above)
                if why:
                    return g, why
    return None, None


def add(c, org_id, g: dict, s: dict, why: str) -> dict:
    """The line of this signal with the new count, written and returned."""
    keys = ("source", "key", "name", "category", "severity", "device", "asset_id", "node_id", "src_ip", "count", "blocked", "passed", "first_at", "last_at", "refs", "origin")  # fmt: skip
    row = {**{k: s[k] for k in keys}, "joined_by": why}
    old = line_of(g, s)
    if old:
        row |= {k: old[k] + s[k] for k in ("count", "blocked", "passed")}
        row |= {"first_at": min(old["first_at"], s["first_at"]), "last_at": max(old["last_at"], s["last_at"]), "severity": max(old["severity"], s["severity"], key=lambda x: RANK[x]), "joined_by": old["joined_by"]}  # fmt: skip
        if s["last_at"] < old["last_at"]:
            row |= {k: old[k] for k in ("name", "category")}
        # The newest twenty of the events; every original can still be found by the signal itself.
        row["refs"] = (s["refs"] + old["refs"])[:20] if s["source"] == "event" else (s["refs"] + old["refs"])[:500]  # fmt: skip
    c.execute(
        f"""INSERT INTO alert_members (org_id, group_id, {", ".join(row)}) VALUES (%(o)s, %(g)s, {", ".join(f"%({k})s" for k in row)})
            ON CONFLICT (org_id, group_id, source, key) DO UPDATE SET {", ".join(f"{k} = EXCLUDED.{k}" for k in row if k not in ("source", "key"))}""",
        {"o": org_id, "g": g["id"], **row},
    )
    return row


# ---------- the score ----------


def rate(members: list[dict], facts: dict, at: datetime) -> tuple[int, list[dict]]:
    """0-100 from nine parts, each with the figure it came from. A critical signal never falls below the top band."""
    worst = max((m["severity"] for m in members), key=lambda s: RANK[s])
    total = sum(m["count"] for m in members)
    acted = sum(m["blocked"] + m["passed"] for m in members)
    let = sum(m["passed"] for m in members)
    age = (at - max(m["last_at"] for m in members)) / timedelta(hours=1)
    parts = [
        ("severity", 25, {"critical": 1, "high": 0.7, "medium": 0.4}.get(worst, 0.1), worst),
        ("criticality", 15, (facts["criticality"] or 2) / 4, facts["criticality"]),
        ("business", 12, min(len(facts["services"]) / 3, 1), len(facts["services"])),
        ("evidence", 10, min(len({m["source"] for m in members}) * 0.35 + min(len(members), 3) * 0.1, 1), len(members)),
        ("affected", 10, min(len(facts["assets"]) / 5, 1), len(facts["assets"])),
        ("freshness", 8, max(0, 1 - age / 24), round(max(age, 0), 1)),
        ("recurrence", 8, min(total / 100, 1), total),
        # Something got through, or nobody knows: both are worse than blocked.
        ("protection", 7, 0 if acted and not let else 1 if let else 0.5, "blocked" if acted and not let else "passed" if let else None),
        ("history", 5, min(facts["before"] / 3, 1), facts["before"]),
    ]  # fmt: skip
    score = round(sum(weight * share for _, weight, share, _ in parts))
    floor = {"critical": 70, "high": 40}.get(worst, 0)
    out = [{"key": k, "max": w, "points": round(w * s, 1), "from": v} for k, w, s, v in parts]  # fmt: skip
    if score < floor:
        out.append(
            {"key": "floor", "max": floor, "points": floor - score, "from": worst}
        )
        score = floor
    return min(score, 100), out


# ---------- the conclusion ----------


def root_of(members: list[dict], above) -> dict:
    """Which signal the others may follow from: the one they depend on. Confidence never reaches certainty."""
    placed = [m for m in members if m["node_id"]]
    ideas = []
    # Only what another part of the group rests on can be the cause.
    under = set().union(*(above(n) for n in {x["node_id"] for x in placed}))
    for m in placed:
        if m["node_id"] not in under:
            continue
        later = [x for x in placed if x["node_id"] != m["node_id"]]
        below = [x for x in later if m["node_id"] in above(x["node_id"])]
        if not below:
            continue
        early = [
            x for x in below if x["first_at"] < m["first_at"] - timedelta(minutes=2)
        ]
        share = len(below) / max(len(later), 1)
        confidence = round(30 + 45 * share - 25 * len(early) / len(below))
        ideas.append({"code": "upstream", "name": m["name"], "category": m["category"], "source": m["source"], "explains": len(below), "of": len(later),
            "confidence": max(min(confidence, 75), 10), "against": [{"code": "began_earlier", "name": x["name"]} for x in early[:3]], "key": m["key"]})  # fmt: skip
    ideas.sort(key=lambda i: -i["confidence"])
    return {"ideas": ideas[:3]}


RULES = "2026.12.2"  # goes up whenever the rules of a conclusion change


def conclude(c, org_id, g: dict, m: dict, above) -> dict:
    """Facts, guesses, what speaks against them, what is missing and what to do, each as a code the page words."""
    members, at = sorted(g["members"], key=lambda x: x["first_at"]), now()
    ids = list(dict.fromkeys(x["asset_id"] for x in members if x["asset_id"]))
    nodes = [x["node_id"] for x in members if x["node_id"]]
    if "users" not in m:  # the same map for every group of this run
        m |= {"users": twin.reverse(m["links"]), "need": twin.needs(m["links"]), "linked": need_of(m)}  # fmt: skip
    users = m["users"]
    state = twin.spread(m["need"], users, {n: "down" for n in nodes if n in m["nodes"] and any(x["node_id"] == n and x["source"] != "event" for x in members)})  # fmt: skip
    reached = [n for n in state if n not in nodes and n in m["nodes"]]
    seen, queue = set(nodes), list(nodes)
    while queue:  # what rests on the troubled parts, whatever their state
        for u in users.get(queue.pop(0), ()):
            if u not in seen and u in m["nodes"]:
                seen.add(u)
                queue.append(u)
    services = [m["nodes"][n] for n in seen if n in m["nodes"] and m["nodes"][n]["kind"] in twin.BUSINESS]  # fmt: skip
    assets = [m["nodes"][a] for a in ids if a in m["nodes"]]
    # Confirmed: a device the service itself stands on was seen down or slow. Otherwise the effect is an assumption.
    felt = {x["node_id"] for x in members if x["source"] in ("outage", "slow")}
    measured = {u for n in felt for u in users.get(n, ())}
    p = {"o": org_id, "a": ids, "ips": [str(x["src_ip"]) for x in members if x["src_ip"]], "k": [x["key"] for x in members], "g": g["id"], "f": g["first_at"], "or": g["origin"]}  # fmt: skip
    # Both read the newest few lines per signal and per address: a busy address may be in thousands of groups.
    before = c.execute(
        """SELECT DISTINCT g.id, g.seq, g.last_at, g.classification FROM unnest(%(k)s::text[]) k(key), LATERAL (SELECT m.group_id FROM alert_members m WHERE m.org_id = %(o)s AND m.key = k.key AND m.group_id <> %(g)s ORDER BY m.last_at DESC LIMIT 10) m
           JOIN alert_groups g ON g.org_id = %(o)s AND g.id = m.group_id WHERE g.origin = %(or)s AND g.last_at > now() - interval '90 days' ORDER BY g.last_at DESC LIMIT 10""", p).fetchall()  # fmt: skip
    cases = c.execute("SELECT id, seq, title, severity, status FROM incidents WHERE org_id = %(o)s AND asset_id = ANY(%(a)s) AND (status NOT IN ('resolved', 'closed') OR created_at > %(f)s - interval '7 days') ORDER BY created_at DESC LIMIT 10", p).fetchall()  # fmt: skip
    findings = c.execute("SELECT id, title, severity, first_seen FROM vulnerabilities WHERE org_id = %(o)s AND asset_id = ANY(%(a)s) AND status IN ('open', 'in_progress') AND severity IN ('critical', 'high') ORDER BY severity LIMIT 10", p).fetchall()  # fmt: skip
    changes = c.execute("SELECT e.id::text AS id, e.name, e.action, e.occurred_at AS at FROM asset_events e WHERE e.org_id = %(o)s AND e.asset_id = ANY(%(a)s) AND e.occurred_at BETWEEN %(f)s - interval '24 hours' AND %(f)s ORDER BY e.id DESC LIMIT 10", p).fetchall()  # fmt: skip
    listed = c.execute("SELECT kind, value, label, last_seen FROM org_indicators WHERE org_id = %(o)s AND value = ANY(%(ips)s) LIMIT 10", p).fetchall()  # fmt: skip
    outs = [x for x in members if x["source"] == "outage"]
    # The same address elsewhere is worth knowing and proves nothing: it is shown beside the case, not inside it.
    related = c.execute(
        """SELECT DISTINCT g.id, g.seq, g.last_at, 'same_address' AS why FROM (SELECT DISTINCT ip FROM unnest(%(ips)s::inet[]) ip) i, LATERAL (SELECT m.group_id FROM alert_members m WHERE m.org_id = %(o)s AND m.src_ip = i.ip AND m.group_id <> %(g)s ORDER BY m.last_at DESC LIMIT 10) m
           JOIN alert_groups g ON g.org_id = %(o)s AND g.id = m.group_id WHERE g.origin = %(or)s AND g.last_at > now() - interval '7 days' ORDER BY g.last_at DESC LIMIT 10""", p).fetchall()  # fmt: skip
    back = c.execute("SELECT count(*) AS n FROM monitoring_alerts WHERE org_id = %s AND id::text = ANY(%s) AND resolved_at IS NOT NULL", (org_id, [r for x in outs for r in x["refs"]])).fetchone()["n"]  # fmt: skip

    facts, against, missing, actions = [], [], [], []
    proof = lambda rows: [{"source": x["source"], "id": r, "at": x["last_at"]} for x in rows for r in x["refs"][:5]][:10]  # noqa: E731  # fmt: skip
    for x in sorted(members, key=lambda x: (-RANK[x["severity"]], -x["count"]))[:6]:
        facts.append({"code": f"seen_{x['source']}", "name": x["name"], "metric": x["category"], "n": x["count"], "device": x["device"], "from": str(x["src_ip"]) if x["src_ip"] else None, "first": x["first_at"], "last": x["last_at"], "source": x["source"], "key": x["key"], "evidence": proof([x])})  # fmt: skip
    attack = [x for x in members if x["source"] == "event"]
    blocked, let = sum(x["blocked"] for x in attack), sum(x["passed"] for x in attack)
    silent = sum(x["count"] for x in attack) - blocked - let
    if blocked:
        facts.append(
            {
                "code": "blocked",
                "n": blocked,
                "evidence": proof([x for x in attack if x["blocked"]]),
            }
        )
    if let:
        facts.append(
            {
                "code": "not_blocked",
                "n": let,
                "evidence": proof([x for x in attack if x["passed"]]),
            }
        )
        actions.append("check_passed")
    if attack and silent:
        missing.append({"code": "no_verdict", "n": silent})
    if listed:
        facts.append(
            {
                "code": "listed",
                "name": ", ".join(x["value"] for x in listed),
                "evidence": [
                    {
                        "source": "indicator",
                        "id": f"{x['kind']}:{x['value']}",
                        "at": x["last_seen"],
                    }
                    for x in listed
                ],
            }
        )
        actions.append("consider_block")
    if findings:
        facts.append({"code": "findings", "n": len(findings), "name": findings[0]["title"], "evidence": [{"source": "finding", "id": str(x["id"]), "at": x["first_seen"]} for x in findings]})  # fmt: skip
        actions.append("fix_findings")
    if any(x["source"] == "slow" for x in members):
        actions.append("check_service")
    if back:
        against.append({"code": "came_back", "n": back})
    causes = root_of(members, above)["ideas"]
    stale = blind_sensors(c, org_id, [x["node_id"] for x in members if x["source"] == "datacenter"])  # fmt: skip
    if stale:
        missing.append({"code": "stale_sensor", "name": ", ".join(sorted(set(stale.values()))), "source": "datacenter"})  # fmt: skip
        for x in causes:
            if x["source"] == "datacenter":
                x["confidence"] = max(x["confidence"] - 20, 10)
    if changes:
        causes.append({"code": "after_change", "name": changes[0]["name"], "confidence": 30, "against": [{"code": "only_time"}]})  # fmt: skip
        actions.append("check_change")
    if attack and any(x["source"] == "outage" for x in members):
        causes.append({"code": "attack_and_outage", "confidence": 25, "against": [{"code": "only_time"}]})  # fmt: skip
    kinds = {x["category"] for x in attack}
    if "login" in kinds:
        causes.append({"code": "password_guessing", "confidence": 55 if sum(x["count"] for x in attack if x["category"] == "login") >= 50 else 40, "against": []})  # fmt: skip
        actions.append("check_accounts")
    if kinds & {"ips", "web", "exploit"}:
        causes.append({"code": "exploit_attempts", "confidence": 50, "against": [{"code": "all_blocked"}] if blocked and not let and not silent else []})  # fmt: skip
        actions.append("check_patches")
    if not causes:
        missing.append({"code": "no_cause"})
    for x in causes:
        against += x.pop("against", [])
    rooms = [x for x in members if x["source"] == "datacenter"]
    if any(x["category"] in ("on_battery", "mains_present", "runtime", "battery_charge") for x in rooms):  # fmt: skip
        actions.append("check_power")
    if any("temperature" in x["category"] or x["category"].startswith("cooling") for x in rooms):  # fmt: skip
        actions.append("check_cooling")
    if any(x["category"] in ("water_leak", "smoke", "fire_alarm") for x in rooms):
        actions.insert(0, "go_to_room")
    if sum(len(x["refs"]) for x in outs) > back:
        actions.append("check_device")
    if not nodes:
        missing.append({"code": "unknown_device"})
    elif not services:
        missing.append({"code": "no_services"})
    if len(members) > 1 and not any(n in m["linked"] for n in nodes):
        missing.append({"code": "no_dependencies"})
    actions.append("assign_incident" if not cases else "follow_incident")
    actions = sorted(set(actions), key=FIRST.index)
    known = c.execute("SELECT max(criticality) AS n FROM asset_details WHERE org_id = %(o)s AND asset_id = ANY(%(a)s)", p).fetchone()["n"]  # fmt: skip
    critical = max((x for x in (known, *(s["criticality"] for s in services)) if x), default=None)  # fmt: skip
    confidence = max((x["confidence"] for x in causes), default=0)
    department = "datacenter" if rooms and rooms[0]["first_at"] <= members[0]["first_at"] else "soc" if attack else "infrastructure"  # fmt: skip
    return {
        "engine": "rules", "origin": g["origin"], "engine_version": RULES, "model": None, "fallback_reason": "model_not_asked", "at": at, "facts": facts, "causes": sorted(causes, key=lambda x: -x["confidence"])[:5], "against": against, "missing": missing, "actions": actions[:6],
        "confidence": "high" if confidence >= 70 and not missing else "medium" if confidence >= 45 else "low",
        "assets": [{"id": a["id"], "name": a["name"], "unit": a["unit"]} for a in assets], "services": [{"id": s["id"], "name": s["name"], "criticality": s["criticality"], "basis": "measured" if s["id"] in measured else "dependency"} for s in services],
        "at_risk": [{"id": n, "name": m["nodes"][n]["name"], "state": state[n]["state"]} for n in reached][:30], "criticality": critical, "department": department,
        "protection": None if not attack else {"blocked": blocked, "passed": let, "unknown": silent},
        "before": before, "related": related, "next": actions[:3], "incidents": cases, "changes": changes, "troubled": len(set(nodes)),
        "timeline": [{"at": x["first_at"], "source": x["source"], "name": x["name"], "metric": x["category"], "severity": x["severity"], "n": x["count"], "until": x["last_at"], "joined_by": x["joined_by"]} for x in members][:100],
    }  # fmt: skip


def blind_sensors(c, org_id, nodes: list) -> dict:
    """Equipment of the case whose readings have stopped: what it said last may no longer be so."""
    rows = c.execute("SELECT e.id, e.name, p.at, s.interval_seconds FROM dc_points p JOIN dc_equipment e ON e.org_id = p.org_id AND e.id = p.equipment_id LEFT JOIN dc_sources s ON s.org_id = p.org_id AND s.id = p.source_id WHERE p.org_id = %s AND p.equipment_id = ANY(%s)", (org_id, nodes)).fetchall()  # fmt: skip
    at = now()
    return {r["id"]: r["name"] for r in rows if not datacenter.fresh(r, at)}


# What to do first: what endangers people and power, then what is broken now, then what let it happen.
FIRST = ("go_to_room", "check_power", "check_cooling", "check_device", "check_service", "check_passed", "check_accounts", "check_change", "consider_block", "assign_incident", "follow_incident", "check_patches", "fix_findings")  # fmt: skip


def need_of(m: dict) -> set:
    return {x["source"] for x in m["links"]} | {x["target"] for x in m["links"]}


def steady(f: dict) -> dict:
    """The part of a conclusion that makes a new version when it changes; counters and times alone do not."""
    pick = lambda rows, *keys: [[r.get(k) for k in keys] for r in rows]  # noqa: E731
    return {"facts": sorted(map(str, pick(f["facts"], "code", "name", "metric"))), "causes": pick(f["causes"], "code", "name"), "against": sorted(map(str, pick(f["against"], "code", "name"))),
        "missing": sorted(x["code"] for x in f["missing"]), "actions": sorted(f["actions"]), "confidence": f["confidence"], "assets": sorted(str(a["id"]) for a in f["assets"])}  # fmt: skip


def settle(c, org_id, g: dict, m: dict, above) -> int:
    """Score, deadline and case of one group after new signals. Returns 1 when a case was opened."""
    f = conclude(c, org_id, g, m, above)
    score, parts = rate(g["members"], {"criticality": f["criticality"], "services": f["services"], "assets": f["assets"] or [1], "before": len(f["before"])}, now())  # fmt: skip
    severity = max((x["severity"] for x in g["members"]), key=lambda s: RANK[s])
    minutes = next(n for floor, n in SLA if score >= floor)
    root = next((x["name"] for x in f["causes"] if x["code"] == "upstream"), None)
    row = c.execute(
        """UPDATE alert_groups SET severity = %(s)s, score = %(n)s, parts = %(p)s, first_at = %(f)s, last_at = %(l)s, state = %(t)s, updated_at = now(), root = %(r)s,
             due_at = CASE WHEN acknowledged_at IS NULL THEN least(coalesce(due_at, 'infinity'), created_at + make_interval(mins => %(m)s)) ELSE due_at END WHERE org_id = %(o)s AND id = %(g)s RETURNING investigation_id""",
        {"s": severity, "n": score, "p": Jsonb(parts), "f": g["first_at"], "l": g["last_at"], "t": g["state"], "r": root, "m": minutes, "o": org_id, "g": g["id"]},
    ).fetchone()  # fmt: skip
    body = Jsonb(documents.plain_json(f))
    if not row["investigation_id"]:
        if (score < CASE_FROM and severity != "critical") or g["state"] == "suppressed":
            return 0
        first = max(g["members"], key=lambda x: (RANK[x["severity"]], x["count"]))
        new = uuid4()
        kind, value = ("asset", str(first["asset_id"])) if first["asset_id"] else ("ip", str(first["src_ip"])) if first["src_ip"] else ("group", str(g["id"]))  # fmt: skip
        c.execute("INSERT INTO investigations (org_id, id, kind, value, title, origin, group_id, findings, version, updated_at) VALUES (%s, %s, %s, %s, %s, 'auto', %s, %s, 1, now())", (org_id, new, kind, value, (root or first["name"])[:200], g["id"], body))  # fmt: skip
        c.execute("INSERT INTO investigation_versions (org_id, investigation_id, version, why, findings) VALUES (%s, %s, 1, 'opened', %s)", (org_id, new, body))  # fmt: skip
        c.execute("UPDATE alert_groups SET investigation_id = %s WHERE org_id = %s AND id = %s", (new, org_id, g["id"]))  # fmt: skip
        c.execute("INSERT INTO investigation_log (org_id, investigation_id, action) VALUES (%s, %s, 'opened')", (org_id, new))  # fmt: skip
        note(c, org_id, g["id"], "investigation_opened")
        return 1
    case = c.execute("SELECT * FROM investigations WHERE org_id = %s AND id = %s FOR UPDATE", (org_id, row["investigation_id"])).fetchone()  # fmt: skip
    if case["paused_at"]:
        return 0  # the signals are in the group already; the conclusion is written when a person lets it go on
    again = case["state"] == "closed"
    new_facts = steady(f) != (steady(case["findings"]) if case["findings"] else None)
    if again or new_facts:
        c.execute("INSERT INTO investigation_versions (org_id, investigation_id, version, why, findings) VALUES (%s, %s, %s, %s, %s)", (org_id, case["id"], case["version"] + 1, "reopened" if again else "late_evidence" if g.get("late") else "new_evidence", body))  # fmt: skip
    c.execute(
        "UPDATE investigations SET findings = %s, updated_at = now(), version = version + %s, state = 'open', stage = CASE WHEN stage = 'closed' THEN 'new' ELSE stage END, reopened_at = CASE WHEN %s THEN now() ELSE reopened_at END WHERE org_id = %s AND id = %s",
        (body, int(again or new_facts), again, org_id, case["id"]),
    )  # fmt: skip
    return 0


def refresh(org_id) -> dict:
    """Open automatic cases again against today's data: a new finding, a change, a device that came back."""

    def work(c):
        c.execute("SET LOCAL statement_timeout = '60s'")
        rows = c.execute("SELECT * FROM alert_groups WHERE org_id = %s AND state <> 'closed' AND investigation_id IS NOT NULL ORDER BY score DESC, last_at DESC LIMIT 200", (org_id,)).fetchall()  # fmt: skip
        if not rows:
            return {"updated": 0}
        m = twin.model(c, org_id, inferred=False)
        need, memory = twin.needs(m["links"]), {}

        def above(node):
            if node not in memory:
                memory[node] = upstream(need, node)
            return memory[node]

        for g in rows:
            g["members"] = c.execute("SELECT * FROM alert_members WHERE org_id = %s AND group_id = %s", (org_id, g["id"])).fetchall()  # fmt: skip
            settle(c, org_id, g, m, above)
        return {"updated": len(rows)}

    return database(work)


def tidy() -> None:
    database(lambda c: c.execute("DELETE FROM alert_refs WHERE (org_id, source, ref) IN (SELECT org_id, source, ref FROM alert_refs WHERE at < now() - interval '30 days' LIMIT 20000)"))  # fmt: skip


def escalate(org_id) -> dict:
    """Nobody has looked in time: the group says so and the owner's manager can see it. Nothing is closed or sent."""

    def work(c):
        late = c.execute("UPDATE alert_groups SET escalated_at = now() WHERE org_id = %s AND state = 'new' AND due_at < now() AND escalated_at IS NULL RETURNING id, score", (org_id,)).fetchall()  # fmt: skip
        for g in late:
            note(c, org_id, g["id"], "escalated", f"score {g['score']}")
        return {"escalated": len(late)}

    return database(work)


# ---------- who may read what ----------

OF = {"blocked": "siem", "not_blocked": "siem", "listed": "siem", "findings": "vulnerabilities", "password_guessing": "siem", "exploit_attempts": "siem", "attack_and_outage": "siem", "after_change": "assets", "no_verdict": "siem"}  # fmt: skip


def visible(member, f: dict | None) -> dict | None:
    """The conclusion without anything from a module the reader may not open, and a count of what was left out."""
    if not f:
        return f
    may = lambda module: member.can(module, "view")  # noqa: E731
    ok = lambda x: may(DOMAIN[x["source"]]) if x.get("source") else may(OF[x["code"]]) if x.get("code") in OF else True  # noqa: E731  # fmt: skip
    out, left = dict(f), 0
    for key in ("facts", "causes", "timeline", "missing"):
        out[key] = [x for x in f[key] if ok(x)]
        left += len(f[key]) - len(out[key])
    if left:  # a name in a counter-argument may come from a module that was left out
        out["against"] = [{"code": x["code"]} for x in f["against"]]
    if not may("siem"):
        out["protection"] = None
    for key, module in (("services", "topology"), ("at_risk", "topology"), ("assets", "assets"), ("changes", "assets"), ("incidents", "incidents"), ("before", "alerts"), ("related", "alerts")):  # fmt: skip
        if not may(module):
            left += len(f[key])
            out[key] = []
    if member.units is not None:
        # The case is about this branch; whom else it may touch, and where the like has happened, is not this reader's.
        for key in ("services", "at_risk", "related", "before"):
            left += len(out[key])
            out[key] = []
    return {**out, "hidden": left}


# ---------- API ----------


def sees(member) -> list[str]:
    return [s for s, module in DOMAIN.items() if member.can(module, "view")]


# A group is shown when at least one of its signals belongs to a module the person may open.
# The lines of a group a person may read: of the modules open to them and, when they are limited to branches, about a
# device or a room of those branches. What belongs to no branch is the head office's.
MINE = """m.source = ANY(%(mine)s) AND (%(units)s::uuid[] IS NULL OR EXISTS (SELECT 1 FROM assets a WHERE a.org_id = m.org_id AND a.id = m.asset_id AND a.unit_id = ANY(%(units)s))
    OR EXISTS (SELECT 1 FROM dc_equipment e JOIN dc_rooms r ON r.org_id = e.org_id AND r.id = e.room_id WHERE e.org_id = m.org_id AND e.id = m.node_id AND r.unit_id = ANY(%(units)s)))"""
SHOWN = f"EXISTS (SELECT 1 FROM alert_members m WHERE m.org_id = g.org_id AND m.group_id = g.id AND {MINE})"


def reader(member) -> dict:
    """What MINE and SHOWN need to know about the person."""
    return {"mine": sees(member), "units": member.units}


@router.get("/alert-groups")
def listing(
    member: Member, state: Literal["open", "new", "acknowledged", "suppressed", "closed", "all"] = "open", q: Annotated[str, Query(max_length=100)] = "",
    page: Annotated[int, Query(ge=0, le=10000)] = 0, size: Annotated[int, Query(ge=1, le=100)] = 25,
    origin: Literal["production", "synthetic"] = "production",
) -> dict:  # fmt: skip
    """Real signals; those of simulators only when asked for, with their own figures."""

    def work(c):
        p = {"o": member.org_id, **reader(member), "s": size, "f": page * size, "q": f"%{q.strip().lower()}%", "st": state}  # fmt: skip
        states = {"open": "g.state IN ('new', 'acknowledged')", "all": "true"}.get(state, "g.state = %(st)s")  # fmt: skip
        real = "g.origin = 'production'"
        where = f"g.org_id = %(o)s AND {real if origin == 'production' else 'NOT ' + real} AND {SHOWN}"
        look = f" AND EXISTS (SELECT 1 FROM alert_members m WHERE m.org_id = g.org_id AND m.group_id = g.id AND {MINE} AND lower(m.name || ' ' || coalesce(m.device, '') || ' ' || coalesce(host(m.src_ip), '')) LIKE %(q)s)" if q.strip() else ""  # fmt: skip
        rows = c.execute(
            f"""SELECT g.id, g.seq, g.state, g.severity, g.score, g.first_at, g.last_at, g.created_at, g.due_at, g.escalated_at, g.acknowledged_at, g.classification, g.investigation_id, g.origin, u.username AS owner,
                       x.name, x.sources, x.signals, x.kinds, x.devices FROM alert_groups g LEFT JOIN local_accounts u ON u.id = g.owner_id
                CROSS JOIN LATERAL (SELECT (array_agg(m.name ORDER BY array_position(%(sv)s, m.severity), m.count DESC))[1] AS name, array_agg(DISTINCT m.source) AS sources, sum(m.count)::bigint AS signals, count(*) AS kinds, count(DISTINCT m.node_id) AS devices
                    FROM alert_members m WHERE m.org_id = g.org_id AND m.group_id = g.id AND {MINE}) x
                WHERE {where} AND {states}{look} ORDER BY g.state = 'closed', g.score DESC, g.last_at DESC LIMIT %(s)s OFFSET %(f)s""",
            {**p, "sv": list(SEVERITIES)},
        ).fetchall()  # fmt: skip
        total = c.execute(f"SELECT count(*) AS n FROM alert_groups g WHERE {where} AND {states}{look}", p).fetchone()["n"]  # fmt: skip
        k = c.execute(
            f"""SELECT count(*) FILTER (WHERE g.state IN ('new', 'acknowledged')) AS open, count(*) FILTER (WHERE g.state IN ('new', 'acknowledged') AND g.severity = 'critical') AS critical,
                       count(*) FILTER (WHERE g.state = 'new' AND g.due_at < now()) AS late, count(*) FILTER (WHERE g.state = 'suppressed') AS suppressed,
                       percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM g.created_at - g.first_at) / 60) AS mttd, percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM g.acknowledged_at - g.created_at) / 60) FILTER (WHERE g.acknowledged_at IS NOT NULL) AS mtta,
                       percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM g.closed_at - g.created_at) / 60) FILTER (WHERE g.closed_at IS NOT NULL) AS mttr,
                       count(*) FILTER (WHERE g.classification = 'false_positive') AS wrong, count(*) FILTER (WHERE g.classification IS NOT NULL) AS judged
                FROM alert_groups g WHERE {where} AND g.last_at > now() - interval '30 days'""",
            p,
        ).fetchone()  # fmt: skip
        noise = c.execute(f"SELECT coalesce(sum(m.count), 0)::bigint AS signals, count(DISTINCT m.group_id) AS groups FROM alert_members m JOIN alert_groups g ON g.org_id = m.org_id AND g.id = m.group_id WHERE {where} AND {MINE} AND g.last_at > now() - interval '24 hours'", p).fetchone()  # fmt: skip
        figures = {x: round(k[x], 1) if k[x] is not None else None for x in ("mttd", "mtta", "mttr")}  # fmt: skip
        trial = c.execute(f"SELECT count(*) AS n FROM alert_groups g WHERE g.org_id = %(o)s AND NOT {real} AND g.state IN ('new', 'acknowledged') AND {SHOWN}", p).fetchone()["n"]  # fmt: skip
        return {"groups": rows, "total": total, "kpi": {**{x: k[x] for x in ("open", "critical", "late", "suppressed")}, **figures, "false_positive": round(100 * k["wrong"] / k["judged"]) if k["judged"] else None, "signals_24h": noise["signals"], "groups_24h": noise["groups"]},
            "origin": origin, "synthetic_open": trial, "people": passport.possible_owners(c, member), "scoped": member.units is not None, "can_work": member.can("alerts", "acknowledge"), "can_assign": member.can("alerts", "assign"), "can_close": member.can("alerts", "resolve"), "can_plan": member.can("alerts", "configure") and member.units is None}  # fmt: skip

    return database(work)


def own(c, member, group_id: UUID, lock: bool = False) -> dict:
    """The group, if the person may read at least one line of it. To change it (`lock`), someone limited to branches needs
    all of it: closing it would also close what is in another branch."""
    g = one(c, "alert_groups", member.org_id, group_id, lock=lock)
    p = {"o": member.org_id, "g": group_id, **reader(member)}
    if not c.execute(f"SELECT 1 FROM alert_members m WHERE m.org_id = %(o)s AND m.group_id = %(g)s AND {MINE} LIMIT 1", p).fetchone():  # fmt: skip
        raise fail(404, "not_found")
    if lock and member.units is not None and c.execute(f"SELECT 1 FROM alert_members m WHERE m.org_id = %(o)s AND m.group_id = %(g)s AND NOT ({MINE}) LIMIT 1", p).fetchone():  # fmt: skip
        raise fail(403, "other_branch")
    return g


@router.get("/alert-groups/{group_id}")
def read(group_id: UUID, member: Member) -> dict:
    def work(c):
        g = own(c, member, group_id)
        every = c.execute("SELECT * FROM alert_members WHERE org_id = %s AND group_id = %s ORDER BY first_at", (member.org_id, group_id)).fetchall()  # fmt: skip
        ours = {(m["source"], m["key"]) for m in c.execute(f"SELECT m.source, m.key FROM alert_members m WHERE m.org_id = %(o)s AND m.group_id = %(g)s AND {MINE}", {"o": member.org_id, "g": group_id, **reader(member)})}  # fmt: skip
        mine = [m for m in every if (m["source"], m["key"]) in ours]
        for m in mine:
            m.pop("org_id"), m.pop("group_id")
        history = c.execute("SELECT l.at, l.action, l.detail, u.username AS actor FROM alert_log l LEFT JOIN local_accounts u ON u.id = l.actor_id WHERE l.org_id = %s AND l.group_id = %s ORDER BY l.id", (member.org_id, group_id)).fetchall()  # fmt: skip
        if (
            len(mine) < len(every)
        ):  # the names in the log and the cause may belong to a module this person cannot open
            g["root"] = None
            history = [{**h, "detail": ""} for h in history]
        g.pop("org_id")
        case = c.execute("SELECT findings, version, state, reopened_at FROM investigations WHERE org_id = %s AND id = %s", (member.org_id, g["investigation_id"])).fetchone()  # fmt: skip
        whole = member.units is None or len(mine) == len(every)
        g["conclusion"] = visible(member, case["findings"]) if case and whole else None
        if member.units is not None:
            g["investigation_id"] = None  # investigations are not divided by branch
        return {**g, "members": mine, "hidden": len(every) - len(mine), "history": history, "sla_minutes": next(n for f, n in SLA if g["score"] >= f)}  # fmt: skip

    return database(work)


@router.get("/alert-groups/{group_id}/originals")
def originals(group_id: UUID, member: Member, key: Annotated[str, Query(pattern=r"^[0-9a-f]{32}$")], page: Annotated[int, Query(ge=0, le=100000)] = 0) -> dict:  # fmt: skip
    """The untouched records behind one line of a group."""

    def work(c):
        own(c, member, group_id)
        m = c.execute(f"SELECT m.* FROM alert_members m WHERE m.org_id = %(o)s AND m.group_id = %(g)s AND m.key = %(k)s AND {MINE}", {"o": member.org_id, "g": group_id, "k": key, **reader(member)}).fetchone()  # fmt: skip
        if not m:
            raise fail(404, "not_found")
        p = {"o": member.org_id, "refs": m["refs"], **{k: m[k] for k in ("category", "name", "src_ip", "device", "first_at", "last_at")}, "f": page * 50}  # fmt: skip
        if m["source"] == "event":
            rows = c.execute("SELECT id, occurred_at AS at, severity, name, device, host(src_ip) AS src_ip, host(dst_ip) AS dst_ip, action, message, syslog_id FROM security_events WHERE org_id = %(o)s AND family = 'attack' AND category = %(category)s AND name = %(name)s AND src_ip IS NOT DISTINCT FROM %(src_ip)s AND lower(device) IS NOT DISTINCT FROM %(device)s AND occurred_at BETWEEN %(first_at)s AND %(last_at)s ORDER BY occurred_at DESC LIMIT 50 OFFSET %(f)s", p)  # fmt: skip
        elif m["source"] == "slow":
            rows = c.execute("SELECT asset_id AS id, observed_at AS at, 'medium' AS severity, latency_ms || ' ms' AS name FROM monitoring_samples WHERE org_id = %(o)s AND asset_id = %(asset)s AND observed_at BETWEEN %(first_at)s - interval '30 minutes' AND %(last_at)s + interval '1 hour' ORDER BY observed_at DESC LIMIT 50 OFFSET %(f)s", {**p, "asset": m["asset_id"]})  # fmt: skip
        elif m["source"] == "outage":
            rows = c.execute("SELECT id, opened_at AS at, 'high' AS severity, device_name AS name, resolved_at, acknowledged_at FROM monitoring_alerts WHERE org_id = %(o)s AND id::text = ANY(%(refs)s) ORDER BY opened_at DESC", p)  # fmt: skip
        elif m["source"] == "datacenter":
            rows = c.execute("SELECT id, opened_at AS at, severity, metric AS name, value, cleared_at AS resolved_at FROM dc_alarms WHERE org_id = %(o)s AND id::text = ANY(%(refs)s) ORDER BY opened_at DESC", p)  # fmt: skip
        else:
            rows = c.execute("SELECT id, created_at AS at, severity, title AS name, status FROM ai_events WHERE org_id = %(o)s AND id::text = ANY(%(refs)s) ORDER BY created_at DESC", p)  # fmt: skip
        return {"source": m["source"], "total": m["count"], "rows": rows.fetchall()}

    return database(work)


@router.post("/alert-groups/{group_id}/acknowledge", status_code=204)
def acknowledge(group_id: UUID, member: Member) -> None:
    def work(c):
        g = own(c, member, group_id, lock=True)
        if g["state"] == "closed":
            raise fail(409, "closed")
        c.execute("UPDATE alert_groups SET state = 'acknowledged', acknowledged_at = coalesce(acknowledged_at, now()), owner_id = coalesce(owner_id, %s), updated_at = now() WHERE org_id = %s AND id = %s", (member.actor_id, member.org_id, group_id))  # fmt: skip
        note(c, member.org_id, group_id, "acknowledged", actor=member.actor_id)

    database(work)


class Owner(Strict):
    owner_id: UUID | None


@router.put("/alert-groups/{group_id}/owner", status_code=204)
def assign(group_id: UUID, payload: Owner, member: Member) -> None:
    def work(c):
        own(c, member, group_id, lock=True)
        person(c, member.org_id, payload.owner_id)
        if member.units is not None and payload.owner_id and payload.owner_id not in {x["id"] for x in passport.possible_owners(c, member)}:  # fmt: skip
            raise fail(422, "owner_elsewhere")
        c.execute("UPDATE alert_groups SET owner_id = %s, updated_at = now() WHERE org_id = %s AND id = %s", (payload.owner_id, member.org_id, group_id))  # fmt: skip
        name = c.execute("SELECT username FROM local_accounts WHERE id = %s", (payload.owner_id,)).fetchone()  # fmt: skip
        note(c, member.org_id, group_id, "assigned", name["username"] if name else "", member.actor_id)  # fmt: skip

    database(work)


class Closing(Strict):
    classification: Literal["true_positive", "false_positive", "expected", "duplicate"]
    reason: Text(1000, 3)


@router.post("/alert-groups/{group_id}/close", status_code=204)
def close(group_id: UUID, payload: Closing, member: Member) -> None:
    """Only a person closes a group, and says why. The investigation is closed separately, with its own conclusion."""

    def work(c):
        g = own(c, member, group_id, lock=True)
        if g["state"] == "closed":
            raise fail(409, "closed")
        c.execute("UPDATE alert_groups SET state = 'closed', closed_at = now(), acknowledged_at = coalesce(acknowledged_at, now()), classification = %s, updated_at = now() WHERE org_id = %s AND id = %s", (payload.classification, member.org_id, group_id))  # fmt: skip
        note(c, member.org_id, group_id, "closed", f"{payload.classification}: {payload.reason}", member.actor_id)  # fmt: skip

    database(work)
    log(member, "incidents", "alert.closed", payload.classification)


@router.post("/alert-groups/{group_id}/reopen", status_code=204)
def reopen(group_id: UUID, member: Member) -> None:
    def work(c):
        g = own(c, member, group_id, lock=True)
        if g["state"] not in ("closed", "suppressed"):
            raise fail(409, "not_closed")
        c.execute("UPDATE alert_groups SET state = 'new', closed_at = NULL, classification = NULL, acknowledged_at = NULL, due_at = now() + interval '1 hour', escalated_at = NULL WHERE org_id = %s AND id = %s", (member.org_id, group_id))  # fmt: skip
        note(c, member.org_id, group_id, "reopened", actor=member.actor_id)

    database(work)


# ---------- planned work ----------


class WindowInput(Strict):
    title: Text(200, 1)
    starts_at: datetime
    ends_at: datetime
    assets: Annotated[list[UUID], Field(max_length=200)] = []
    room_id: UUID | None = None


@router.get("/maintenance")
def windows(member: Member) -> dict:
    """Planned work. A window for a room is shown to those who may open the data centre."""
    return {"windows": database(lambda c: c.execute(
        """SELECT w.id, w.title, w.starts_at, w.ends_at, w.room_id, r.name AS room, u.username AS author, (SELECT array_agg(a.name ORDER BY a.name) FROM assets a WHERE a.org_id = w.org_id AND a.id = ANY(w.assets)) AS assets, now() BETWEEN w.starts_at AND w.ends_at AS active
           FROM maintenance_windows w LEFT JOIN dc_rooms r ON r.org_id = w.org_id AND r.id = w.room_id LEFT JOIN local_accounts u ON u.id = w.created_by WHERE w.org_id = %s AND (w.room_id IS NULL OR %s) ORDER BY w.starts_at DESC LIMIT 200""",
        (member.org_id, member.can("datacenter", "view"))).fetchall()), "can_plan": member.can("alerts", "configure")}  # fmt: skip


@router.post("/maintenance", status_code=201)
def plan(payload: WindowInput, member: Member) -> dict:
    """Outages and data centre alarms of these devices are marked as planned. Attacks are not, and nothing is deleted."""
    if None in (payload.starts_at.tzinfo, payload.ends_at.tzinfo) or not timedelta(0) < payload.ends_at - payload.starts_at <= timedelta(days=14):  # fmt: skip
        raise fail(422, "bad_period")
    if not payload.assets and not payload.room_id:
        raise fail(422, "nothing_chosen")
    new = uuid4()

    def work(c):
        for a in payload.assets:
            one(c, "assets", member.org_id, a)
        if payload.room_id:
            one(c, "dc_rooms", member.org_id, payload.room_id)
        c.execute("INSERT INTO maintenance_windows (org_id, id, title, starts_at, ends_at, assets, room_id, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)", (member.org_id, new, payload.title, payload.starts_at, payload.ends_at, payload.assets, payload.room_id, member.actor_id))  # fmt: skip

    database(work)
    log(
        member,
        "monitoring",
        "datacenter.maintenance" if payload.room_id else "maintenance.planned",
        payload.title,
        level="security",
    )
    return {"id": new}


@router.delete("/maintenance/{item_id}", status_code=204)
def cancel(item_id: UUID, member: Member) -> None:
    def work(c):
        row = one(c, "maintenance_windows", member.org_id, item_id, lock=True)
        # What was already hidden by it stays explained: a window that has begun is ended, not erased.
        if row["starts_at"] <= now():
            c.execute("UPDATE maintenance_windows SET ends_at = greatest(least(ends_at, now()), starts_at + interval '1 second') WHERE org_id = %s AND id = %s", (member.org_id, item_id))  # fmt: skip
        else:
            c.execute("DELETE FROM maintenance_windows WHERE org_id = %s AND id = %s", (member.org_id, item_id))  # fmt: skip

    database(work)
    log(
        member, "monitoring", "maintenance.ended", "Maintenance ended", level="security"
    )
