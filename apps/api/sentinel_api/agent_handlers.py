"""What each built agent does: `read` asks the database, `judge` decides. No model, no network, no write.

`read(c, org_id, start, end)` returns plain records of one organization and one period. `judge(data, start, end)` is
a pure function of those records, so its every branch is tested on fixtures. The answer names the records it stands on
(`refs`), keeps guesses apart from facts (`hypotheses`), and says what it could not see (`missing_data`). When nothing
arrived and the source is silent the answer is `evidence_insufficient`: silence is never reported as safety.

Texts are codes with parameters; agent_words.py words them in three languages when somebody reads them.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta

from . import agent_connectors, agent_policy
from .agent_registry import AGENTS, CONNECTORS

RULES = "2026-12-30"
ORDER = ("information", "low", "medium", "high", "critical")
POWER = {"mains_present", "on_battery", "battery_fault", "load", "battery_charge", "runtime", "battery_voltage", "battery_temperature", "power", "energy", "active_source",
         "input_voltage", "output_voltage", "current", "frequency", "generator_running", "fuel", "psu_ok"}  # fmt: skip
ENVIRONMENT = {
    "temperature",
    "inlet_temperature",
    "humidity",
    "water_leak",
    "smoke",
    "fire_alarm",
    "door_open",
    "cooling_running",
    "cooling_fault",
    "supply_temperature",
    "return_temperature",
    "setpoint",
    "airflow",
    "fan_speed",
}
FLOOD = re.compile(r"dos|flood|anomal", re.I)
PASSED = re.compile(r"accept|allow|pass|permit|detect|monitor|alert", re.I)


def R(kind: str, key, label="") -> dict:
    return {"kind": kind, "id": str(key), "label": str(label or key)[:120]}


def L(code: str, refs=(), tag: str | None = None, **params) -> dict:
    line = {"code": code, "params": {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in params.items()}, "refs": list(refs)}  # fmt: skip
    if tag:
        line["tag"] = (
            tag  # "open": work somebody owes; "blind": something Nazar cannot see
        )
    return line


def worst(levels) -> str:
    return max(levels, key=ORDER.index, default="information")


def out(start, end, summary, facts=(), *, severity="information", confidence=0.9, hypotheses=(), missing=(), advice=(), newest=None, stale_after: timedelta | None = None, demo=False, insufficient=False) -> dict:  # fmt: skip
    age = (end - newest).total_seconds() if newest else None
    return {
        "status": "evidence_insufficient" if insufficient else "ok",
        "summary": summary,
        "severity": severity,
        "confidence": round(confidence, 2),
        "observed_from": start.isoformat(),
        "observed_to": end.isoformat(),
        "facts": list(facts),
        "hypotheses": list(hypotheses),
        "missing_data": list(missing),
        "recommendations": list(advice),
        # Agents only observe and advise. A change is a plan a person must approve (agent_policy.py).
        "proposed_actions": [],
        "approval_needed": False,
        "freshness": {"newest_at": newest.isoformat() if newest else None, "age_seconds": int(age) if age is not None else None, "stale": bool(stale_after) and (newest is None or end - newest > stale_after)},
        "rule_version": RULES,
        "demo": demo,
    }  # fmt: skip


def rows(c, sql: str, args) -> list[dict]:
    return c.execute(sql, args).fetchall()


# ---------- B01 SOC Watch Officer ----------

ATTACKS = "FROM security_events WHERE org_id = %s AND family = 'attack' AND occurred_at >= %s AND occurred_at < %s"


def read_b01(c, org, start, end) -> dict:
    return {
        "severity": rows(c, f"SELECT severity, count(*) AS n {ATTACKS} GROUP BY severity", (org, start, end)),
        "peak": rows(c, f"SELECT date_trunc('hour', occurred_at) AS hour, count(*) AS n {ATTACKS} GROUP BY 1 ORDER BY n DESC, 1 DESC LIMIT 1", (org, start, end)),
        "top": rows(c, f"SELECT id, name, device, severity, occurred_at {ATTACKS} AND severity IN ('critical', 'high') ORDER BY occurred_at DESC LIMIT 5", (org, start, end)),
        "newest": (rows(c, "SELECT coalesce(received_at, occurred_at) AS at FROM security_events WHERE org_id = %s AND occurred_at > %s ORDER BY occurred_at DESC LIMIT 1", (org, end - timedelta(days=7))) or [{"at": None}])[0]["at"],
    }  # fmt: skip


def judge_b01(d, start, end) -> dict:
    by = {r["severity"]: r["n"] for r in d["severity"]}
    total, newest = sum(by.values()), d["newest"]
    silent = newest is None or end - newest > timedelta(hours=1)
    if not total and silent:
        return out(start, end, L("b01.unknown", total=0), missing=["attack_events_silent"], advice=["check_syslog_sources"], newest=newest, stale_after=timedelta(hours=1), confidence=0.3, insufficient=True)  # fmt: skip
    facts = [L("b01.by_severity", critical=by.get("critical", 0), high=by.get("high", 0), medium=by.get("medium", 0), low=by.get("low", 0) + by.get("information", 0))]  # fmt: skip
    if d["peak"]:
        facts.append(L("b01.peak", hour=d["peak"][0]["hour"], n=d["peak"][0]["n"]))
    if d["top"]:
        facts.append(L("b01.latest_serious", [R("event", r["id"], f"{r['name']} · {r['device'] or '?'}") for r in d["top"]], n=len(d["top"])))  # fmt: skip
    level = (
        "critical"
        if by.get("critical")
        else "high"
        if by.get("high")
        else "information"
    )
    return out(start, end, L("b01.summary", total=total), facts, severity=level, newest=newest, stale_after=timedelta(hours=1), missing=["attack_events_stale"] if silent else [])  # fmt: skip


# ---------- B02 Alert Triage ----------


def read_b02(c, org, start, end) -> dict:
    return {"groups": rows(c, "SELECT id, seq, state, severity, score, owner_id, due_at, last_at, root, origin FROM alert_groups WHERE org_id = %s AND state IN ('new', 'acknowledged') ORDER BY score DESC, last_at DESC LIMIT 300", (org,))}  # fmt: skip


def judge_b02(d, start, end) -> dict:
    groups = d["groups"]
    if not groups:
        return out(start, end, L("b02.empty"), confidence=0.7)

    def ref(g):
        return R(
            "alert_group", g["id"], f"#{g['seq']} · {g['severity']} · {g['score']}"
        )

    unowned = [g for g in groups if not g["owner_id"]]
    late = [g for g in groups if g["due_at"] and g["due_at"] < end]
    repeats = [
        root
        for root, n in Counter(g["root"] for g in groups if g["root"]).items()
        if n > 1
    ]
    facts = [L("b02.queue", [ref(g) for g in groups[:5]], n=len(groups))]
    if unowned:
        facts.append(
            L("b02.unowned", [ref(g) for g in unowned[:5]], "open", n=len(unowned))
        )
    if late:
        facts.append(L("b02.overdue", [ref(g) for g in late[:5]], "open", n=len(late)))
    if repeats:
        facts.append(L("b02.same_root", n=len(repeats)))
    return out(start, end, L("b02.summary", n=len(groups), unowned=len(unowned), overdue=len(late)), facts,
               severity=worst(g["severity"] for g in groups if g["severity"] in ORDER), newest=max(g["last_at"] for g in groups),
               demo=all(g["origin"] == "synthetic" for g in groups), advice=["assign_owner"] if unowned else [])  # fmt: skip


# ---------- B03 Log Normalization & Quality ----------


def read_b03(c, org, start, end) -> dict:
    return {
        "sources": rows(c, "SELECT id, name, enabled, received, dropped, refused, last_seen FROM syslog_sources WHERE org_id = %s ORDER BY name LIMIT 500", (org,)),
        "formats": rows(c, "SELECT format, count(*) AS n FROM syslog_messages WHERE org_id = %s AND received_at >= %s AND received_at < %s GROUP BY format", (org, start, end)),
    }  # fmt: skip


def quiet(sources, end, after=timedelta(hours=1)) -> list[dict]:
    return [
        s
        for s in sources
        if s["enabled"] and (s["last_seen"] is None or end - s["last_seen"] > after)
    ]


def judge_b03(d, start, end) -> dict:
    on = [s for s in d["sources"] if s["enabled"]]
    if not on:
        return out(start, end, L("b03.no_sources"), missing=["syslog_not_configured"], advice=["add_syslog_source"], confidence=0.3, insufficient=True)  # fmt: skip
    ref = lambda s: R("syslog_source", s["id"], s["name"])  # noqa: E731
    silent = quiet(on, end)
    received, dropped, refused = (
        sum(s[k] or 0 for s in on) for k in ("received", "dropped", "refused")
    )
    share = dropped / (received + dropped) if received + dropped else 0.0
    messages = sum(r["n"] for r in d["formats"])
    facts = [L("b03.totals", sources=len(on), received=received, dropped=dropped, refused=refused, percent=round(share * 100, 2))]  # fmt: skip
    if messages:
        facts.append(L("b03.formats", n=messages, formats=", ".join(f"{r['format'] or '?'} {r['n']}" for r in sorted(d["formats"], key=lambda r: -r["n"])[:6])))  # fmt: skip
    if silent:
        facts.append(
            L("b03.silent", [ref(s) for s in silent[:8]], "blind", n=len(silent))
        )
    newest = max((s["last_seen"] for s in on if s["last_seen"]), default=None)
    level = (
        "high"
        if len(silent) == len(on)
        else "medium"
        if silent or share > 0.01
        else "information"
    )
    return out(start, end, L("b03.summary", sources=len(on), silent=len(silent), percent=round(share * 100, 2)), facts, severity=level,
               newest=newest, stale_after=timedelta(hours=1), missing=["syslog_silent"] if silent else [], advice=["check_syslog_sources"] if silent else [])  # fmt: skip


# ---------- B06 NGFW & IPS Analysis ----------


def read_b06(c, org, start, end) -> dict:
    return {
        "kinds": rows(c, f"SELECT category, coalesce(action, '') AS action, count(*) AS n {ATTACKS} GROUP BY 1, 2 ORDER BY n DESC LIMIT 100", (org, start, end)),
        "sources": rows(c, f"SELECT host(src_ip) AS ip, count(*) AS n {ATTACKS} AND src_ip IS NOT NULL GROUP BY 1 ORDER BY n DESC LIMIT 5", (org, start, end)),
        "names": rows(c, f"SELECT name, count(*) AS n {ATTACKS} GROUP BY 1 ORDER BY n DESC LIMIT 5", (org, start, end)),
    }  # fmt: skip


def judge_b06(d, start, end) -> dict:
    total = sum(r["n"] for r in d["kinds"])
    if not total:
        return out(start, end, L("b06.none", total=0), missing=["no_ngfw_events_in_period"], confidence=0.4, insufficient=True)  # fmt: skip
    by = Counter()
    for r in d["kinds"]:
        by[r["category"]] += r["n"]
    passed = sum(r["n"] for r in d["kinds"] if PASSED.search(r["action"]))
    unknown = sum(r["n"] for r in d["kinds"] if not r["action"])
    facts = [
        L(
            "b06.categories",
            n=total,
            categories=", ".join(f"{k} {n}" for k, n in by.most_common(6)),
        )
    ]
    if d["names"]:
        facts.append(
            L(
                "b06.signatures",
                names="; ".join(f"{r['name']} ({r['n']})" for r in d["names"]),
            )
        )
    if d["sources"]:
        facts.append(L("b06.sources", [R("address", r["ip"], f"{r['ip']} ({r['n']})") for r in d["sources"]], n=len(d["sources"])))  # fmt: skip
    # What "accept" means differs between vendors and log types, so this stays a guess until a person reads the rule.
    guesses = (
        [L("b06.not_blocked", n=passed, percent=round(passed / total * 100, 1))]
        if passed
        else []
    )
    return out(start, end, L("b06.summary", total=total, kinds=len(by)), facts, hypotheses=guesses, severity="medium" if passed else "low",
               missing=["action_unknown"] if unknown else [], advice=["review_passed_signatures"] if passed else [], confidence=0.8)  # fmt: skip


# ---------- B14 Threat Intelligence ----------


def read_b14(c, org, start, end) -> dict:
    return {
        "feeds": rows(c, "SELECT feed, fetched_at, entries, error FROM intel_feeds ORDER BY feed", ()),
        # The busiest attacker addresses of the period against the blocklists; the rest are not looked up.
        "hits": rows(c, f"""SELECT host(e.src_ip) AS ip, e.n, min(i.feed) AS feed, count(DISTINCT i.feed) AS feeds
                           FROM (SELECT src_ip, count(*) AS n {ATTACKS} AND src_ip IS NOT NULL GROUP BY src_ip ORDER BY n DESC LIMIT 50) e
                           JOIN intel_indicators i ON e.src_ip <<= i.network GROUP BY e.src_ip, e.n ORDER BY e.n DESC LIMIT 10""", (org, start, end)),
    }  # fmt: skip


def judge_b14(d, start, end) -> dict:
    feeds = d["feeds"]
    if not feeds:
        return out(start, end, L("b14.no_feeds"), missing=["threat_feeds_not_loaded"], advice=["start_intel_worker"], confidence=0.3, insufficient=True)  # fmt: skip
    old = [
        f
        for f in feeds
        if f["fetched_at"] is None or end - f["fetched_at"] > timedelta(hours=48)
    ]
    failed = [f for f in feeds if f["error"]]
    facts = [
        L("b14.feeds", n=len(feeds), entries=sum(f["entries"] or 0 for f in feeds))
    ]
    if old:
        facts.append(
            L("b14.stale", [R("feed", f["feed"]) for f in old], "blind", n=len(old))
        )
    if failed:
        facts.append(
            L(
                "b14.failed",
                [R("feed", f["feed"]) for f in failed],
                "blind",
                n=len(failed),
            )
        )
    if d["hits"]:
        facts.append(L("b14.matches", [R("address", h["ip"], f"{h['ip']} · {h['feed']} · {h['n']}") for h in d["hits"]], n=len(d["hits"])))  # fmt: skip
    newest = max((f["fetched_at"] for f in feeds if f["fetched_at"]), default=None)
    return out(start, end, L("b14.summary", feeds=len(feeds), stale=len(old), matches=len(d["hits"])), facts, severity="medium" if d["hits"] else "low" if old else "information",
               newest=newest, stale_after=timedelta(hours=48), missing=["threat_feeds_stale"] if old else [],
               # A listed address is a reason to look, never a reason to block by itself.
               advice=["review_listed_sources"] if d["hits"] else [], confidence=0.6 if old else 0.85)  # fmt: skip


# ---------- B25 Vulnerability Prioritization ----------


def read_b25(c, org, start, end) -> dict:
    return {
        "open": rows(c, """SELECT v.id, v.seq, v.title, v.severity, v.due_at,
                                  EXISTS (SELECT 1 FROM kev k WHERE k.cve = ANY(v.cve)) AS kev,
                                  (SELECT max(e.score) FROM epss e WHERE e.cve = ANY(v.cve)) AS epss
                           FROM vulnerabilities v WHERE v.org_id = %s AND v.status IN ('open', 'in_progress') ORDER BY v.seq DESC LIMIT 1000""", (org,)),
        "feeds": rows(c, "SELECT feed, fetched_at FROM intel_feeds WHERE feed IN ('kev', 'epss')", ()),
    }  # fmt: skip


def judge_b25(d, start, end) -> dict:
    found = d["open"]
    loaded = {f["feed"]: f["fetched_at"] for f in d["feeds"] if f["fetched_at"]}
    missing = [f"{feed}_not_loaded" for feed in ("kev", "epss") if feed not in loaded]
    if not found:
        return out(start, end, L("b25.empty"), missing=missing, confidence=0.6)
    late = lambda v: bool(v["due_at"] and v["due_at"] < end)  # noqa: E731

    def rank(v):
        return (
            bool(v["kev"]),
            (v["epss"] or 0) >= 0.5,
            ORDER.index(v["severity"]),
            late(v),
            v["epss"] or 0,
        )

    queue = sorted(found, key=rank, reverse=True)
    ref = lambda v: R("vulnerability", v["id"], f"#{v['seq']} {v['title']}")  # noqa: E731
    known, likely, overdue = [v for v in queue if v["kev"]], [v for v in queue if (v["epss"] or 0) >= 0.5], [v for v in queue if late(v)]  # fmt: skip
    facts = [L("b25.queue", [ref(v) for v in queue[:5]], "open", n=len(found))]
    if known:
        facts.append(L("b25.kev", [ref(v) for v in known[:5]], "open", n=len(known)))
    if likely:
        facts.append(L("b25.epss", [ref(v) for v in likely[:5]], n=len(likely)))
    if overdue:
        facts.append(
            L("b25.overdue", [ref(v) for v in overdue[:5]], "open", n=len(overdue))
        )
    level = "critical" if known else worst(v["severity"] for v in found)
    return out(start, end, L("b25.summary", n=len(found), kev=len(known), overdue=len(overdue)), facts, severity=level, missing=missing,
               newest=min(loaded.values()) if loaded else None, stale_after=timedelta(days=3), advice=["fix_kev_first"] if known else [], confidence=0.6 if missing else 0.9)  # fmt: skip


# ---------- B29 SOC Case & Shift Handover ----------


def read_b29(c, org, start, end) -> dict:
    return {
        "open": rows(c, "SELECT id, seq, title, severity, status, assignee_id, created_at, updated_at FROM incidents WHERE org_id = %s AND status NOT IN ('resolved', 'closed') ORDER BY created_at LIMIT 500", (org,)),
        "closed": rows(c, "SELECT count(*) AS n FROM incidents WHERE org_id = %s AND status IN ('resolved', 'closed') AND coalesce(resolved_at, closed_at) >= %s AND coalesce(resolved_at, closed_at) < %s", (org, start, end))[0]["n"],
        "opened": rows(c, "SELECT count(*) AS n FROM incidents WHERE org_id = %s AND created_at >= %s AND created_at < %s", (org, start, end))[0]["n"],
    }  # fmt: skip


def judge_b29(d, start, end) -> dict:
    found = d["open"]
    ref = lambda i: R("incident", i["id"], f"#{i['seq']} {i['title']}")  # noqa: E731
    facts = [L("b29.period", opened=d["opened"], closed=d["closed"])]
    if not found:
        return out(
            start,
            end,
            L("b29.empty", opened=d["opened"], closed=d["closed"]),
            facts,
            confidence=0.8,
        )
    by = Counter(i["status"] for i in found)
    unowned = [i for i in found if not i["assignee_id"]]
    still = [i for i in found if end - i["updated_at"] > timedelta(hours=24)]
    serious = [i for i in found if i["severity"] == "critical"]
    facts.append(
        L(
            "b29.by_status",
            n=len(found),
            statuses=", ".join(f"{k} {n}" for k, n in by.most_common()),
        )
    )
    if serious:
        facts.append(
            L("b29.critical", [ref(i) for i in serious[:5]], "open", n=len(serious))
        )
    if unowned:
        facts.append(
            L("b29.unowned", [ref(i) for i in unowned[:5]], "open", n=len(unowned))
        )
    if still:
        facts.append(
            L("b29.untouched", [ref(i) for i in still[:5]], "open", n=len(still))
        )
    return out(start, end, L("b29.summary", n=len(found), unowned=len(unowned), untouched=len(still)), facts,
               severity=worst(i["severity"] for i in found), newest=max(i["updated_at"] for i in found), advice=["assign_owner"] if unowned else [])  # fmt: skip


# ---------- B30 DDoS & Availability Defense ----------

WEEK = timedelta(days=7)


def read_b30(c, org, start, end) -> dict:
    return {
        "floods": rows(c, "SELECT occurred_at >= %s AS recent, count(*) AS n FROM security_events WHERE org_id = %s AND family = 'attack' AND occurred_at >= %s AND occurred_at < %s AND (category ~* '(dos|flood|anomal)' OR name ~* '(dos|flood)') GROUP BY 1", (start, org, start - WEEK, end)),
        "down": rows(c, """SELECT a.id, a.name FROM assets a JOIN LATERAL (SELECT reachable, observed_at FROM monitoring_samples s WHERE s.org_id = a.org_id AND s.asset_id = a.id ORDER BY observed_at DESC LIMIT 1) s ON true
                           WHERE a.org_id = %s AND NOT s.reachable AND s.observed_at > %s ORDER BY a.name LIMIT 20""", (org, end - timedelta(hours=1))),
    }  # fmt: skip


def judge_b30(d, start, end) -> dict:
    by = {bool(r["recent"]): r["n"] for r in d["floods"]}
    recent, before = by.get(True, 0), by.get(False, 0)
    usual = before * (
        (end - start) / WEEK
    )  # what a period of this length held on average in the week before
    facts = [L("b30.count", n=recent, usual=round(usual, 1))]
    down = [R("asset", a["id"], a["name"]) for a in d["down"]]
    if down:
        facts.append(L("b30.unreachable", down, n=len(down)))
    surge = recent >= 20 and recent > 3 * max(usual, 1)
    guesses = (
        [L("b30.surge", n=recent, times=round(recent / max(usual, 1), 1))]
        if surge
        else []
    )
    if surge and down:
        guesses.append(L("b30.impact", down, n=len(down)))
    missing = ["baseline_too_short"] if end - start > WEEK else []
    return out(start, end, L("b30.summary", n=recent, down=len(down)), facts, hypotheses=guesses, missing=missing,
               severity="high" if surge and down else "medium" if surge else "information", advice=["check_rate_limits"] if surge else [], confidence=0.6 if surge else 0.75)  # fmt: skip


# ---------- S01 Asset Discovery & CMDB ----------


def read_s01(c, org, start, end) -> dict:
    return {"assets": rows(c, "SELECT a.id, a.name, host(a.address) AS address, a.kind, a.simulated, (SELECT max(observed_at) FROM monitoring_samples s WHERE s.org_id = a.org_id AND s.asset_id = a.id) AS seen FROM assets a WHERE a.org_id = %s ORDER BY a.name LIMIT 3000", (org,))}  # fmt: skip


def judge_s01(d, start, end) -> dict:
    assets = d["assets"]
    if not assets:
        return out(start, end, L("s01.empty"), missing=["inventory_empty"], advice=["register_devices"], confidence=0.3, insufficient=True)  # fmt: skip
    ref = lambda a: R("asset", a["id"], f"{a['name']} · {a['address']}")  # noqa: E731
    by = Counter(a["address"] for a in assets)
    twins = [a for a in assets if by[a["address"]] > 1]
    never = [a for a in assets if a["seen"] is None]
    drill = [a for a in assets if a["simulated"]]
    facts = [L("s01.totals", n=len(assets), kinds=", ".join(f"{k} {n}" for k, n in Counter(a["kind"] for a in assets).most_common(6)))]  # fmt: skip
    if twins:
        facts.append(L("s01.duplicates", [ref(a) for a in twins[:6]], n=len(twins)))
    if never:
        facts.append(
            L("s01.never_seen", [ref(a) for a in never[:6]], "blind", n=len(never))
        )
    if drill:
        facts.append(L("s01.simulated", n=len(drill)))
    return out(start, end, L("s01.summary", n=len(assets), duplicates=len(twins), never=len(never)), facts, severity="medium" if never or twins else "information",
               newest=max((a["seen"] for a in assets if a["seen"]), default=None), stale_after=timedelta(hours=1), demo=len(drill) == len(assets),
               missing=["devices_never_observed"] if never else [], advice=["assign_checks"] if never else [])  # fmt: skip


# ---------- S04 VPN & Link Health ----------


def read_s04(c, org, start, end) -> dict:
    return {"events": rows(c, "SELECT id, category, state, name, subject, device, occurred_at FROM security_events WHERE org_id = %s AND family = 'system' AND category IN ('vpn', 'link') AND occurred_at >= %s AND occurred_at < %s ORDER BY occurred_at DESC LIMIT 3000", (org, start, end))}  # fmt: skip


def judge_s04(d, start, end) -> dict:
    events = d["events"]
    if not events:
        # No line about a tunnel is not a healthy tunnel: the live state needs the device's own answer.
        return out(start, end, L("s04.unknown"), missing=["no_vpn_or_link_log", "live_tunnel_state_needs_fortigate_rest"], advice=["check_vpn_logging"], confidence=0.3, insufficient=True)  # fmt: skip
    last: dict[tuple, dict] = {}
    for (
        e
    ) in events:  # newest first, so the first one seen for a subject is its latest word
        last.setdefault((e["device"], e["category"], e["subject"] or e["name"]), e)

    def ref(e):
        return R(
            "event", e["id"], f"{e['device'] or '?'} · {e['subject'] or e['name']}"
        )

    down = [e for e in last.values() if e["state"] == "problem"]
    tunnels, links = (
        [e for e in down if e["category"] == "vpn"],
        [e for e in down if e["category"] == "link"],
    )
    flaps = [key for key, n in Counter((e["device"], e["category"], e["subject"] or e["name"]) for e in events if e["state"] == "problem").items() if n >= 3]  # fmt: skip
    facts = [L("s04.seen", n=len(last), events=len(events))]
    if tunnels:
        facts.append(
            L("s04.tunnels_down", [ref(e) for e in tunnels[:8]], n=len(tunnels))
        )
    if links:
        facts.append(L("s04.links_down", [ref(e) for e in links[:8]], n=len(links)))
    guesses = [L("s04.flapping", n=len(flaps))] if flaps else []
    return out(start, end, L("s04.summary", n=len(last), tunnels=len(tunnels), links=len(links)), facts, hypotheses=guesses, severity="high" if tunnels else "medium" if links else "information",
               newest=events[0]["occurred_at"], missing=["live_tunnel_state_needs_fortigate_rest"],
               # Diagnostics a person runs; Nazar restarts nothing.
               advice=["diagnose_tunnel_read_only"] if down else [], confidence=0.7)  # fmt: skip


# ---------- S11 Data Center Power, S12 Environmental & Cooling ----------


def read_dc(c, org, start, end) -> dict:
    return {
        "alarms": rows(c, "SELECT al.id, al.metric, al.severity, al.value, al.opened_at, al.acknowledged_at, al.origin, e.name FROM dc_alarms al JOIN dc_equipment e ON e.org_id = al.org_id AND e.id = al.equipment_id WHERE al.org_id = %s AND al.cleared_at IS NULL ORDER BY al.opened_at DESC LIMIT 300", (org,)),
        "sources": rows(c, "SELECT count(*) AS n, max(last_ok_at) AS newest, count(*) FILTER (WHERE failures > 0) AS failing FROM dc_sources WHERE org_id = %s AND enabled", (org,))[0],
    }  # fmt: skip


def judge_dc(metrics: set[str], name: str):
    def judge(d, start, end) -> dict:
        sources = d["sources"]
        if not sources["n"]:
            return out(start, end, L(f"{name}.unknown"), missing=["datacenter_not_connected"], advice=["add_datacenter_source"], confidence=0.3, insufficient=True)  # fmt: skip
        alarms = [a for a in d["alarms"] if a["metric"] in metrics]

        def ref(a):
            return R("dc_alarm", a["id"], f"{a['name']} · {a['metric']} = {a['value']}")

        waiting = [a for a in alarms if not a["acknowledged_at"]]
        facts = (
            [L(f"{name}.alarms", [ref(a) for a in alarms[:8]], n=len(alarms))]
            if alarms
            else []
        )
        if waiting:
            facts.append(
                L(
                    "dc.unacknowledged",
                    [ref(a) for a in waiting[:5]],
                    "open",
                    n=len(waiting),
                )
            )
        if sources["failing"]:
            facts.append(
                L(
                    "dc.sources_failing",
                    tag="blind",
                    n=sources["failing"],
                    of=sources["n"],
                )
            )
        level = (
            worst(a["severity"] if a["severity"] in ORDER else "medium" for a in alarms)
            if alarms
            else "information"
        )
        return out(start, end, L(f"{name}.summary", n=len(alarms), waiting=len(waiting)), facts, severity=level, newest=sources["newest"], stale_after=timedelta(minutes=30),
                   demo=bool(alarms) and all(a["origin"] == "synthetic" for a in alarms), missing=["datacenter_sources_failing"] if sources["failing"] else [],
                   # People are told; Nazar controls no UPS, cooling unit or door.
                   advice=["dispatch_on_call"] if waiting else [])  # fmt: skip

    return judge


# ---------- S15 Observability Pipeline Health ----------


def read_s15(c, org, start, end) -> dict:
    return {
        "sources": rows(c, "SELECT id, name, enabled, last_seen FROM syslog_sources WHERE org_id = %s LIMIT 500", (org,)),
        "collectors": rows(c, "SELECT id, name, last_seen_at FROM collector_agents WHERE org_id = %s AND state = 'active' LIMIT 200", (org,)),
        "jobs": rows(c, "SELECT key, count(*) AS n FROM job_runs WHERE org_id = %s AND state = 'failed' AND started_at >= %s GROUP BY key ORDER BY key", (org, start)),
        "stuck": rows(c, "SELECT count(*) AS n FROM alert_errors WHERE org_id = %s AND next_try_at IS NULL", (org,))[0]["n"],
        "dc": rows(c, "SELECT count(*) AS n, count(*) FILTER (WHERE failures > 0) AS failing FROM dc_sources WHERE org_id = %s AND enabled", (org,))[0],
        "receiver": rows(c, "SELECT max(heartbeat_at) AS at FROM syslog_receiver_status", ())[0]["at"],
        "analyzer": rows(c, "SELECT max(heartbeat_at) AS at FROM analyzer_status", ())[0]["at"],
    }  # fmt: skip


def judge_s15(d, start, end) -> dict:
    on = [s for s in d["sources"] if s["enabled"]]
    silent = quiet(on, end)
    lost = [
        k
        for k in d["collectors"]
        if k["last_seen_at"] is None or end - k["last_seen_at"] > timedelta(minutes=15)
    ]
    facts, missing = [], []
    if silent:
        facts.append(L("s15.syslog_silent", [R("syslog_source", s["id"], s["name"]) for s in silent[:8]], "blind", n=len(silent), of=len(on)))  # fmt: skip
        missing.append("syslog_silent")
    if lost:
        facts.append(L("s15.collectors_lost", [R("collector", k["id"], k["name"]) for k in lost[:8]], "blind", n=len(lost), of=len(d["collectors"])))  # fmt: skip
        missing.append("collector_silent")
    for name, key in (("receiver", "syslog_receiver"), ("analyzer", "analyzer")):
        if on and (d[name] is None or end - d[name] > timedelta(minutes=5)):
            facts.append(L(f"s15.{name}_stopped", tag="blind", at=d[name]))
            missing.append(f"{key}_stopped")
    if d["dc"]["failing"]:
        facts.append(
            L("dc.sources_failing", tag="blind", n=d["dc"]["failing"], of=d["dc"]["n"])
        )
        missing.append("datacenter_sources_failing")
    if d["jobs"]:
        facts.append(L("s15.jobs_failed", [R("job", j["key"], f"{j['key']} ({j['n']})") for j in d["jobs"]], n=sum(j["n"] for j in d["jobs"])))  # fmt: skip
    if d["stuck"]:
        facts.append(L("s15.signals_stuck", n=d["stuck"]))
    nothing = not on and not d["collectors"] and not d["dc"]["n"]
    if nothing:
        # Nothing is connected: there is no pipeline whose health could be good.
        return out(start, end, L("s15.nothing_connected"), facts, missing=["no_telemetry_source"], advice=["add_syslog_source"], confidence=0.3, insufficient=True)  # fmt: skip
    level = "high" if (on and len(silent) == len(on)) or "analyzer_stopped" in missing or "syslog_receiver_stopped" in missing else "medium" if missing else "information"  # fmt: skip
    return out(start, end, L("s15.summary", n=len(missing)), facts, severity=level, missing=missing, advice=["check_syslog_sources"] if missing else [],
               newest=max((s["last_seen"] for s in on if s["last_seen"]), default=None))  # fmt: skip


# ---------- R01 Assessment Scope Manager ----------


def read_r01(c, org, start, end) -> dict:
    return {"scopes": rows(c, "SELECT id, title, state, valid_from, valid_to FROM scope_authorizations WHERE org_id = %s ORDER BY valid_to DESC LIMIT 500", (org,))}  # fmt: skip


def judge_r01(d, start, end) -> dict:
    scopes = d["scopes"]
    if not scopes:
        # Without a written permission no assessment may start; that is a state, not a gap in the data.
        return out(
            start,
            end,
            L("r01.none"),
            advice=["no_assessment_without_authorization"],
            confidence=0.9,
        )
    ref = lambda s: R("authorization", s["id"], s["title"])  # noqa: E731
    ok = [s for s in scopes if s["state"] == "approved"]
    live = [s for s in ok if s["valid_from"] <= end < s["valid_to"]]
    soon = [s for s in live if s["valid_to"] - end < timedelta(days=7)]
    over = [s for s in ok if s["valid_to"] <= end]
    draft = [s for s in scopes if s["state"] == "draft"]
    facts = [L("r01.valid", [ref(s) for s in live[:6]], n=len(live))]
    if soon:
        facts.append(L("r01.expiring", [ref(s) for s in soon[:6]], "open", n=len(soon)))
    if over:
        facts.append(L("r01.expired", [ref(s) for s in over[:6]], n=len(over)))
    if draft:
        facts.append(L("r01.drafts", [ref(s) for s in draft[:6]], "open", n=len(draft)))
    return out(start, end, L("r01.summary", valid=len(live), expiring=len(soon), expired=len(over)), facts, severity="medium" if soon else "information",
               advice=["no_assessment_without_authorization"] if not live else ["renew_authorization"] if soon else [])  # fmt: skip


# ---------- R11 Vulnerability Verification & Remediation ----------


def read_r11(c, org, start, end) -> dict:
    return {"all": rows(c, "SELECT id, seq, title, asset_id, status, due_at, last_seen, resolved_at FROM vulnerabilities WHERE org_id = %s ORDER BY seq DESC LIMIT 3000", (org,))}  # fmt: skip


def judge_r11(d, start, end) -> dict:
    found = d["all"]
    if not found:
        return out(start, end, L("r11.empty"), confidence=0.6)
    ref = lambda v: R("vulnerability", v["id"], f"#{v['seq']} {v['title']}")  # noqa: E731
    live = [v for v in found if v["status"] in ("open", "in_progress")]
    same = Counter((v["title"].strip().lower(), v["asset_id"]) for v in live)
    twins = [v for v in live if same[(v["title"].strip().lower(), v["asset_id"])] > 1]
    back = [
        v
        for v in found
        if v["status"] == "fixed"
        and v["resolved_at"]
        and v["last_seen"]
        and v["last_seen"] > v["resolved_at"]
    ]
    late = [v for v in live if v["due_at"] and v["due_at"] < end]
    fixed = [
        v
        for v in found
        if v["status"] == "fixed" and v["resolved_at"] and v["resolved_at"] >= start
    ]
    facts = [L("r11.totals", open=len(live), fixed=len(fixed))]
    if back:
        facts.append(
            L("r11.reappeared", [ref(v) for v in back[:6]], "open", n=len(back))
        )
    if late:
        facts.append(L("r11.overdue", [ref(v) for v in late[:6]], "open", n=len(late)))
    if twins:
        facts.append(L("r11.duplicates", [ref(v) for v in twins[:6]], n=len(twins)))
    if fixed:
        facts.append(L("r11.retest", [ref(v) for v in fixed[:6]], "open", n=len(fixed)))
    return out(start, end, L("r11.summary", open=len(live), reappeared=len(back), overdue=len(late)), facts, severity="high" if back else "medium" if late else "information",
               advice=["retest_after_fix"] if fixed or back else [], confidence=0.85)  # fmt: skip


# ---------- A04 AI Runtime Monitoring ----------


def read_a04(c, org, start, end) -> dict:
    return {"usage": rows(c, "SELECT model, outcome, count(*) AS n, coalesce(sum(coalesce(prompt_tokens, 0) + coalesce(completion_tokens, 0)), 0) AS tokens, percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms) AS p95, max(occurred_at) AS newest FROM ai_usage WHERE org_id = %s AND occurred_at >= %s AND occurred_at < %s GROUP BY 1, 2 ORDER BY n DESC LIMIT 100", (org, start, end))}  # fmt: skip


def judge_a04(d, start, end) -> dict:
    usage = d["usage"]
    total = sum(r["n"] for r in usage)
    if not total:
        return out(
            start,
            end,
            L("a04.none"),
            missing=["no_model_requests_in_period"],
            confidence=0.5,
        )
    failed = sum(r["n"] for r in usage if r["outcome"] == "error")
    slow = max((r["p95"] or 0 for r in usage), default=0)
    by = Counter()
    for r in usage:
        by[r["model"] or "?"] += r["n"]
    facts = [
        L("a04.requests", n=total, failed=failed, percent=round(failed / total * 100, 1)),
        L("a04.models", models=", ".join(f"{k} {n}" for k, n in by.most_common(5)), tokens=int(sum(r["tokens"] for r in usage))),
        L("a04.latency", ms=int(slow)),
    ]  # fmt: skip
    return out(start, end, L("a04.summary", n=total, failed=failed), facts, severity="medium" if failed / total > 0.1 else "information",
               newest=max(r["newest"] for r in usage), advice=["check_model_endpoint"] if failed / total > 0.1 else [])  # fmt: skip


# ---------- A05 AI Prompt Injection Defense, A07 AI Privacy & DLP ----------


def read_ai_events(c, org, start, end) -> dict:
    return {"events": rows(c, "SELECT category, action, status, is_demo, count(*) AS n, max(created_at) AS newest FROM ai_events WHERE org_id = %s AND created_at >= %s AND created_at < %s GROUP BY 1, 2, 3, 4", (org, start, end))}  # fmt: skip


def judge_ai_events(categories: set[str], name: str):
    def judge(d, start, end) -> dict:
        every = [e for e in d["events"] if e["category"] in categories]
        events = [
            e for e in every if not e["is_demo"]
        ] or every  # demo rows are never mixed into real ones
        demo = bool(events) and all(e["is_demo"] for e in events)
        total = sum(e["n"] for e in events)
        if not total:
            # The firewall saw nothing of this kind. Whether every model call passes through it is another question.
            return out(start, end, L(f"{name}.none"), confidence=0.6)
        acts = Counter()
        for e in events:
            acts[e["action"]] += e["n"]
        waiting = sum(e["n"] for e in events if e["status"] == "open")
        through = acts.get("allowed", 0) + acts.get("none", 0)
        facts = [
            L(
                f"{name}.events",
                n=total,
                actions=", ".join(f"{k} {n}" for k, n in acts.most_common()),
            )
        ]
        if waiting:
            facts.append(L("ai.open", tag="open", n=waiting))
        guesses = [L(f"{name}.passed", n=through)] if through else []
        return out(start, end, L(f"{name}.summary", n=total, open=waiting), facts, hypotheses=guesses, severity="high" if through and not demo else "medium",
                   newest=max(e["newest"] for e in events), demo=demo, advice=["review_ai_events"] if waiting else [], confidence=0.8)  # fmt: skip

    return judge


# ---------- G01 Orchestrator & Scheduler ----------


def read_g01(c, org, start, end) -> dict:
    return {
        "states": rows(c, "SELECT state, count(*) AS n FROM cc_tasks WHERE org_id = %s AND created_at >= %s AND created_at < %s GROUP BY state", (org, start, end)),
        "stuck": rows(c, "SELECT id, agent_id, started_at FROM cc_tasks WHERE org_id = %s AND state = 'RUNNING' AND started_at < %s ORDER BY started_at LIMIT 20", (org, end - timedelta(minutes=10))),
        "failing": rows(c, "SELECT agent_id, count(*) AS n FROM cc_tasks WHERE org_id = %s AND state IN ('FAILED', 'TIMED_OUT') AND created_at >= %s GROUP BY agent_id ORDER BY n DESC LIMIT 10", (org, start)),
    }  # fmt: skip


def judge_g01(d, start, end) -> dict:
    by = {r["state"]: r["n"] for r in d["states"]}
    total = sum(by.values())
    facts = [
        L(
            "g01.states",
            n=total,
            states=", ".join(f"{k} {n}" for k, n in sorted(by.items())) or "-",
        )
    ]
    if d["stuck"]:
        facts.append(
            L(
                "g01.stuck",
                [R("task", t["id"], t["agent_id"]) for t in d["stuck"]],
                "open",
                n=len(d["stuck"]),
            )
        )
    if d["failing"]:
        facts.append(L("g01.failing", [R("agent", f["agent_id"], f"{f['agent_id']} ({f['n']})") for f in d["failing"]], n=len(d["failing"])))  # fmt: skip
    return out(start, end, L("g01.summary", n=total, failed=by.get("FAILED", 0) + by.get("TIMED_OUT", 0), stuck=len(d["stuck"])), facts,
               severity="medium" if d["stuck"] or d["failing"] else "information")  # fmt: skip


# ---------- G02 Agent Registry & Health Manager, G03 Connector Lifecycle Engineer ----------


def inventory(c, org, at) -> dict:
    """Every agent's real health for one organization: what G02 reports and what the pages show."""
    control = c.execute("SELECT stopped, mode FROM cc_control WHERE org_id = %s", (org,)).fetchone() or {"stopped": False, "mode": "observer"}  # fmt: skip
    off = {r["agent_id"] for r in rows(c, "SELECT agent_id FROM cc_agent_settings WHERE org_id = %s AND NOT enabled", (org,))}  # fmt: skip
    last = {r["agent_id"]: r for r in rows(c, "SELECT DISTINCT ON (agent_id) agent_id, id, state, finished_at FROM cc_tasks WHERE org_id = %s ORDER BY agent_id, created_at DESC", (org,))}  # fmt: skip
    connectors = agent_connectors.states(c, org, at)
    health = {key: agent_connectors.health(agent, key not in off, control, connectors, last.get(key)) for key, agent in AGENTS.items()}  # fmt: skip
    return {
        "control": control,
        "off": off,
        "last": last,
        "connectors": connectors,
        "health": health,
    }


def read_g02(c, org, start, end) -> dict:
    return {
        "health": {
            key: list(value) for key, value in inventory(c, org, end)["health"].items()
        }
    }


def judge_g02(d, start, end) -> dict:
    health = d["health"]
    by = Counter(state for state, _ in health.values())
    built = [key for key in health if AGENTS[key]["implementation"] != "PLANNED"]
    ref = lambda key: R("agent", key, f"{key} {AGENTS[key]['name']}")  # noqa: E731
    bad = [key for key in built if health[key][0] in ("OFFLINE", "DEGRADED")]
    idle = [key for key in built if health[key][0] == "NOT_CONFIGURED"]
    facts = [L("g02.counts", total=len(health), built=len(built), planned=len(health) - len(built), ready=by.get("READY", 0))]  # fmt: skip
    if bad:
        facts.append(L("g02.unhealthy", [ref(k) for k in bad], "blind", n=len(bad)))
    if idle:
        facts.append(
            L("g02.waiting_for_connector", [ref(k) for k in idle], "blind", n=len(idle))
        )
    return out(start, end, L("g02.summary", ready=by.get("READY", 0), built=len(built), total=len(health)), facts, severity="medium" if bad else "information",
               missing=["agents_without_data"] if idle else [], advice=["connect_sources"] if idle else [])  # fmt: skip


def read_g03(c, org, start, end) -> dict:
    return {"connectors": agent_connectors.states(c, org, end)}


def judge_g03(d, start, end) -> dict:
    found = d["connectors"]
    built = {k: v for k, v in found.items() if CONNECTORS[k][3] == "built"}
    ref = lambda k: R("connector", k, CONNECTORS[k][0])  # noqa: E731
    live = [k for k, v in built.items() if v["status"] == "CONNECTED"]
    weak = [
        k
        for k, v in built.items()
        if v["status"] in ("DEGRADED", "OFFLINE", "AUTH_FAILED")
    ]
    facts = [
        L(
            "g03.counts",
            connected=len(live),
            built=len(built),
            planned=len(found) - len(built),
        )
    ]
    if live:
        facts.append(L("g03.connected", [ref(k) for k in live], n=len(live)))
    if weak:
        facts.append(L("g03.weak", [ref(k) for k in weak], "blind", n=len(weak)))
    return out(start, end, L("g03.summary", connected=len(live), weak=len(weak), built=len(built)), facts, severity="medium" if weak else "information",
               missing=["connector_silent"] if weak else [] if live else ["no_telemetry_source"], insufficient=not live and not weak,
               advice=["connect_sources"] if not live else [], confidence=0.9 if live else 0.4)  # fmt: skip


# ---------- G04 Policy & Access Guardian, G08 Approval & Change Coordinator ----------


def read_plans(c, org, start, end) -> dict:
    return {"plans": rows(c, "SELECT id, action, target, state, verdict ->> 'code' AS code, expires_at, requested_at FROM cc_plans WHERE org_id = %s AND requested_at >= %s ORDER BY requested_at DESC LIMIT 500", (org, start))}  # fmt: skip


def judge_g04(d, start, end) -> dict:
    plans = d["plans"]
    refused = [p for p in plans if p["state"] == "DENIED"]
    why = Counter(p["code"] for p in refused)
    facts = [L("g04.counts", n=len(plans), denied=len(refused))]
    if refused:
        facts.append(L("g04.reasons", [R("plan", p["id"], f"{p['action']} → {p['target']}") for p in refused[:6]], reasons=", ".join(f"{k} {n}" for k, n in why.most_common())))  # fmt: skip
    # Whatever was approved, nothing was carried out: there is no executor. This is said in every answer on purpose.
    facts.append(L("g04.nothing_executed"))
    return out(
        start,
        end,
        L("g04.summary", n=len(plans), denied=len(refused)),
        facts,
        confidence=1.0,
    )


def judge_g08(d, start, end) -> dict:
    plans = d["plans"]
    ref = lambda p: R("plan", p["id"], f"{p['action']} → {p['target']}")  # noqa: E731
    waiting = [
        p for p in plans if p["state"] == "WAITING_APPROVAL" and p["expires_at"] > end
    ]
    lapsed = [
        p
        for p in plans
        if p["state"] == "EXPIRED"
        or (p["state"] == "WAITING_APPROVAL" and p["expires_at"] <= end)
    ]
    done = Counter(p["state"] for p in plans if p["state"] in ("APPROVED", "REJECTED"))
    facts = [
        L(
            "g08.decided",
            approved=done.get("APPROVED", 0),
            rejected=done.get("REJECTED", 0),
        )
    ]
    if waiting:
        facts.append(
            L("g08.waiting", [ref(p) for p in waiting[:8]], "open", n=len(waiting))
        )
    if lapsed:
        facts.append(L("g08.expired", [ref(p) for p in lapsed[:8]], n=len(lapsed)))
    return out(start, end, L("g08.summary", waiting=len(waiting), expired=len(lapsed)), facts, severity="medium" if waiting else "information", confidence=1.0)  # fmt: skip


# ---------- G05 Evidence & Audit Custodian ----------


def chain(c, org) -> tuple[dict, datetime | None]:
    """The whole audit chain, read a page at a time: (verdict, time of the newest entry)."""
    previous, checked, last, newest = agent_policy.GENESIS, 0, 0, None
    while True:
        page = rows(c, "SELECT seq, at, at_text, actor, action, detail, prev, hash FROM cc_audit WHERE org_id = %s AND seq > %s ORDER BY seq LIMIT 5000", (org, last))  # fmt: skip
        if not page:
            return {"ok": True, "checked": checked, "broken_at": None}, newest
        if page[0]["seq"] != last + 1:
            return {
                "ok": False,
                "checked": checked,
                "broken_at": page[0]["seq"],
            }, newest
        verdict = agent_policy.verify(page, previous)
        if not verdict["ok"]:
            return {**verdict, "checked": checked + verdict["checked"]}, newest
        checked, previous, last, newest = checked + len(page), page[-1]["hash"], page[-1]["seq"], page[-1]["at"]  # fmt: skip


def read_g05(c, org, start, end) -> dict:
    verdict, newest = chain(c, org)
    return {"verdict": verdict, "newest": newest}


def judge_g05(d, start, end) -> dict:
    entries = d.get("entries") or []
    verdict = d.get("verdict") or agent_policy.verify(entries)
    if not verdict["ok"]:
        return out(start, end, L("g05.broken", seq=verdict["broken_at"]), [L("g05.checked", n=verdict["checked"])], severity="critical", confidence=1.0, advice=["investigate_audit_chain"])  # fmt: skip
    # The chain is whole as far as this database says. Proof against the database's own owner needs a copy kept outside.
    return out(start, end, L("g05.whole", n=verdict["checked"]), [L("g05.checked", n=verdict["checked"])], missing=["no_outside_anchor"],
               newest=d.get("newest") or (entries[-1]["at"] if entries else None), confidence=0.9)  # fmt: skip


# ---------- G06 QA / Independent Reviewer ----------


def read_g06(c, org, start, end) -> dict:
    return {"outputs": rows(c, "SELECT DISTINCT ON (agent_id) agent_id, id, window_hours, output FROM cc_tasks WHERE org_id = %s AND state = 'SUCCEEDED' AND finished_at >= %s AND agent_id <> 'G06' ORDER BY agent_id, finished_at DESC", (org, start))}  # fmt: skip


def judge_g06(d, start, end) -> dict:
    """Checks the outputs themselves, by other rules than the ones that wrote them."""
    outputs = {o["agent_id"]: o for o in d["outputs"] if o["output"]}
    if not outputs:
        return out(start, end, L("g06.nothing"), missing=["no_agent_output_in_period"], confidence=0.4, insufficient=True)  # fmt: skip
    ref = lambda key: R("task", outputs[key]["id"], f"{key} {AGENTS[key]['name']}")  # noqa: E731
    bare, old, thin = [], [], []
    for key, o in outputs.items():
        body = o["output"]
        serious = body["severity"] in ("high", "critical")
        if (
            serious
            and body["facts"]
            and not any(line["refs"] for line in body["facts"])
        ):
            bare.append(key)  # a serious claim nobody can follow back to a record
        if body["freshness"]["stale"]:
            old.append(key)
        if body["status"] == "evidence_insufficient":
            thin.append(key)
    clashes = []
    watch, wall = outputs.get("B01"), outputs.get("B06")
    if watch and wall and watch["window_hours"] == wall["window_hours"]:
        seen, counted = watch["output"]["summary"]["params"].get("total", 0), wall["output"]["summary"]["params"].get("total", 0)  # fmt: skip
        if (seen == 0) != (counted == 0):
            clashes.append(
                L(
                    "g06.contradiction",
                    [ref("B01"), ref("B06")],
                    a="B01",
                    b="B06",
                    x=seen,
                    y=counted,
                )
            )
    pipe = outputs.get("S15")
    if watch and pipe and watch["output"]["status"] == "ok" and not watch["output"]["freshness"]["stale"] and "analyzer_stopped" in pipe["output"]["missing_data"]:  # fmt: skip
        clashes.append(
            L("g06.contradiction_feed", [ref("B01"), ref("S15")], a="B01", b="S15")
        )
    facts = [L("g06.reviewed", n=len(outputs))]
    if bare:
        facts.append(L("g06.no_evidence", [ref(k) for k in bare], n=len(bare)))
    if old:
        facts.append(L("g06.stale", [ref(k) for k in old], "blind", n=len(old)))
    if thin:
        facts.append(
            L("g06.insufficient", [ref(k) for k in thin], "blind", n=len(thin))
        )
    facts += clashes
    bad = bool(bare or clashes)
    return out(start, end, L("g06.summary", n=len(outputs), problems=len(bare) + len(clashes), weak=len(old) + len(thin)), facts,
               severity="high" if bad else "low" if old or thin else "information", advice=["rerun_and_compare"] if bad else [], confidence=0.9)  # fmt: skip


# ---------- G11 AI SOC Director ----------

# The agents a briefing is made of, in the order a head reads them.
BRIEFING = (
    "B01",
    "B06",
    "B30",
    "B02",
    "B29",
    "B25",
    "R11",
    "S04",
    "S11",
    "S12",
    "S15",
    "A05",
    "A07",
    "G03",
    "G08",
)


def read_g11(c, org, start, end) -> dict:
    """Every part is judged now, from the records: the Director never repeats an old answer as a new one."""
    parts = {}
    for key in BRIEFING:
        read, judge = HANDLERS[key]
        parts[key] = judge(read(c, org, start, end), start, end)
    return {"parts": parts}


def judge_g11(d, start, end) -> dict:
    parts = d["parts"]
    serious = [
        key
        for key, o in parts.items()
        if o["status"] == "ok" and o["severity"] in ("high", "critical")
    ]
    unknown = [
        key for key, o in parts.items() if o["status"] == "evidence_insufficient"
    ]
    ref = lambda key: R("agent", key, f"{key} {AGENTS[key]['name']}")  # noqa: E731
    facts = [L("g11.parts", n=len(parts))]
    if serious:
        facts.append(L("g11.serious", [ref(k) for k in serious], n=len(serious)))
    if unknown:
        facts.append(
            L("g11.unknown", [ref(k) for k in unknown], "blind", n=len(unknown))
        )
    return out(start, end, L("g11.summary", serious=len(serious), unknown=len(unknown), n=len(parts)), facts,
               severity=worst(parts[k]["severity"] for k in serious), missing=sorted({m for o in parts.values() for m in o["missing_data"]}),
               confidence=round(min(o["confidence"] for o in parts.values()), 2), insufficient=len(unknown) == len(parts))  # fmt: skip


# agent id -> (read, judge). An agent without an entry here is PLANNED and never runs.
HANDLERS = {
    "B01": (read_b01, judge_b01), "B02": (read_b02, judge_b02), "B03": (read_b03, judge_b03), "B06": (read_b06, judge_b06),
    "B14": (read_b14, judge_b14), "B25": (read_b25, judge_b25), "B29": (read_b29, judge_b29), "B30": (read_b30, judge_b30),
    "S01": (read_s01, judge_s01), "S04": (read_s04, judge_s04), "S11": (read_dc, judge_dc(POWER, "s11")), "S12": (read_dc, judge_dc(ENVIRONMENT, "s12")),
    "S15": (read_s15, judge_s15), "R01": (read_r01, judge_r01), "R11": (read_r11, judge_r11), "A04": (read_a04, judge_a04),
    "A05": (read_ai_events, judge_ai_events({"prompt_injection", "jailbreak", "system_prompt_leak"}, "a05")),
    "A07": (read_ai_events, judge_ai_events({"secret_leak", "personal_data"}, "a07")),
    "G01": (read_g01, judge_g01), "G02": (read_g02, judge_g02), "G03": (read_g03, judge_g03), "G04": (read_plans, judge_g04),
    "G05": (read_g05, judge_g05), "G06": (read_g06, judge_g06), "G08": (read_plans, judge_g08), "G11": (read_g11, judge_g11),
}  # fmt: skip

# Agents C01-C12 live in their own module; it uses the helpers above, so it is taken in last.
from . import grc_agents  # noqa: E402

HANDLERS.update(grc_agents.HANDLERS)
BRIEFING = (*BRIEFING, *grc_agents.BRIEFING)

# The second batch of handlers, by direction; each module uses the helpers above, so they are taken in last too.
from . import agent_handlers_ai, agent_handlers_blue, agent_handlers_ops  # noqa: E402

for _more in (agent_handlers_blue, agent_handlers_ops, agent_handlers_ai):
    assert not set(_more.HANDLERS) & set(HANDLERS), "an agent has two handlers"
    HANDLERS.update(_more.HANDLERS)
