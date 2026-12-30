"""The real state of every connector the agents stand on, read from records Nazar already keeps.

Nothing here connects anywhere. A connector is CONNECTED only when a stored record proves that data arrived recently;
"configured" is not "connected", and a source that fell silent is DEGRADED or OFFLINE, never healthy. A connector whose
adapter is not built is UNSUPPORTED whatever anyone configured.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from .agent_registry import CONNECTORS

# key -> (fresh, dead): newer than `fresh` is CONNECTED, older than `dead` is OFFLINE, in between DEGRADED.
WINDOWS = {
    "syslog": (timedelta(minutes=30), timedelta(hours=24)),
    "firewall_events": (timedelta(hours=1), timedelta(hours=24)),
    "monitoring": (timedelta(minutes=30), timedelta(hours=6)),
    "collector_agent": (timedelta(minutes=15), timedelta(hours=6)),
    "datacenter": (timedelta(minutes=30), timedelta(hours=6)),
    "threat_feeds": (timedelta(hours=48), timedelta(days=14)),
    "ai_gateway": (timedelta(hours=24), timedelta(days=30)),
    "ai_firewall": (timedelta(days=3650), timedelta(days=3650)),
    "plugin": (timedelta(hours=2), timedelta(hours=48)),
    "control_assessment": (timedelta(hours=3), timedelta(hours=48)),
}


def classify(configured: int, newest: datetime | None, at: datetime, fresh: timedelta, dead: timedelta, failing: int = 0) -> tuple[str, str]:  # fmt: skip
    """(status, code of the reason). Pure, so every branch is tested."""
    if not configured:
        return "NOT_CONFIGURED", "not_configured"
    if newest is None:
        return "OFFLINE", "never_seen"
    age = at - newest
    if age > dead:
        return "OFFLINE", "silent"
    if age > fresh:
        return "DEGRADED", "stale"
    if failing:
        return "DEGRADED", "some_failing"
    return "CONNECTED", "ok"


def _one(c, sql: str, args: tuple) -> dict:
    return c.execute(sql, args).fetchone() or {}


def states(c, org_id, at: datetime) -> dict[str, dict]:
    """key -> {"status", "code", "last_seen", "instances"} for every connector of the catalogue."""
    seen: dict[str, tuple[int, datetime | None, int]] = {}
    row = _one(c, "SELECT count(*) FILTER (WHERE enabled) AS n, max(last_seen) FILTER (WHERE enabled) AS newest FROM syslog_sources WHERE org_id = %s", (org_id,))  # fmt: skip
    seen["syslog"] = (row.get("n") or 0, row.get("newest"), 0)
    # A week is enough to tell "arrives" from "fell silent", and keeps the question cheap on a large table.
    row = _one(c, "SELECT coalesce(received_at, occurred_at) AS newest FROM security_events WHERE org_id = %s AND occurred_at > %s ORDER BY occurred_at DESC LIMIT 1", (org_id, at - timedelta(days=7)))  # fmt: skip
    # Events also arrive without syslog (a connector, an import): one that came this week means the stream is set up.
    seen["firewall_events"] = (
        seen["syslog"][0] or (1 if row.get("newest") else 0),
        row.get("newest"),
        0,
    )
    row = _one(c, "SELECT (SELECT count(*) FROM assets WHERE org_id = %s) AS n, (SELECT max(observed_at) FROM monitoring_samples WHERE org_id = %s AND observed_at > %s) AS newest", (org_id, org_id, at - timedelta(days=7)))  # fmt: skip
    seen["monitoring"] = (row.get("n") or 0, row.get("newest"), 0)
    row = _one(c, "SELECT count(*) AS n, max(last_seen_at) AS newest FROM collector_agents WHERE org_id = %s AND state = 'active'", (org_id,))  # fmt: skip
    seen["collector_agent"] = (row.get("n") or 0, row.get("newest"), 0)
    row = _one(c, "SELECT count(*) AS n, max(last_ok_at) AS newest, count(*) FILTER (WHERE failures > 0) AS failing FROM dc_sources WHERE org_id = %s AND enabled", (org_id,))  # fmt: skip
    seen["datacenter"] = (row.get("n") or 0, row.get("newest"), row.get("failing") or 0)
    row = _one(c, "SELECT count(*) AS n, max(fetched_at) AS newest, count(*) FILTER (WHERE error IS NOT NULL) AS failing FROM intel_feeds", ())  # fmt: skip
    seen["threat_feeds"] = (
        row.get("n") or 0,
        row.get("newest"),
        row.get("failing") or 0,
    )
    row = _one(c, "SELECT (SELECT count(*) FROM ai_settings WHERE org_id = %s AND chat_model IS NOT NULL) AS n, (SELECT max(occurred_at) FROM ai_usage WHERE org_id = %s AND outcome <> 'error') AS newest", (org_id, org_id))  # fmt: skip
    seen["ai_gateway"] = (row.get("n") or 0, row.get("newest"), 0)
    row = _one(c, "SELECT count(*) AS n FROM ai_firewall_policy WHERE org_id = %s", (org_id,))  # fmt: skip
    # The firewall is code in front of every model call: once it has a policy it is there, with or without events.
    seen["ai_firewall"] = (row.get("n") or 0, at if row.get("n") else None, 0)
    # The assessment engine is "set up" once a profile in force is assigned, and "arrives" while its passes keep ending.
    row = _one(c, """SELECT (SELECT count(*) FROM grc_assignments a JOIN grc_profiles p ON p.org_id = a.org_id AND p.id = a.profile_id WHERE a.org_id = %s AND a.active AND p.state = 'active') AS n,
                            (SELECT max(finished_at) FROM grc_runs WHERE org_id = %s) AS newest""", (org_id, org_id))  # fmt: skip
    seen["control_assessment"] = (row.get("n") or 0, row.get("newest"), 0)
    plugins = {r["plugin_id"]: r for r in c.execute("SELECT plugin_id, count(*) AS n, max(last_ok_at) AS newest, count(*) FILTER (WHERE failures > 0) AS failing FROM connectors WHERE org_id = %s AND enabled GROUP BY plugin_id", (org_id,))}  # fmt: skip
    sources = _one(c, "SELECT count(*) AS n, max(last_ok_at) AS newest, count(*) FILTER (WHERE status <> 'connected') AS failing FROM data_sources WHERE org_id = %s AND enabled", (org_id,))  # fmt: skip
    telegram = _one(c, "SELECT count(*) AS n FROM telegram_links t JOIN memberships m ON m.account_id = t.account_id WHERE m.org_id = %s AND t.notify", (org_id,))  # fmt: skip
    mail = _one(c, "SELECT count(*) AS n, max(last_sent_at) AS newest, count(*) FILTER (WHERE last_error IS NOT NULL) AS failing FROM mail_settings WHERE org_id = %s AND enabled", (org_id,))  # fmt: skip

    out: dict[str, dict] = {}
    for key, (_, _, _, adapter, _, _) in CONNECTORS.items():
        if adapter != "built":
            out[key] = {"status": "UNSUPPORTED", "code": "adapter_not_built", "last_seen": None, "instances": 0}  # fmt: skip
            continue
        if key.startswith("plugin:"):
            row = plugins.get("nazar." + key.removeprefix("plugin:"), {})
            n, newest, failing = (
                row.get("n") or 0,
                row.get("newest"),
                row.get("failing") or 0,
            )
            status, code = classify(n, newest, at, *WINDOWS["plugin"], failing)
        elif key == "data_sources":
            n, newest, failing = (
                sources.get("n") or 0,
                sources.get("newest"),
                sources.get("failing") or 0,
            )
            # Its status is the last real connection test of the Data Source Manager, not a guess from age.
            status, code = ("NOT_CONFIGURED", "not_configured") if not n else ("DEGRADED", "some_failing") if failing else ("CONNECTED", "ok")  # fmt: skip
        elif key in ("telegram", "mail"):
            row = telegram if key == "telegram" else mail
            n, newest, failing = (
                row.get("n") or 0,
                row.get("newest"),
                row.get("failing") or 0,
            )
            # Opt-in channels: switched on is all that can be said until a letter fails.
            status, code = ("NOT_CONFIGURED", "not_configured") if not n else ("DEGRADED", "some_failing") if failing else ("CONNECTED", "ok")  # fmt: skip
        else:
            n, newest, failing = seen[key]
            status, code = classify(n, newest, at, *WINDOWS[key], failing)
        out[key] = {"status": status, "code": code, "last_seen": newest if key != "ai_firewall" else None, "instances": n}  # fmt: skip
    return out


def health(agent: dict, enabled: bool, control: dict, connectors: dict[str, dict], last: dict | None) -> tuple[str, str]:  # fmt: skip
    """(health, code of the reason) of one agent. READY needs a built handler and data that really arrives."""
    if agent["implementation"] == "PLANNED":
        return "NOT_CONFIGURED", "handler_not_built"
    if not enabled:
        return "DISABLED", "disabled"
    if control.get("stopped"):
        return "DISABLED", "stopped"
    found = [
        connectors[key]["status"] for key in agent["connectors"] if key in connectors
    ]
    if found:
        if not any(s in ("CONNECTED", "DEGRADED", "OFFLINE") for s in found):
            return "NOT_CONFIGURED", "connector_missing"
        if not any(s in ("CONNECTED", "DEGRADED") for s in found):
            return "OFFLINE", "connector_silent"
    if last and last["state"] in ("FAILED", "TIMED_OUT"):
        return "DEGRADED", "last_run_failed"
    if found and "CONNECTED" not in found:
        return "DEGRADED", "connector_stale"
    return "READY", "ok"
