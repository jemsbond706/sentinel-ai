"""The data sets a person can search, chart and put on a dashboard, and the engine that reads them.

A data set is a fixed FROM clause plus a catalog of typed fields. Every read adds, in this order: the
organization, the person's branch scope, the time window, then the NQL filter. Nothing here writes.
"""

from __future__ import annotations

import time as clock
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from zoneinfo import ZoneInfo

import psycopg
from fastapi import HTTPException
from psycopg.errors import QueryCanceled
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from . import nql
from .inventory import Membership
from .nql import Field as F
from .storage import connect_postgres

SEVERITIES = ("critical", "high", "medium", "low", "information")
TIMEOUT_MS = 5000
MAX_RANGE = timedelta(days=400)

# The person's assets, as a sub-select; only used when the person is limited to some branches.
MY_ASSETS = "SELECT {c} FROM assets x WHERE x.org_id = %(o)s AND x.unit_id = ANY(%(units)s::uuid[])"


# Demonstration devices are never added to real ones. An organization that has nothing else sees them, marked as DEMO.
REAL = "(a.simulated IS NOT TRUE OR NOT EXISTS (SELECT 1 FROM assets z WHERE z.org_id = %(o)s AND NOT z.simulated))"


@dataclass(frozen=True)
class Dataset:
    key: str
    module: str  # permission module needed to read it
    source: str
    org: str
    time: str | None
    id: str
    scope: str
    fields: dict[str, F]
    text: list[str]
    columns: list[str]
    sort: str
    aliases: dict[str, str] = field(default_factory=dict)


def _fields(*items: F) -> dict[str, F]:
    return {f.name: f for f in items}


SEV_SYSLOG = """CASE WHEN m.severity <= 2 THEN 'critical' WHEN m.severity = 3 THEN 'high'
    WHEN m.severity = 4 THEN 'medium' WHEN m.severity = 5 THEN 'low' ELSE 'information' END"""
LATEST = """LEFT JOIN LATERAL (SELECT reachable, latency_ms, observed_at FROM monitoring_samples
    WHERE org_id = a.org_id AND asset_id = a.id ORDER BY observed_at DESC LIMIT 1) l ON true"""
UNIT = "LEFT JOIN org_units u ON u.org_id = a.org_id AND u.id = a.unit_id"

DATASETS: dict[str, Dataset] = {
    d.key: d
    for d in (
        Dataset(
            "events",
            "siem",
            "security_events e LEFT JOIN syslog_sources s ON s.org_id = e.org_id AND s.id = e.source_id",
            "e.org_id",
            "e.occurred_at",
            "e.id",
            f"""(lower(e.device) IN ({MY_ASSETS.format(c="lower(x.name)")})
                 OR e.dst_ip IN ({MY_ASSETS.format(c="x.address")})
                 OR e.src_ip IN ({MY_ASSETS.format(c="x.address")}))""",
            _fields(
                F("time", "date", "e.occurred_at", group=False),
                F("severity", "keyword", "e.severity", SEVERITIES),
                F("event.family", "keyword", "e.family", ("attack", "system")),
                F("event.category", "keyword", "e.category"),
                F("event.name", "keyword", "e.name"),
                F("event.action", "keyword", "e.action"),
                F(
                    "event.state",
                    "keyword",
                    "e.state",
                    ("problem", "recovered", "info"),
                ),
                F("device.name", "keyword", "e.device"),
                F("vendor", "keyword", "e.vendor"),
                F("source.ip", "ip", "e.src_ip"),
                F("source.port", "number", "e.src_port"),
                F("source.country", "keyword", "e.src_country"),
                F("destination.ip", "ip", "e.dst_ip"),
                F("destination.port", "number", "e.dst_port"),
                F("event.subject", "keyword", "e.subject"),
                F("event.repeats", "number", "e.repeats"),
                # Repeats of the same thing by the same source on the same device are one alert, not many.
                F(
                    "alert.key",
                    "keyword",
                    "concat_ws('|', e.name, host(e.src_ip), e.device)",
                ),
                F("log.source", "keyword", "s.name"),
                F("message", "text", "e.message", group=False),
            ),
            [
                "e.name",
                "e.message",
                "e.device",
                "e.subject",
                "host(e.src_ip)",
                "host(e.dst_ip)",
            ],
            [
                "time",
                "severity",
                "event.name",
                "source.ip",
                "source.country",
                "destination.ip",
                "event.action",
                "device.name",
            ],
            "time",
        ),
        Dataset(
            "logs",
            "logs",
            "syslog_messages m LEFT JOIN syslog_sources s ON s.org_id = m.org_id AND s.id = m.source_id",
            "m.org_id",
            "m.received_at",
            "m.id",
            f"""(m.sender IN ({MY_ASSETS.format(c="x.address")})
                 OR lower(m.hostname) IN ({MY_ASSETS.format(c="lower(x.name)")}))""",
            _fields(
                F("time", "date", "m.received_at", group=False),
                F("severity", "keyword", SEV_SYSLOG, SEVERITIES),
                F("device.name", "keyword", "m.hostname"),
                F("log.app", "keyword", "m.app"),
                F("log.sender", "ip", "m.sender"),
                F("log.source", "keyword", "s.name"),
                F("log.transport", "keyword", "m.transport", ("udp", "tcp")),
                F("log.format", "keyword", "m.format", ("rfc5424", "rfc3164", "raw")),
                F("log.level", "number", "m.severity"),
                F("message", "text", "m.message", group=False),
            ),
            ["m.message", "m.hostname", "m.app", "host(m.sender)"],
            ["time", "severity", "device.name", "log.app", "message"],
            "time",
        ),
        Dataset(
            "assets",
            "assets",
            f"assets a {LATEST} {UNIT}",
            "a.org_id",
            None,
            "a.id",
            "a.unit_id = ANY(%(units)s::uuid[])",
            _fields(
                F("device.name", "keyword", "a.name"),
                F("device.ip", "ip", "a.address"),
                F(
                    "device.kind",
                    "keyword",
                    "a.kind",
                    ("server", "router", "switch", "firewall", "vm", "other"),
                ),
                F(
                    "status",
                    "keyword",
                    "CASE WHEN l.reachable THEN 'online' WHEN NOT l.reachable THEN 'offline' ELSE 'unknown' END",
                    ("online", "offline", "unknown"),
                ),
                F("network.latency", "number", "l.latency_ms"),
                F("device.last_seen", "date", "l.observed_at", group=False),
                F("location", "keyword", "u.name"),
                F("device.simulated", "bool", "a.simulated"),
            ),
            ["a.name", "host(a.address)", "u.name"],
            [
                "device.name",
                "device.ip",
                "device.kind",
                "status",
                "network.latency",
                "location",
                "device.last_seen",
            ],
            "device.name",
        ),
        Dataset(
            "availability",
            "monitoring",
            f"monitoring_samples p JOIN assets a ON a.org_id = p.org_id AND a.id = p.asset_id {UNIT}",
            "p.org_id",
            "p.observed_at",
            "p.asset_id",
            "a.unit_id = ANY(%(units)s::uuid[])",
            _fields(
                F("time", "date", "p.observed_at", group=False),
                F("device.name", "keyword", "a.name"),
                F("device.ip", "ip", "a.address"),
                F("device.kind", "keyword", "a.kind"),
                F("site", "keyword", "coalesce(u.name, a.name)"),
                F("location", "keyword", "u.name"),
                F("network.latency", "number", "p.latency_ms"),
                F("device.up", "bool", "p.reachable"),
                F(
                    "status",
                    "keyword",
                    "CASE WHEN p.reachable THEN 'online' ELSE 'offline' END",
                    ("online", "offline"),
                ),
            ),
            ["a.name", "host(a.address)"],
            ["time", "device.name", "device.ip", "status", "network.latency"],
            "time",
        ),
        Dataset(
            "alerts",
            "monitoring",
            f"monitoring_alerts n LEFT JOIN assets a ON a.org_id = n.org_id AND a.id = n.asset_id {UNIT}",
            "n.org_id",
            "n.opened_at",
            "n.id",
            "a.unit_id = ANY(%(units)s::uuid[])",
            _fields(
                F("time", "date", "n.opened_at", group=False),
                F("device.name", "keyword", "n.device_name"),
                # How much depends on the device stands in for a severity the outage record does not have.
                F(
                    "severity",
                    "keyword",
                    "CASE WHEN a.kind IN ('firewall', 'router', 'switch') THEN 'critical' WHEN a.kind = 'server' THEN 'high' ELSE 'medium' END",
                    SEVERITIES[:3],
                ),
                F("alert.event", "keyword", "'unreachable'::text", ("unreachable",)),
                F("device.ip", "ip", "a.address"),
                F(
                    "status",
                    "keyword",
                    "CASE WHEN n.resolved_at IS NOT NULL THEN 'resolved' WHEN n.acknowledged_at IS NOT NULL THEN 'acknowledged' ELSE 'open' END",
                    ("open", "acknowledged", "resolved"),
                ),
                F(
                    "alert.minutes",
                    "number",
                    "round(extract(epoch FROM coalesce(n.resolved_at, now()) - n.opened_at) / 60)",
                    group=False,
                ),
                F("location", "keyword", "u.name"),
            ),
            ["n.device_name"],
            ["time", "device.name", "device.ip", "status", "alert.minutes"],
            "time",
        ),
        Dataset(
            "incidents",
            "incidents",
            f"""incidents i LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id {UNIT}
                LEFT JOIN local_accounts w ON w.id = i.assignee_id""",
            "i.org_id",
            "i.created_at",
            "i.id",
            "a.unit_id = ANY(%(units)s::uuid[])",
            _fields(
                F("time", "date", "i.created_at", group=False),
                F(
                    "incident.id",
                    "keyword",
                    "'INC-' || lpad(i.seq::text, 4, '0')",
                    group=False,
                ),
                F("incident.title", "text", "i.title", group=False),
                F("severity", "keyword", "i.severity", SEVERITIES[:4]),
                F(
                    "status",
                    "keyword",
                    "i.status",
                    ("open", "investigating", "contained", "resolved", "closed"),
                ),
                F(
                    "incident.active",
                    "bool",
                    "(i.status IN ('open', 'investigating', 'contained'))",
                ),
                F("incident.assignee", "keyword", "w.username"),
                F(
                    "incident.hours_to_resolve",
                    "number",
                    "round(extract(epoch FROM i.resolved_at - i.created_at) / 3600.0, 1)",
                    group=False,
                ),
                F("device.name", "keyword", "a.name"),
                F("device.ip", "ip", "a.address"),
                F("location", "keyword", "u.name"),
            ),
            [
                "i.title",
                "i.description",
                "a.name",
                "'INC-' || lpad(i.seq::text, 4, '0')",
            ],
            [
                "time",
                "incident.id",
                "incident.title",
                "severity",
                "status",
                "device.name",
                "incident.assignee",
            ],
            "time",
        ),
        Dataset(
            "vulnerabilities",
            "vulnerabilities",
            f"vulnerabilities v LEFT JOIN assets a ON a.org_id = v.org_id AND a.id = v.asset_id {UNIT} LEFT JOIN local_accounts w ON w.id = v.assignee_id",
            "v.org_id",
            "v.first_seen",
            "v.id",
            "a.unit_id = ANY(%(units)s::uuid[])",
            _fields(
                F("time", "date", "v.first_seen", group=False),
                F("finding.title", "text", "v.title", group=False),
                F("severity", "keyword", "v.severity", SEVERITIES[:4]),
                F(
                    "status",
                    "keyword",
                    "v.status",
                    ("open", "in_progress", "accepted", "fixed", "false_positive"),
                ),
                F("finding.active", "bool", "(v.status IN ('open', 'in_progress'))"),
                F(
                    "finding.overdue",
                    "bool",
                    "(v.status IN ('open', 'in_progress') AND v.due_at < now())",
                ),
                F(
                    "finding.closed",
                    "bool",
                    "(v.status IN ('fixed', 'false_positive'))",
                ),
                F("finding.assignee", "keyword", "w.username"),
                F("device.kind", "keyword", "a.kind"),
                F("finding.cve", "keyword", "v.cve[1]"),
                F("finding.cvss", "number", "v.cvss"),
                F("finding.due", "date", "v.due_at", group=False),
                F("device.name", "keyword", "a.name"),
                F("device.ip", "ip", "a.address"),
                F("location", "keyword", "u.name"),
            ),
            ["v.title", "v.description", "array_to_string(v.cve, ' ')", "a.name"],
            [
                "finding.title",
                "severity",
                "status",
                "finding.cve",
                "finding.cvss",
                "device.name",
                "finding.due",
            ],
            "finding.cvss",
        ),
        Dataset(
            "tunnels",
            "monitoring",
            # The latest word about each VPN tunnel, from the operator's own syslog.
            """(SELECT DISTINCT ON (device, subject) org_id, md5(concat_ws('|', device, subject)) AS id, device, subject,
                       state, occurred_at, count(*) FILTER (WHERE state = 'problem') OVER (PARTITION BY device, subject) AS drops
                  FROM security_events WHERE org_id = %(o)s AND category = 'vpn' AND subject <> '' AND state IN ('problem', 'recovered')
                   AND occurred_at >= %(from)s AND occurred_at < %(to)s
                 ORDER BY device, subject, occurred_at DESC) n""",
            "n.org_id",
            "n.occurred_at",
            "n.id",
            f"""lower(n.device) IN ({MY_ASSETS.format(c="lower(x.name)")})""",
            _fields(
                F("time", "date", "n.occurred_at", group=False),
                F("tunnel.name", "keyword", "n.subject"),
                F("device.name", "keyword", "n.device"),
                F(
                    "status",
                    "keyword",
                    "CASE WHEN n.state = 'problem' THEN 'down' ELSE 'up' END",
                    ("up", "down"),
                ),
                F("tunnel.up", "bool", "(n.state = 'recovered')"),
                F("tunnel.drops", "number", "n.drops"),
            ),
            ["n.subject", "n.device"],
            ["tunnel.name", "device.name", "status", "tunnel.drops", "time"],
            "status",
        ),
        Dataset(
            "soc_alerts",
            "siem",
            # One row per alert: the same event from the same source on the same device, with how often it came.
            """(SELECT org_id, md5(concat_ws('|', name, host(src_ip), device)) AS id, name, device, src_ip,
                       max(src_country) AS country, max(category) AS category, max(vendor) AS vendor,
                       min(array_position(ARRAY['critical', 'high', 'medium', 'low', 'information'], severity)) AS rank,
                       count(*) AS events, count(DISTINCT dst_ip) AS targets, min(occurred_at) AS first_at, max(occurred_at) AS last_at,
                       (array_agg(dst_ip ORDER BY occurred_at DESC))[1] AS dst_ip
                  FROM security_events WHERE org_id = %(o)s AND family = 'attack' AND occurred_at >= %(from)s AND occurred_at < %(to)s
                 GROUP BY org_id, name, device, src_ip) g""",
            "g.org_id",
            "g.last_at",
            "g.id",
            f"""(lower(g.device) IN ({MY_ASSETS.format(c="lower(x.name)")}) OR g.dst_ip IN ({MY_ASSETS.format(c="x.address")}))""",
            _fields(
                F("time", "date", "g.last_at", group=False),
                F("alert.first", "date", "g.first_at", group=False),
                F(
                    "severity",
                    "keyword",
                    "(ARRAY['critical', 'high', 'medium', 'low', 'information'])[g.rank]",
                    SEVERITIES,
                ),
                F("event.name", "keyword", "g.name"),
                F("event.category", "keyword", "g.category"),
                F("device.name", "keyword", "g.device"),
                F("vendor", "keyword", "g.vendor"),
                F("source.ip", "ip", "g.src_ip"),
                F("source.country", "keyword", "g.country"),
                F("destination.ip", "ip", "g.dst_ip"),
                F("alert.events", "number", "g.events"),
                F("alert.targets", "number", "g.targets"),
                F(
                    "alert.state",
                    "keyword",
                    "CASE WHEN g.last_at > now() - interval '1 hour' THEN 'active' ELSE 'quiet' END",
                    ("active", "quiet"),
                ),
            ),
            ["g.name", "g.device", "host(g.src_ip)", "host(g.dst_ip)"],
            [
                "time",
                "severity",
                "device.name",
                "event.name",
                "source.ip",
                "alert.events",
                "alert.state",
            ],
            "severity",
        ),
        Dataset(
            "audits",
            "redteam",
            """(SELECT org_id, id::text AS id, 'pentest' AS kind, title AS name, state, lead AS lead, created_at, closed_at, NULL::int AS score,
                       (state = 'closed') AS done FROM pentest_engagements
                UNION ALL SELECT org_id, id::text, 'control_audit', name, verdict, NULL, created_at, created_at, score, true FROM control_audits
                UNION ALL SELECT org_id, id::text, 'web_scan', target_url, state, requested_by, requested_at, finished_at, NULL, state = 'done' FROM web_scans) u""",
            "u.org_id",
            "u.created_at",
            "u.id",
            "false",  # audits are not tied to a branch, so a branch member is shown none
            _fields(
                F("time", "date", "u.created_at", group=False),
                F(
                    "audit.kind",
                    "keyword",
                    "u.kind",
                    ("pentest", "control_audit", "web_scan"),
                ),
                F("audit.name", "text", "u.name", group=False),
                F("status", "keyword", "u.state"),
                F("audit.done", "bool", "u.done"),
                F("audit.lead", "keyword", "u.lead"),
                F("audit.score", "number", "u.score"),
            ),
            ["u.name", "u.lead"],
            ["time", "audit.kind", "audit.name", "status", "audit.lead", "audit.score"],
            "time",
        ),
        Dataset(
            "ai_requests",
            "ai",
            "ai_usage q LEFT JOIN local_accounts w ON w.id = q.actor_id",
            "q.org_id",
            "q.occurred_at",
            "q.id",
            "false",
            _fields(
                F("time", "date", "q.occurred_at", group=False),
                F("ai.model", "keyword", "q.model"),
                F("ai.operation", "keyword", "q.operation", ("chat", "embed")),
                F("ai.outcome", "keyword", "q.outcome", ("ok", "error")),
                F("ai.ok", "bool", "(q.outcome = 'ok')"),
                F("ai.error", "keyword", "q.error"),
                F("ai.duration", "number", "q.duration_ms"),
                F("ai.tokens", "number", "(q.prompt_tokens + q.completion_tokens)"),
                F("user.name", "keyword", "w.username"),
            ),
            ["q.model", "q.error", "w.username"],
            [
                "time",
                "ai.model",
                "ai.operation",
                "ai.outcome",
                "ai.duration",
                "ai.tokens",
                "user.name",
            ],
            "time",
        ),
        Dataset(
            "ai_models",
            "ai",
            """(SELECT org_id, model AS id, model, count(*) AS requests, round(avg(duration_ms)) AS avg_ms,
                       percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms) AS p95_ms, count(*) FILTER (WHERE outcome = 'error') AS errors,
                       max(occurred_at) AS last_at, (array_agg(outcome ORDER BY occurred_at DESC))[1] AS last_outcome
                  FROM ai_usage WHERE org_id = %(o)s AND occurred_at >= %(from)s AND occurred_at < %(to)s GROUP BY org_id, model) z""",
            "z.org_id",
            "z.last_at",
            "z.id",
            "false",
            _fields(
                F("time", "date", "z.last_at", group=False),
                F("ai.model", "keyword", "z.model"),
                # Only local model servers can be connected; the built-in stand-in is named as such.
                F(
                    "ai.origin",
                    "keyword",
                    "CASE WHEN z.model LIKE 'mock-%%' THEN 'mock' ELSE 'local' END",
                    ("local", "mock"),
                ),
                F("ai.requests", "number", "z.requests"),
                F("ai.duration", "number", "z.avg_ms"),
                F("ai.duration_p95", "number", "z.p95_ms"),
                F("ai.errors", "number", "z.errors"),
                F("ai.outcome", "keyword", "z.last_outcome", ("ok", "error")),
            ),
            ["z.model"],
            [
                "ai.model",
                "ai.origin",
                "ai.requests",
                "ai.duration",
                "ai.duration_p95",
                "ai.errors",
                "ai.outcome",
                "time",
            ],
            "ai.requests",
        ),
        Dataset(
            "ai_agents",
            "ai",
            # Nazar's own SOC agent (its proposals) and the agents and MCP servers a person registered.
            """(SELECT o.id AS org_id, 'nazar' AS id, 'Nazar SOC agent' AS name, 'builtin' AS origin, 'approved' AS state,
                       (SELECT count(*) FROM agent_proposals p WHERE p.org_id = o.id) AS requests,
                       (SELECT max(created_at) FROM agent_proposals p WHERE p.org_id = o.id) AS last_at FROM organizations o
                UNION ALL SELECT org_id, id::text, name, kind, CASE WHEN approved THEN 'approved' ELSE 'unapproved' END, NULL, NULL
                  FROM ai_assets WHERE kind IN ('agent', 'mcp_server')) y""",
            "y.org_id",
            None,
            "y.id",
            "false",
            _fields(
                F("agent.name", "keyword", "y.name"),
                F(
                    "agent.origin",
                    "keyword",
                    "y.origin",
                    ("builtin", "agent", "mcp_server"),
                ),
                F("status", "keyword", "y.state", ("approved", "unapproved")),
                F("ai.requests", "number", "y.requests"),
                F("agent.last", "date", "y.last_at", group=False),
            ),
            ["y.name"],
            ["agent.name", "status", "ai.requests", "agent.last"],
            "ai.requests",
        ),
        Dataset(
            "ai_events",
            "ai_defense",
            "(SELECT * FROM ai_events WHERE NOT is_demo) x",
            "x.org_id",
            "x.created_at",
            "x.id",
            "false",
            _fields(
                F("time", "date", "x.created_at", group=False),
                F("severity", "keyword", "x.severity", SEVERITIES[:4]),
                F("event.category", "keyword", "x.category"),
                F("event.name", "text", "x.title", group=False),
                F("event.action", "keyword", "x.action"),
                F(
                    "status",
                    "keyword",
                    "x.status",
                    ("open", "acknowledged", "resolved", "false_positive"),
                ),
                F(
                    "log.source",
                    "keyword",
                    "x.source",
                    ("ai_firewall", "manual"),
                ),
            ),
            ["x.title"],
            [
                "time",
                "severity",
                "event.name",
                "event.category",
                "event.action",
                "status",
            ],
            "time",
        ),
        Dataset(
            "automation_rules",
            "automation",
            "automation_rules r",
            "r.org_id",
            None,
            "r.id",
            "false",
            _fields(
                F("rule.name", "keyword", "r.name"),
                F("rule.trigger", "keyword", "r.trigger"),
                F("rule.enabled", "bool", "r.enabled"),
            ),
            ["r.name"],
            ["rule.name", "rule.trigger", "rule.enabled"],
            "rule.name",
        ),
        Dataset(
            "playbook_runs",
            "incidents",
            "incident_playbooks b JOIN incidents i ON i.org_id = b.org_id AND i.id = b.incident_id LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id",
            "b.org_id",
            "b.started_at",
            "(b.incident_id::text || b.playbook)",
            "a.unit_id = ANY(%(units)s::uuid[])",
            _fields(
                F("time", "date", "b.started_at", group=False),
                F("playbook.key", "keyword", "b.playbook"),
                F("incident.title", "text", "i.title", group=False),
                F("status", "keyword", "i.status"),
            ),
            ["b.playbook", "i.title"],
            ["time", "playbook.key", "incident.title", "status"],
            "time",
        ),
        Dataset(
            "documents",
            "knowledge",
            "knowledge_documents d",
            "d.org_id",
            None,
            "d.id",
            "false",
            _fields(
                F("document.title", "keyword", "d.title"),
                F("document.category", "keyword", "d.category"),
                F(
                    "status",
                    "keyword",
                    "d.status",
                    ("processing", "indexed", "keyword_only"),
                ),
                F("document.chunks", "number", "d.chunk_count"),
                F("document.added", "date", "d.uploaded_at", group=False),
            ),
            ["d.title", "d.filename"],
            [
                "document.title",
                "document.category",
                "status",
                "document.chunks",
                "document.added",
            ],
            "document.added",
        ),
    )
}

# Data sets each workspace searches and offers in its builder.
WORKSPACE_DATASETS = {
    "system": ("assets", "availability", "alerts", "tunnels", "logs"),
    "blue": (
        "events",
        "soc_alerts",
        "incidents",
        "logs",
        "assets",
        "automation_rules",
        "playbook_runs",
    ),
    "red": ("vulnerabilities", "audits", "assets"),
    "ai": ("ai_requests", "ai_models", "ai_agents", "ai_events", "documents"),
}

# Spellings people bring from other products (ECS and the product specification).
ALIASES = {
    "event.severity": "severity",
    "host.name": "device.name",
    "asset.name": "device.name",
    "device.vendor": "vendor",
    "device.status": "status",
    "event.vendor": "vendor",
    "host.ip": "device.ip",
    "network.latency_ms": "network.latency",
}


class TimeRange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    last: Literal[
        "5m", "15m", "30m", "1h", "3h", "6h", "12h", "24h", "7d", "30d", "90d",
        "today", "yesterday", "week", "month",
    ] | None = None  # fmt: skip
    start: datetime | None = None
    end: datetime | None = None
    tz: Annotated[str, Field(max_length=60)] = "Asia/Tashkent"

    def window(self, now: datetime | None = None) -> tuple[datetime, datetime]:
        now = now or datetime.now(UTC)
        if self.start and self.end:
            start, end = (
                v if v.tzinfo else v.replace(tzinfo=UTC) for v in (self.start, self.end)
            )
        elif self.last in ("today", "yesterday", "week", "month"):
            try:
                local = now.astimezone(ZoneInfo(self.tz))
            except (KeyError, ValueError, OSError) as error:
                raise HTTPException(422, {"code": "bad_timezone"}) from error
            day = local.replace(hour=0, minute=0, second=0, microsecond=0)
            start, end = {
                "today": (day, now),
                "yesterday": (day - timedelta(days=1), day),
                "week": (day - timedelta(days=day.weekday()), now),
                "month": (day.replace(day=1), now),
            }[self.last]
        else:
            last = self.last or "24h"
            unit = {"m": "minutes", "h": "hours", "d": "days"}[last[-1]]
            start, end = now - timedelta(**{unit: int(last[:-1])}), now
        if end <= start or end - start > MAX_RANGE:
            raise HTTPException(422, {"code": "bad_range"})
        return start.astimezone(UTC), end.astimezone(UTC)


class Filter(BaseModel):
    """One visual filter. `enabled` false keeps it on screen without applying it."""

    model_config = ConfigDict(extra="forbid")

    field: Annotated[str, Field(max_length=60)]
    op: Literal["is", "in", "exists", ">", ">=", "<", "<="] = "is"
    value: str | float | bool | list[str] | None = None
    negate: bool = False
    enabled: bool = True
    pinned: bool = False

    def text(self) -> str:
        value = self.value
        if self.op == "in":
            value = [
                str(v)[:300] for v in (value if isinstance(value, list) else [value])
            ][:50]
        elif isinstance(value, bool):
            value = str(value).lower()
        return nql.filter_nql(self.field, self.op, value, self.negate)


class Metric(BaseModel):
    model_config = ConfigDict(extra="forbid")

    op: Literal[
        "count",
        "unique",
        "sum",
        "avg",
        "min",
        "max",
        "median",
        "p95",
        "percent",
        "rate",
        "latency",
    ] = "count"
    field: Annotated[str, Field(max_length=60)] | None = None


class Query(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset: Annotated[str, Field(max_length=40)]
    query: Annotated[str, Field(max_length=nql.MAX_LENGTH)] = ""
    filters: Annotated[list[Filter], Field(max_length=30)] = []
    time: TimeRange = TimeRange()
    # Figures (dashboards, priorities) leave demonstration devices out; a search shows everything.
    real: bool = False


class Aggregate(Query):
    metric: Metric = Metric()
    by: Annotated[list[Annotated[str, Field(max_length=60)]], Field(max_length=2)] = []
    over_time: bool = False
    limit: Annotated[int, Field(ge=1, le=100)] = 10
    compare: bool = False
    ascending: bool = False


def dataset_for(member: Membership, key: str) -> Dataset:
    data = DATASETS.get(key)
    if not data:
        raise HTTPException(404, {"code": "unknown_dataset"})
    if not member.can(data.module, "view"):
        raise HTTPException(
            403, {"code": "permission_denied", "module": data.module, "action": "view"}
        )
    return data


def resolve(data: Dataset, name: str) -> F | None:
    return data.fields.get(name) or data.fields.get(ALIASES.get(name, ""))


def catalog(data: Dataset) -> dict[str, F]:
    """Fields by every name they may be typed with."""
    return {
        **{a: data.fields[t] for a, t in ALIASES.items() if t in data.fields},
        **data.fields,
    }


def bad_query(error: nql.NqlError) -> HTTPException:
    return HTTPException(422, {"kind": "nql", **error.body()})


class Plan:
    """WHERE clause and parameters shared by every read of one request."""

    def __init__(self, member: Membership, q: Query, lenient: bool = False):
        self.data = data = dataset_for(member, q.dataset)
        self.start, self.end = q.time.window()
        self.params: dict[str, object] = {
            "o": member.org_id,
            "from": self.start,
            "to": self.end,
        }
        self.where = [f"{data.org} = %(o)s"]
        self.ignored: list[str] = []
        if member.units is not None:
            self.params["units"] = member.units
            self.where.append(data.scope)
        if data.time:
            self.where.append(f"{data.time} >= %(from)s AND {data.time} < %(to)s")
        parts = [q.query]
        for item in q.filters:
            if not item.enabled:
                continue
            if lenient and not resolve(data, item.field):
                # A dashboard filter on a field this panel does not have: say so instead of pretending.
                self.ignored.append(item.field)
                continue
            try:
                parts.append(item.text())
            except nql.NqlError as error:
                raise bad_query(error) from error
        for index, text in enumerate(parts):
            if not text.strip():
                continue
            try:
                sql, params = nql.compile_query(
                    text, catalog(data), data.text, f"q{index}_"
                )
            except nql.NqlError as error:
                raise bad_query(error) from error
            self.where.append(sql)
            self.params.update(params)

        if q.real and "assets a " in data.source + " " and not any("device.simulated" in x for x in parts):  # fmt: skip
            self.where.append(REAL)

    @property
    def sql(self) -> str:
        return " AND ".join(self.where)


def output(f: F) -> str:
    return f"host({f.sql})" if f.type == "ip" else f.sql


BUCKETS = (
    10,
    30,
    60,
    300,
    600,
    900,
    1800,
    3600,
    7200,
    10800,
    21600,
    43200,
    86400,
    604800,
)


def bucket_seconds(start: datetime, end: datetime, target: int = 60) -> int:
    span = (end - start).total_seconds()
    return next((b for b in BUCKETS if span / b <= target), BUCKETS[-1])


def metric_sql(data: Dataset, metric: Metric, seconds: float) -> str:
    if metric.op == "count":
        return "count(*)"
    if metric.op == "rate":
        return f"round(count(*) / {max(seconds, 1):.3f}, 4)"
    f = resolve(data, metric.field or "")
    if not f:
        raise HTTPException(
            422, {"code": "unknown_field", "detail": metric.field or ""}
        )
    if metric.op == "unique":
        return f"count(DISTINCT {f.sql})"
    if metric.op == "percent":
        if f.type != "bool":
            raise HTTPException(422, {"code": "metric_needs_bool", "detail": f.name})
        return (
            f"round(100.0 * count(*) FILTER (WHERE {f.sql}) / nullif(count(*), 0), 2)"
        )
    if f.type != "number":
        raise HTTPException(422, {"code": "metric_needs_number", "detail": f.name})
    return {
        "sum": f"sum({f.sql})",
        "avg": f"round(avg({f.sql})::numeric, 2)",
        "min": f"min({f.sql})",
        "max": f"max({f.sql})",
        "median": f"percentile_cont(0.5) WITHIN GROUP (ORDER BY {f.sql})",
        "p95": f"percentile_cont(0.95) WITHIN GROUP (ORDER BY {f.sql})",
        "latency": f"percentile_cont(0.5) WITHIN GROUP (ORDER BY {f.sql})",
    }[metric.op]


def run(statements):
    """Run a function with a read-only, time-limited cursor and turn database trouble into clear answers."""
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            cursor.execute("SET TRANSACTION READ ONLY")
            cursor.execute(f"SET LOCAL statement_timeout = {TIMEOUT_MS}")
            return statements(cursor)
    except QueryCanceled as error:
        raise HTTPException(504, {"code": "query_timeout"}) from error
    except psycopg.Error as error:
        raise HTTPException(503, {"code": "database_unavailable"}) from error


def number(value):
    return (
        None if value is None else float(value) if not isinstance(value, int) else value
    )


def aggregate(member: Membership, q: Aggregate, lenient: bool = False) -> dict:
    plan = Plan(member, q, lenient)
    data = plan.data
    started = clock.perf_counter()
    groups = []
    for name in q.by:
        f = resolve(data, name)
        if not f or not f.group:
            raise HTTPException(422, {"code": "unknown_field", "detail": name})
        groups.append(f)
    if q.over_time and not data.time:
        raise HTTPException(422, {"code": "no_time_field"})
    bucket = bucket_seconds(plan.start, plan.end)
    seconds = bucket if q.over_time else (plan.end - plan.start).total_seconds()
    value = metric_sql(data, q.metric, seconds)
    base = f"FROM {data.source} WHERE {plan.sql}"
    params = {**plan.params, "limit": q.limit, "bucket": timedelta(seconds=bucket)}
    slot = f"date_bin(%(bucket)s, {data.time}, '2000-01-03'::timestamptz)"

    def read(cursor) -> dict:
        out: dict = {}
        if q.over_time and groups:
            g = f"({output(groups[0])})::text"  # text, so the folded group can sit beside it
            # Buckets of the leading groups; for counts and sums the rest is folded into one "other" group.
            fold = q.metric.op in ("count", "sum", "rate")
            key = f"CASE WHEN {g} IN (SELECT k FROM top) THEN {g} WHEN {g} IS NULL THEN NULL ELSE '\u2026' END"
            rows = cursor.execute(
                f"""WITH top AS (SELECT {g} AS k {base} AND {g} IS NOT NULL GROUP BY 1
                                 ORDER BY {value} DESC NULLS LAST, 1 LIMIT %(limit)s)
                    SELECT {slot} AS t, {key} AS k, {value} AS v {base}
                      {"" if fold else f"AND {g} IN (SELECT k FROM top)"}
                    GROUP BY 1, 2 ORDER BY 1""",
                params,
            ).fetchall()
            out["rows"] = [
                {"t": r["t"], "k": r["k"], "v": number(r["v"])} for r in rows
            ]
        elif q.over_time and q.metric.op == "latency":
            tail = metric_sql(data, Metric(op="p95", field=q.metric.field), seconds)
            rows = cursor.execute(
                f"SELECT {slot} AS t, {value} AS p50, {tail} AS p95 {base} GROUP BY 1 ORDER BY 1",
                params,
            ).fetchall()
            out["rows"] = [
                {"t": r["t"], "k": k, "v": number(r[c])}
                for r in rows
                for k, c in (("P50", "p50"), ("P95", "p95"))
            ]
        elif q.over_time:
            rows = cursor.execute(
                f"SELECT {slot} AS t, {value} AS v {base} GROUP BY 1 ORDER BY 1", params
            ).fetchall()
            out["rows"] = [{"t": r["t"], "v": number(r["v"])} for r in rows]
        elif groups:
            keys = ", ".join(f"{output(f)} AS k{i}" for i, f in enumerate(groups))
            order = ", ".join(str(i + 1) for i in range(len(groups)))
            rows = cursor.execute(
                f"""SELECT {keys}, {value} AS v {base} GROUP BY {order}
                    ORDER BY v {"ASC" if q.ascending else "DESC"} NULLS LAST, {order} LIMIT %(limit)s""",
                params,
            ).fetchall()
            out["rows"] = [
                {
                    "k": [
                        None if r[f"k{i}"] is None else str(r[f"k{i}"])
                        for i in range(len(groups))
                    ],
                    "v": number(r["v"]),
                }
                for r in rows
            ]
            out["groups"] = cursor.execute(
                f"SELECT count(*) AS n FROM (SELECT 1 {base} GROUP BY {', '.join(output(f) for f in groups)}) z",
                params,
            ).fetchone()["n"]
        else:
            out["rows"] = []
        got = cursor.execute(
            f"SELECT {value} AS v, count(*) AS n {base}", params
        ).fetchone()
        out["total"], out["records"] = number(got["v"]), got["n"]
        if data.time:
            out["latest"] = cursor.execute(
                f"SELECT max({data.time}) AS t {base}", params
            ).fetchone()["t"]
        if q.compare and data.time:
            before = {
                **params,
                "from": plan.start - (plan.end - plan.start),
                "to": plan.start,
            }
            prev = cursor.execute(
                f"SELECT {value} AS v, count(*) AS n {base}", before
            ).fetchone()
            # No records before means there is nothing to compare with, not "zero".
            out["previous"] = number(prev["v"]) if prev["n"] else None
            if not q.over_time:
                spark = cursor.execute(
                    f"SELECT {slot} AS t, {metric_sql(data, q.metric, bucket)} AS v {base} GROUP BY 1 ORDER BY 1",
                    params,
                ).fetchall()
                out["spark"] = [{"t": r["t"], "v": number(r["v"])} for r in spark]
        return out

    result = run(read)
    return {
        **result,
        "from": plan.start,
        "to": plan.end,
        "bucket": bucket if q.over_time or q.compare else None,
        "ignored": plan.ignored,
        "took_ms": round((clock.perf_counter() - started) * 1000),
    }


def cell(value):
    return float(value) if hasattr(value, "is_finite") else value


def search(
    member: Membership,
    q: Query,
    columns: list[str],
    sort: str | None,
    descending: bool,
    limit: int,
    offset: int,
    histogram: bool = False,
    lenient: bool = False,
) -> dict:
    plan = Plan(member, q, lenient)
    data = plan.data
    started = clock.perf_counter()
    picked = [(c, resolve(data, c)) for c in (columns or data.columns)]
    unknown = [c for c, f in picked if not f]
    if unknown:
        raise HTTPException(422, {"code": "unknown_field", "detail": unknown[0]})
    order = resolve(data, sort or data.sort)
    if not order:
        raise HTTPException(422, {"code": "unknown_field", "detail": sort})
    base = f"FROM {data.source} WHERE {plan.sql}"
    rank = order.sql
    if order.name == "severity":  # by weight, not by alphabet
        rank = (
            "CASE "
            + " ".join(
                f"WHEN {order.sql} = '{s}' THEN {5 - i}"
                for i, s in enumerate(SEVERITIES)
            )
            + " ELSE 0 END"
        )
    direction = "DESC NULLS LAST" if descending else "ASC NULLS LAST"

    def read(cursor) -> dict:
        select = ", ".join(f"{output(f)} AS c{i}" for i, (_, f) in enumerate(picked))
        rows = cursor.execute(
            f"""SELECT {data.id}::text AS _id, {select} {base}
                ORDER BY {rank} {direction}, {data.id} DESC LIMIT %(limit)s OFFSET %(offset)s""",
            {**plan.params, "limit": limit, "offset": offset},
        ).fetchall()
        out: dict = {
            "rows": [
                {
                    "_id": r["_id"],
                    **{c: cell(r[f"c{i}"]) for i, (c, _) in enumerate(picked)},
                }
                for r in rows
            ],
            "total": cursor.execute(
                f"SELECT count(*) AS n {base}", plan.params
            ).fetchone()["n"],
        }
        if histogram and data.time:
            bucket = bucket_seconds(plan.start, plan.end)
            out["bucket"] = bucket
            sev = data.fields.get("severity")
            out["histogram"] = cursor.execute(
                f"""SELECT date_bin(%(bucket)s, {data.time}, '2000-01-03'::timestamptz) AS t,
                           {sev.sql if sev else "NULL"} AS k, count(*) AS v {base} GROUP BY 1, 2 ORDER BY 1""",
                {**plan.params, "bucket": timedelta(seconds=bucket)},
            ).fetchall()
        return out

    return {
        **run(read),
        "columns": [c for c, _ in picked],
        "from": plan.start,
        "to": plan.end,
        "ignored": plan.ignored,
        "took_ms": round((clock.perf_counter() - started) * 1000),
    }
