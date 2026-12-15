"""Blue team (incidents, rules, indicators), defensive red team (attack surface,
detection validation, ATT&CK coverage), AI analysis and the threat map API."""

import random
import re
from datetime import datetime
from ipaddress import ip_address
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import ai, claude, geoip
from .auth import BoundedBodyRoute, no_cache
from .detections import RULES, ensure_settings, run_for_org
from .exposure import CHECK_MITRE, SEVERITY_WEIGHT
from .inventory import Admin, Member
from .live_api import queue_job, rate_limit_jobs
from .storage import connect_postgres

router = APIRouter(
    tags=["security"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)]
)

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "investigating", "resolved", "false_positive"]


def rows(cursor, query, params=()):
    return cursor.execute(query, params).fetchall()


# ----------------------------------------------------------------- overview


@router.get("/security/overview")
def security_overview(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        ensure_settings(connection, member.org_id)
        by_severity = {
            row["severity"]: row["n"]
            for row in rows(
                cursor,
                """SELECT severity, count(*) AS n FROM incidents
                   WHERE org_id = %s AND status IN ('open', 'investigating') GROUP BY 1""",
                (member.org_id,),
            )
        }
        real_open = {
            row["severity"]: row["n"]
            for row in rows(
                cursor,
                """SELECT severity, count(*) AS n FROM incidents
                   WHERE org_id = %s AND status IN ('open', 'investigating') AND NOT simulated
                   GROUP BY 1""",
                (member.org_id,),
            )
        }
        last24 = cursor.execute(
            """SELECT count(*) AS n FROM incidents WHERE org_id = %s
               AND first_seen > clock_timestamp() - interval '24 hours'""",
            (member.org_id,),
        ).fetchone()["n"]
        findings = {
            row["severity"]: row["n"]
            for row in rows(
                cursor,
                """SELECT severity, count(*) AS n FROM exposure_findings
                   WHERE org_id = %s AND status = 'open' GROUP BY 1""",
                (member.org_id,),
            )
        }
        traffic = {
            row["action"]: row["n"]
            for row in rows(
                cursor,
                """SELECT action, count(*) AS n FROM traffic_events WHERE org_id = %s
                   AND received_at > clock_timestamp() - interval '24 hours' GROUP BY 1""",
                (member.org_id,),
            )
        }
        settings = cursor.execute(
            "SELECT ai_mode, site_name, site_lat, site_lon FROM org_settings WHERE org_id = %s",
            (member.org_id,),
        ).fetchone()
    penalty = sum(SEVERITY_WEIGHT[key] * value for key, value in findings.items())
    # Simulated incidents from detection validation do not lower the score.
    penalty += sum(
        {"critical": 15, "high": 8, "medium": 3, "low": 1}[k] * v
        for k, v in real_open.items()
    )
    return {
        "role": member.role,
        "open_incidents": by_severity,
        "incidents_24h": last24,
        "findings": findings,
        "traffic_24h": traffic,
        "score": max(0, 100 - penalty),
        "settings": settings,
    }


# ---------------------------------------------------------------- incidents

INCIDENT_FIELDS = """i.id, i.rule_key, i.title, i.severity, i.status, i.mitre, i.asset_id,
    a.name AS asset_name, host(i.source_ip) AS source_ip, i.first_seen, i.last_seen,
    i.event_count, i.simulated, i.ai_provider, i.closed_at"""


@router.get("/incidents")
def list_incidents(
    member: Member,
    status: Literal["active", "closed", "all"] = "active",
    severity: Severity | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
):
    condition = {
        "active": "i.status IN ('open', 'investigating')",
        "closed": "i.status IN ('resolved', 'false_positive')",
        "all": "true",
    }[status]
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return rows(
            cursor,
            f"""SELECT {INCIDENT_FIELDS} FROM incidents i
                LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id
                WHERE i.org_id = %s AND {condition} AND (%s::text IS NULL OR i.severity = %s)
                ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                         WHEN 'medium' THEN 2 ELSE 3 END, i.last_seen DESC LIMIT %s""",
            (member.org_id, severity, severity, limit),
        )


def load_incident(cursor, org_id, incident_id) -> dict:
    incident = cursor.execute(
        f"""SELECT {INCIDENT_FIELDS}, i.dedup_key, i.evidence, i.ai_summary FROM incidents i
            LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id
            WHERE i.org_id = %s AND i.id = %s""",
        (org_id, incident_id),
    ).fetchone()
    if not incident:
        raise HTTPException(404, "Incident not found")
    return incident


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: UUID, member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        incident = load_incident(cursor, member.org_id, incident_id)
        incident["events"] = rows(
            cursor,
            """SELECT e.kind, e.detail, e.occurred_at, l.username AS actor FROM incident_events e
               LEFT JOIN local_accounts l ON l.id = e.actor_id
               WHERE e.org_id = %s AND e.incident_id = %s ORDER BY e.id""",
            (member.org_id, incident_id),
        )
    return incident


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Status | None = None
    note: str | None = Field(default=None, max_length=2000)


@router.patch("/incidents/{incident_id}")
def update_incident(incident_id: UUID, payload: IncidentUpdate, member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        incident = load_incident(cursor, member.org_id, incident_id)
        if payload.status and payload.status != incident["status"]:
            closing = payload.status in {"resolved", "false_positive"}
            cursor.execute(
                """UPDATE incidents SET status = %s,
                       closed_at = CASE WHEN %s THEN clock_timestamp() ELSE NULL END
                   WHERE org_id = %s AND id = %s""",
                (payload.status, closing, member.org_id, incident_id),
            )
            cursor.execute(
                """INSERT INTO incident_events (org_id, incident_id, kind, detail, actor_id)
                   VALUES (%s, %s, 'status', %s, %s)""",
                (member.org_id, incident_id, payload.status, member.actor_id),
            )
        if payload.note:
            cursor.execute(
                """INSERT INTO incident_events (org_id, incident_id, kind, detail, actor_id)
                   VALUES (%s, %s, 'note', %s, %s)""",
                (member.org_id, incident_id, payload.note, member.actor_id),
            )
    return get_incident(incident_id, member)


# ------------------------------------------------------------- AI execution


def ai_settings(connection, org_id) -> dict:
    ensure_settings(connection, org_id)
    with connection.cursor(row_factory=dict_row) as cursor:
        settings = cursor.execute(
            """SELECT ai_mode, claude_consent_at, claude_budget_usd FROM org_settings
               WHERE org_id = %s""",
            (org_id,),
        ).fetchone()
        settings["month_spend"] = float(
            cursor.execute(
                """SELECT coalesce(sum(cost_usd), 0) AS spent FROM ai_usage
                   WHERE org_id = %s AND provider = 'claude'
                     AND occurred_at >= date_trunc('month', clock_timestamp())""",
                (org_id,),
            ).fetchone()["spent"]
        )
    settings["claude_budget_usd"] = float(settings["claude_budget_usd"])
    return settings


def record_usage(
    org_id, actor_id, provider, task, status, *, answer=None, tier=None, reason=None
):
    usage = answer.usage if answer else claude.Usage()
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO ai_usage (org_id, provider, model, tier, task, effort, input_tokens,
                   output_tokens, cache_read_tokens, cache_write_tokens, cost_usd, latency_ms,
                   status, reason, actor_id)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                org_id,
                provider,
                answer.model if answer else None,
                answer.tier if answer else tier,
                task,
                answer.effort if answer else None,
                usage.input_tokens,
                usage.output_tokens,
                usage.cache_read_tokens,
                usage.cache_write_tokens,
                usage.cost(answer.model) if answer else 0,
                answer.latency_ms if answer else None,
                status,
                (reason or "")[:200] or None,
                actor_id,
            ),
        )


def asset_names(org_id) -> list[str]:
    with connect_postgres() as connection:
        return [
            value
            for row in connection.execute(
                "SELECT name, sys_name FROM assets WHERE org_id = %s LIMIT 1000",
                (org_id,),
            ).fetchall()
            for value in row
            if value
        ]


def run_ai(member, task, mode, locale, *, user_message, tier, builtin, ollama_prompt):
    """Run the configured provider with fallback: Claude -> Ollama -> built-in."""
    reasons = []
    if mode == "claude":
        with connect_postgres() as connection:
            settings = ai_settings(connection, member.org_id)
        allowed = claude.downgrade(
            tier, settings["month_spend"], settings["claude_budget_usd"]
        )
        if not settings["claude_consent_at"]:
            reasons.append("Claude consent missing")
        elif allowed is None:
            reasons.append("Monthly Claude budget reached")
            record_usage(
                member.org_id,
                member.actor_id,
                "claude",
                task,
                "budget",
                tier=tier,
                reason="budget",
            )
        else:
            redactor = claude.Redactor(names=asset_names(member.org_id))
            try:
                answer = claude.complete(
                    ai.claude_system(locale), redactor.redact(user_message), allowed
                )
                record_usage(
                    member.org_id, member.actor_id, "claude", task, "ok", answer=answer
                )
                return {
                    "text": redactor.restore(answer.text),
                    "provider": f"claude:{answer.model}",
                    "tier": answer.tier,
                    "effort": answer.effort,
                    "cost_usd": answer.usage.cost(answer.model),
                    "downgraded": allowed != tier,
                    "fallback_reason": None,
                }
            except claude.ClaudeUnavailable as error:
                reasons.append(str(error))
                record_usage(
                    member.org_id,
                    member.actor_id,
                    "claude",
                    task,
                    "error",
                    tier=allowed,
                    reason=str(error),
                )
    if mode in {"ollama", "claude"} and ai.ollama_config()["url"]:
        try:
            text = ai.ollama_generate(ollama_prompt)
            record_usage(member.org_id, member.actor_id, "ollama", task, "ok")
            return {
                "text": text,
                "provider": "ollama:" + ai.ollama_config()["model"],
                "tier": None,
                "effort": None,
                "cost_usd": 0,
                "downgraded": False,
                "fallback_reason": "; ".join(reasons) or None,
            }
        except ai.AiUnavailable as error:
            reasons.append(str(error))
    elif mode == "ollama":
        reasons.append("OLLAMA_URL is not configured")
    record_usage(
        member.org_id,
        member.actor_id,
        "builtin",
        task,
        "fallback" if reasons else "ok",
        reason="; ".join(reasons) or None,
    )
    return {
        "text": builtin,
        "provider": "builtin",
        "tier": None,
        "effort": None,
        "cost_usd": 0,
        "downgraded": False,
        "fallback_reason": "; ".join(reasons) or None,
    }


class ExplainInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    locale: Literal["uz", "en"] = "uz"


@router.post("/incidents/{incident_id}/explain")
def explain_incident(incident_id: UUID, payload: ExplainInput, member: Member):
    rate_limit_jobs(member)
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        incident = load_incident(cursor, member.org_id, incident_id)
        mode = ai_settings(connection, member.org_id)["ai_mode"]
    if mode == "off":
        raise HTTPException(
            409, {"code": "ai_off", "message": "AI analysis is turned off"}
        )
    result = run_ai(
        member,
        "explain_incident",
        mode,
        payload.locale,
        user_message=ai.incident_user_message(incident),
        tier=claude.route("explain_incident", incident["severity"]),
        builtin=ai.builtin_explanation(incident, payload.locale),
        ollama_prompt=ai.incident_prompt(incident, payload.locale),
    )
    label = result["provider"] + (f" · {result['effort']}" if result["effort"] else "")
    with connect_postgres() as connection:
        connection.execute(
            """UPDATE incidents SET ai_summary = %s, ai_provider = %s
               WHERE org_id = %s AND id = %s""",
            (result["text"], label, member.org_id, incident_id),
        )
        connection.execute(
            """INSERT INTO incident_events (org_id, incident_id, kind, detail, actor_id)
               VALUES (%s, %s, 'ai', %s, %s)""",
            (member.org_id, incident_id, label, member.actor_id),
        )
    return {
        "summary": result["text"],
        **{k: v for k, v in result.items() if k != "text"},
    }


# -------------------------------------------------------------------- rules


@router.get("/detection-rules")
def list_rules(member: Member):
    with connect_postgres() as connection:
        effective = ensure_settings(connection, member.org_id)
    return [
        {
            "key": key,
            "title": rule.title,
            "severity": rule.severity,
            "mitre": rule.mitre,
            "kind": rule.kind,
            "enabled": effective[key][0],
            "threshold": effective[key][1],
            "window_seconds": effective[key][2],
            "default_threshold": rule.threshold,
            "default_window": rule.window,
        }
        for key, rule in RULES.items()
    ]


class RuleInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool
    threshold: int = Field(ge=1, le=100000)
    window_seconds: int = Field(ge=10, le=86400)


@router.put("/detection-rules/{key}")
def save_rule(key: str, payload: RuleInput, member: Admin):
    if key not in RULES:
        raise HTTPException(404, "Unknown rule")
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO detection_rules (org_id, key, enabled, threshold, window_seconds)
               VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (org_id, key) DO UPDATE SET enabled = EXCLUDED.enabled,
                   threshold = EXCLUDED.threshold, window_seconds = EXCLUDED.window_seconds""",
            (
                member.org_id,
                key,
                payload.enabled,
                payload.threshold,
                payload.window_seconds,
            ),
        )
    return {"key": key, **payload.model_dump()}


# --------------------------------------------------------------------- IOCs

DOMAIN = re.compile(
    r"^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


class IocInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    value: str = Field(min_length=3, max_length=253)
    note: str | None = Field(default=None, max_length=200)

    @field_validator("value")
    @classmethod
    def normalize(cls, value: str) -> str:
        return value.lower()


@router.get("/iocs")
def list_iocs(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return rows(
            cursor,
            """SELECT id, kind, value, note, created_at FROM ioc_indicators
               WHERE org_id = %s ORDER BY created_at DESC""",
            (member.org_id,),
        )


@router.post("/iocs", status_code=201)
def add_ioc(payload: IocInput, member: Admin):
    try:
        address = ip_address(payload.value)
        kind, value = "ip", str(address)
        if not address.is_global:
            raise HTTPException(
                422, {"code": "ioc_private", "message": "Use a public IP address"}
            )
    except ValueError:
        if not DOMAIN.match(payload.value):
            raise HTTPException(
                422, {"code": "ioc_invalid", "message": "Use an IP or domain"}
            ) from None
        kind, value = "domain", payload.value
    try:
        with connect_postgres() as connection:
            connection.execute(
                """INSERT INTO ioc_indicators (org_id, id, kind, value, note, created_by)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (member.org_id, uuid4(), kind, value, payload.note, member.actor_id),
            )
    except UniqueViolation as error:
        raise HTTPException(409, "Indicator already exists") from error
    return {"kind": kind, "value": value}


@router.delete("/iocs/{ioc_id}", status_code=204)
def remove_ioc(ioc_id: UUID, member: Admin):
    with connect_postgres() as connection:
        if not connection.execute(
            "DELETE FROM ioc_indicators WHERE org_id = %s AND id = %s RETURNING id",
            (member.org_id, ioc_id),
        ).fetchone():
            raise HTTPException(404, "Indicator not found")


# ----------------------------------------------------------- attack surface


@router.get("/exposure")
def exposure(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        findings = rows(
            cursor,
            """SELECT f.id, f.asset_id, a.name AS asset_name, host(a.address) AS address,
                      f.check_key, f.severity, f.detail, f.status, f.first_seen, f.last_seen
               FROM exposure_findings f JOIN assets a ON a.org_id = f.org_id AND a.id = f.asset_id
               WHERE f.org_id = %s
               ORDER BY (f.status <> 'open'), CASE f.severity WHEN 'critical' THEN 0
                        WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, a.name""",
            (member.org_id,),
        )
        last_scan = cursor.execute(
            """SELECT id, status, created_at, finished_at, scanned, error FROM collector_jobs
               WHERE org_id = %s AND kind = 'exposure' ORDER BY created_at DESC LIMIT 1""",
            (member.org_id,),
        ).fetchone()
        live = cursor.execute(
            "SELECT count(*) AS n FROM assets WHERE org_id = %s AND live",
            (member.org_id,),
        ).fetchone()["n"]
    for finding in findings:
        base = finding["check_key"].split(":")[0]
        finding["mitre"] = CHECK_MITRE.get(base)
    open_severities = [f["severity"] for f in findings if f["status"] == "open"]
    return {
        "role": member.role,
        "findings": findings,
        "score": max(0, 100 - sum(SEVERITY_WEIGHT[s] for s in open_severities)),
        "last_scan": last_scan,
        "live_assets": live,
    }


@router.post("/exposure/scan", status_code=202)
def scan_exposure(member: Admin):
    rate_limit_jobs(member)
    with connect_postgres() as connection:
        job_id = queue_job(connection, member, "exposure")
    return {"job_id": job_id, "status": "queued"}


class FindingInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    status: Literal["open", "accepted"]


@router.patch("/exposure/{finding_id}")
def update_finding(finding_id: UUID, payload: FindingInput, member: Admin):
    with connect_postgres() as connection:
        if not connection.execute(
            """UPDATE exposure_findings SET status = %s WHERE org_id = %s AND id = %s
               RETURNING id""",
            (payload.status, member.org_id, finding_id),
        ).fetchone():
            raise HTTPException(404, "Finding not found")
    return {"id": finding_id, "status": payload.status}


# ------------------------------------------------- detection validation (purple team)

SIM_SOURCES = [
    ("198.51.100.23", "SIM", "Simulation · Frankfurt", 50.11, 8.68),
    ("198.51.100.77", "SIM", "Simulation · Sao Paulo", -23.55, -46.63),
    ("203.0.113.50", "SIM", "Simulation · Singapore", 1.35, 103.82),
    ("203.0.113.91", "SIM", "Simulation · New York", 40.71, -74.0),
    ("198.51.100.140", "SIM", "Simulation · Lagos", 6.52, 3.38),
    ("203.0.113.150", "SIM", "Simulation · Moscow", 55.75, 37.62),
]
SCENARIOS = {
    "bruteforce": ("auth_bruteforce", "T1110"),
    "port_scan": ("port_scan", "T1046"),
    "ips_threat": ("ips_threat", "T1190"),
    "config_change": ("config_change", "T1562"),
    "ioc": ("ioc_match", "T1071"),
}


class SimulationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario: Literal["bruteforce", "port_scan", "ips_threat", "config_change", "ioc"]


def _sim_log(connection, org_id, message, severity, vendor=None, fields=None):
    connection.execute(
        """INSERT INTO syslog_messages (org_id, source, transport, facility, severity, hostname,
               app, vendor, event_type, message, fields)
           VALUES (%s, '192.0.2.250', 'udp', 4, %s, 'sentinel-simulation', 'simulation', %s,
                   'simulation', %s, %s)""",
        (
            org_id,
            severity,
            vendor,
            message,
            Jsonb({**(fields or {}), "simulated": "true"}),
        ),
    )


def _sim_traffic(connection, org_id, site, source, action, port):
    address, country, city, lat, lon = source
    connection.execute(
        """INSERT INTO traffic_events (org_id, vendor, action, src, dst, dst_port, src_country,
               src_city, src_lat, src_lon, dst_country, dst_city, dst_lat, dst_lon, simulated)
           VALUES (%s, 'simulation', %s, %s, '192.0.2.10', %s, %s, %s, %s, %s, NULL, %s, %s, %s, true)""",
        (
            org_id,
            action,
            address,
            port,
            country,
            city,
            lat,
            lon,
            site[0],
            site[1],
            site[2],
        ),
    )


@router.post("/simulations")
def run_simulation(payload: SimulationInput, member: Admin):
    rate_limit_jobs(member)
    rule_key, _mitre = SCENARIOS[payload.scenario]
    rng = random.Random()
    with connect_postgres() as connection:
        ensure_settings(connection, member.org_id)
        site = connection.execute(
            "SELECT site_name, site_lat, site_lon FROM org_settings WHERE org_id = %s",
            (member.org_id,),
        ).fetchone()
        source = rng.choice(SIM_SOURCES)
        injected = 0
        if payload.scenario == "bruteforce":
            for _ in range(8):
                _sim_log(
                    connection,
                    member.org_id,
                    f"Failed password for admin from {source[0]} port {rng.randint(30000, 60000)} ssh2",
                    4,
                    "linux",
                )
                injected += 1
        elif payload.scenario == "port_scan":
            for port in rng.sample(range(1, 10000), 30):
                _sim_traffic(connection, member.org_id, site, source, "deny", port)
                injected += 1
        elif payload.scenario == "ips_threat":
            for _ in range(3):
                _sim_traffic(connection, member.org_id, site, source, "threat", 443)
                injected += 1
        elif payload.scenario == "config_change":
            _sim_log(
                connection,
                member.org_id,
                "%SYS-5-CONFIG_I: Configured from console by simulation on vty0",
                5,
                "cisco",
            )
            injected = 1
        else:
            indicator = connection.execute(
                "SELECT value FROM ioc_indicators WHERE org_id = %s ORDER BY created_at LIMIT 1",
                (member.org_id,),
            ).fetchone()
            if not indicator:
                raise HTTPException(
                    422, {"code": "no_ioc", "message": "Add an indicator first"}
                )
            _sim_log(
                connection,
                member.org_id,
                f"connection to {indicator[0]} observed (simulation)",
                4,
            )
            injected = 1
        connection.execute(
            """INSERT INTO simulation_runs (org_id, id, scenario, injected, started_by)
               VALUES (%s, %s, %s, %s, %s)""",
            (member.org_id, uuid4(), payload.scenario, injected, member.actor_id),
        )
    with connect_postgres() as connection:
        run_for_org(connection, member.org_id)
        detected = connection.execute(
            """SELECT id, title FROM incidents WHERE org_id = %s AND rule_key = %s AND simulated
               AND last_seen > clock_timestamp() - interval '2 minutes'
               ORDER BY last_seen DESC LIMIT 1""",
            (member.org_id, rule_key),
        ).fetchone()
    return {
        "scenario": payload.scenario,
        "injected": injected,
        "detected": bool(detected),
        "incident_id": detected[0] if detected else None,
        "rule": rule_key,
    }


@router.get("/simulations")
def list_simulations(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return rows(
            cursor,
            """SELECT s.scenario, s.injected, s.created_at, l.username AS started_by
               FROM simulation_runs s LEFT JOIN local_accounts l ON l.id = s.started_by
               WHERE s.org_id = %s ORDER BY s.created_at DESC LIMIT 20""",
            (member.org_id,),
        )


# ------------------------------------------------------------ ATT&CK coverage

TECHNIQUES = [
    (
        "TA0043",
        "Reconnaissance",
        "T1595",
        "Active Scanning",
        ["deny_spike_anomaly"],
        [],
    ),
    ("TA0007", "Discovery", "T1046", "Network Service Discovery", ["port_scan"], []),
    (
        "TA0001",
        "Initial Access",
        "T1190",
        "Exploit Public-Facing Application",
        ["ips_threat"],
        ["mysql", "mssql", "postgres", "redis", "mongodb", "elasticsearch"],
    ),
    (
        "TA0001",
        "Initial Access",
        "T1133",
        "External Remote Services",
        [],
        ["winbox", "routeros_api"],
    ),
    ("TA0006", "Credential Access", "T1110", "Brute Force", ["auth_bruteforce"], []),
    (
        "TA0006",
        "Credential Access",
        "T1557",
        "Adversary-in-the-Middle",
        [],
        ["http_admin", "tls_expired", "tls_expiring", "tls_self_signed"],
    ),
    (
        "TA0008",
        "Lateral Movement",
        "T1021",
        "Remote Services",
        [],
        ["telnet", "rdp", "smb", "vnc", "ssh_v1"],
    ),
    (
        "TA0009",
        "Collection",
        "T1602",
        "Data from Configuration Repository",
        [],
        ["snmp_v2c"],
    ),
    (
        "TA0005",
        "Defense Evasion",
        "T1562",
        "Impair Defenses",
        ["config_change"],
        ["no_logs"],
    ),
    (
        "TA0011",
        "Command and Control",
        "T1071",
        "Application Layer Protocol",
        ["ioc_match"],
        ["ftp"],
    ),
    ("TA0002", "Execution", "T1610", "Deploy Container", [], ["docker_api"]),
    (
        "TA0040",
        "Impact",
        "T1498",
        "Network Denial of Service",
        ["log_volume_anomaly"],
        [],
    ),
]


@router.get("/security/coverage")
def coverage(member: Member):
    with connect_postgres() as connection:
        effective = ensure_settings(connection, member.org_id)
        tested = {
            SCENARIOS[row[0]][0]
            for row in connection.execute(
                """SELECT DISTINCT scenario FROM simulation_runs WHERE org_id = %s
                   AND created_at > clock_timestamp() - interval '30 days'""",
                (member.org_id,),
            ).fetchall()
        }
        exposed = {
            row[0].split(":")[0]
            for row in connection.execute(
                "SELECT check_key FROM exposure_findings WHERE org_id = %s AND status = 'open'",
                (member.org_id,),
            ).fetchall()
        }
    return [
        {
            "tactic_id": tactic_id,
            "tactic": tactic,
            "technique": technique,
            "name": name,
            "detections": [key for key in rules if effective[key][0]],
            "validated": any(key in tested for key in rules),
            "exposure_checks": checks,
            "exposed": sorted(exposed.intersection(checks)),
        }
        for tactic_id, tactic, technique, name, rules, checks in TECHNIQUES
    ]


# ----------------------------------------------------------- settings and AI


class SecuritySettings(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    site_name: str = Field(min_length=1, max_length=80)
    site_lat: float = Field(ge=-90, le=90)
    site_lon: float = Field(ge=-180, le=180)
    ai_mode: Literal["off", "builtin", "ollama", "claude"]
    claude_consent: bool = False
    claude_budget_usd: float | None = Field(default=None, ge=0, le=10000)


@router.put("/security/settings")
def save_settings(payload: SecuritySettings, member: Admin):
    if payload.ai_mode == "claude":
        if not claude.configured():
            raise HTTPException(
                409,
                {
                    "code": "claude_key",
                    "message": "ANTHROPIC_API_KEY is not configured",
                },
            )
        if not payload.claude_consent:
            raise HTTPException(
                422,
                {
                    "code": "claude_consent",
                    "message": "Consent to external AI is required",
                },
            )
    with connect_postgres() as connection:
        ensure_settings(connection, member.org_id)
        connection.execute(
            """UPDATE org_settings SET site_name = %s, site_lat = %s, site_lon = %s, ai_mode = %s,
                   claude_budget_usd = coalesce(%s, claude_budget_usd),
                   claude_consent_at = CASE WHEN %s
                       THEN coalesce(claude_consent_at, clock_timestamp()) ELSE NULL END,
                   claude_consent_by = CASE WHEN %s
                       THEN coalesce(claude_consent_by, %s) ELSE NULL END
               WHERE org_id = %s""",
            (
                payload.site_name,
                payload.site_lat,
                payload.site_lon,
                payload.ai_mode,
                payload.claude_budget_usd,
                payload.claude_consent,
                payload.claude_consent,
                member.actor_id,
                member.org_id,
            ),
        )
    return payload


@router.get("/ai/status")
def ai_status(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        settings = ai_settings(connection, member.org_id)
        by_model = rows(
            cursor,
            """SELECT provider, coalesce(model, provider) AS model, tier, count(*) AS requests,
                      sum(input_tokens)::int AS input_tokens, sum(output_tokens)::int AS output_tokens,
                      sum(cache_read_tokens)::int AS cache_read_tokens,
                      sum(cost_usd)::float AS cost_usd
               FROM ai_usage WHERE org_id = %s
                 AND occurred_at >= date_trunc('month', clock_timestamp())
               GROUP BY 1, 2, 3 ORDER BY cost_usd DESC, requests DESC""",
            (member.org_id,),
        )
        recent = rows(
            cursor,
            """SELECT occurred_at, provider, model, tier, task, effort, status, reason,
                      cost_usd::float AS cost_usd, latency_ms
               FROM ai_usage WHERE org_id = %s ORDER BY id DESC LIMIT 15""",
            (member.org_id,),
        )
    models = claude.models()
    routing = []
    for tier in claude.TIERS:
        price = claude.PRICES.get(models[tier])
        routing.append(
            {
                "tier": tier,
                "model": models[tier],
                "effort": claude.EFFORT[tier],
                "input_per_mtok": price.input if price else None,
                "output_per_mtok": price.output if price else None,
            }
        )
    return {
        "mode": settings["ai_mode"],
        "role": member.role,
        "ollama": ai.ollama_status(),
        "claude": {
            "configured": claude.configured(),
            "consent_at": settings["claude_consent_at"],
            "budget_usd": settings["claude_budget_usd"],
            "month_spend_usd": round(settings["month_spend"], 4),
            "routing": routing,
        },
        "usage": by_model,
        "recent": recent,
    }


class AskInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    question: str = Field(min_length=3, max_length=1000)
    locale: Literal["uz", "en"] = "uz"


def posture_context(org_id) -> dict:
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return {
            "open_incidents": rows(
                cursor,
                """SELECT title, severity, rule_key, mitre, event_count, last_seen, simulated
                   FROM incidents WHERE org_id = %s AND status IN ('open', 'investigating')
                   ORDER BY last_seen DESC LIMIT 20""",
                (org_id,),
            ),
            "open_findings": {
                row["severity"]: row["n"]
                for row in rows(
                    cursor,
                    """SELECT severity, count(*) AS n FROM exposure_findings
                       WHERE org_id = %s AND status = 'open' GROUP BY 1""",
                    (org_id,),
                )
            },
            "top_blocked_countries": rows(
                cursor,
                """SELECT coalesce(src_country, '?') AS country, count(*) AS n FROM traffic_events
                   WHERE org_id = %s AND action <> 'allow'
                     AND received_at > clock_timestamp() - interval '24 hours'
                   GROUP BY 1 ORDER BY 2 DESC LIMIT 8""",
                (org_id,),
            ),
            "devices_down": rows(
                cursor,
                """SELECT device_name, opened_at FROM monitoring_alerts
                   WHERE org_id = %s AND resolved_at IS NULL LIMIT 20""",
                (org_id,),
            ),
        }


@router.post("/ai/ask")
def ask(payload: AskInput, member: Member):
    rate_limit_jobs(member)
    with connect_postgres() as connection:
        mode = ai_settings(connection, member.org_id)["ai_mode"]
    if mode == "off":
        raise HTTPException(
            409, {"code": "ai_off", "message": "AI analysis is turned off"}
        )
    context = posture_context(member.org_id)
    critical_open = any(
        item["severity"] in {"critical", "high"} and not item["simulated"]
        for item in context["open_incidents"]
    )
    result = run_ai(
        member,
        "ask",
        mode,
        payload.locale,
        user_message=ai.posture_user_message(payload.question, context),
        tier=claude.route(
            "ask", question=payload.question, critical_open=critical_open
        ),
        builtin=ai.builtin_posture(context, payload.locale),
        ollama_prompt=ai.posture_prompt(payload.question, context, payload.locale),
    )
    return {
        "answer": result["text"],
        **{k: v for k, v in result.items() if k != "text"},
    }


# ----------------------------------------------------------------- geo map


@router.get("/geo/traffic")
def geo_traffic(
    member: Member,
    minutes: Annotated[int, Query(ge=1, le=1440)] = 60,
    since: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 300,
):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        ensure_settings(connection, member.org_id)
        site = cursor.execute(
            "SELECT site_name, site_lat, site_lon FROM org_settings WHERE org_id = %s",
            (member.org_id,),
        ).fetchone()
        events = rows(
            cursor,
            """SELECT id, received_at, action, host(src) AS src, host(dst) AS dst, dst_port,
                      src_country, src_city, src_lat, src_lon, dst_country, dst_city,
                      dst_lat, dst_lon, vendor, simulated
               FROM traffic_events
               WHERE org_id = %s AND id > %s
                 AND received_at > clock_timestamp() - %s * interval '1 minute'
                 AND src_lat IS NOT NULL AND dst_lat IS NOT NULL
               ORDER BY id DESC LIMIT %s""",
            (member.org_id, since, minutes, limit),
        )
        summary = rows(
            cursor,
            """SELECT coalesce(CASE WHEN src_country IS NULL THEN dst_country ELSE src_country END, '—')
                          AS country,
                      max(CASE WHEN src_country IS NULL THEN dst_city ELSE src_city END) AS city,
                      count(*) FILTER (WHERE action = 'deny') AS deny,
                      count(*) FILTER (WHERE action = 'threat') AS threat,
                      count(*) FILTER (WHERE action = 'allow') AS allow, bool_and(simulated) AS simulated
               FROM traffic_events
               WHERE org_id = %s AND received_at > clock_timestamp() - %s * interval '1 minute'
               GROUP BY 1 ORDER BY count(*) DESC LIMIT 12""",
            (member.org_id, minutes),
        )
        totals = cursor.execute(
            """SELECT count(*) AS total,
                      count(*) FILTER (WHERE action = 'deny') AS deny,
                      count(*) FILTER (WHERE action = 'threat') AS threat,
                      count(*) FILTER (WHERE action = 'allow') AS allow,
                      count(*) FILTER (WHERE src_lat IS NULL OR dst_lat IS NULL) AS unlocated
               FROM traffic_events
               WHERE org_id = %s AND received_at > clock_timestamp() - %s * interval '1 minute'""",
            (member.org_id, minutes),
        ).fetchone()
    events.reverse()
    return {
        "site": site,
        "events": events,
        "countries": summary,
        "totals": totals,
        "geoip": geoip.database_info(),
        "generated_at": datetime.now().astimezone(),
    }
