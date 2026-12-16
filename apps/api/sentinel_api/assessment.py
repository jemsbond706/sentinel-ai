"""Continuous security assessment (Red Team).

Every inventory device, phone and AI asset is re-assessed on a schedule (and right after anything about it
changes), so a newly added system is covered on the next cycle without anyone remembering to start a check.
The assessment is built from what Nazar already knows -- monitoring, SNMP facts, open vulnerabilities, attacks
in the SIEM, AI events -- plus an expert profile a person records (versions, open ports, a short checklist).

Nazar never logs in to a device and never probes it here. Active testing stays in the scope-gated tools
(web checks, pentest engagements). Each finding carries a stable code; the web shows what it means and how to
fix it. A finding that is no longer true on the next cycle is closed automatically: that is the re-verification.
"""

import re
import time
from datetime import UTC, date, datetime, timedelta
from ipaddress import ip_address
from typing import Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

INTERVAL = timedelta(minutes=10)
WEIGHT = {"critical": 40, "high": 15, "medium": 5, "low": 1}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
MAX_MOBILE = 2000

DEVICE_CLASSES = (
    "server",
    "workstation",
    "network",
    "firewall",
    "iot",
    "camera",
    "printer",
    "storage",
    "other",
)
IOT_CLASSES = {"iot", "camera", "printer"}
DEVICE_FACTS = {
    "default_password",
    "internet_exposed",
    "segmented",
    "backup",
    "mfa_admin",
    "edr",
    "disk_encryption",
    "users_are_admin",
    "vendor_support",
    "p2p_cloud",
    "logging",
}
MOBILE_FACTS = {
    "screen_lock",
    "encryption",
    "rooted",
    "unknown_sources",
    "usb_debugging",
    "mdm",
    "adb_network",
    "play_protect",
}

# Oldest major version that still receives security updates. Review every year (last review: 2026-12).
MOBILE_MIN_SUPPORTED = {"android": 14, "ios": 18}

# (pattern over "os os_version firmware sys_descr", lower case) -> (product, end of support). Vendor dates.
END_OF_LIFE = [
    (r"windows\s*xp", "Windows XP", "2014-04-08"),
    (r"windows\s*vista", "Windows Vista", "2017-04-11"),
    (r"windows\s*7\b", "Windows 7", "2020-01-14"),
    (r"windows\s*8(\.1)?\b", "Windows 8.1", "2023-01-10"),
    (r"windows\s*10\b", "Windows 10", "2025-10-14"),
    (r"server\s*2003", "Windows Server 2003", "2015-07-14"),
    (r"server\s*2008", "Windows Server 2008", "2020-01-14"),
    (r"server\s*2012", "Windows Server 2012", "2023-10-10"),
    (r"centos(\s*linux)?\s*(release\s*)?[678]\b", "CentOS 6/7/8", "2024-06-30"),
    (r"ubuntu\s*(14|16|18)\.04", "Ubuntu 14.04-18.04", "2023-05-31"),
    (r"ubuntu\s*20\.04", "Ubuntu 20.04", "2025-05-31"),
    (r"debian\s*(gnu/linux\s*)?(8|9|10)\b", "Debian 8-10", "2024-06-30"),
    (r"esxi\s*6\.\d", "VMware ESXi 6.x", "2022-10-15"),
    (r"esxi\s*7\.0", "VMware ESXi 7.0", "2025-10-02"),
    (r"ios\s*(software)?[^\n]{0,30}version\s*12\.", "Cisco IOS 12.x", "2016-01-01"),
]

# port -> (code, severity, label, classes where the port is expected and not flagged)
RISKY_PORTS = {
    23: ("telnet_open", "high", "Telnet", set()),
    21: ("ftp_open", "medium", "FTP", {"storage"}),
    2375: ("docker_api_open", "critical", "Docker API", set()),
    5555: ("adb_open", "high", "Android Debug Bridge", set()),
    5900: ("vnc_open", "high", "VNC", set()),
    3389: ("rdp_open", "medium", "RDP", set()),
    445: ("smb_open", "medium", "SMB", {"server", "storage"}),
    6379: ("database_open", "high", "Redis", set()),
    27017: ("database_open", "high", "MongoDB", set()),
    9200: ("database_open", "high", "Elasticsearch", set()),
    1883: ("mqtt_plain", "medium", "MQTT", set()),
    1900: ("upnp_open", "medium", "UPnP", set()),
    554: ("rtsp_open", "low", "RTSP", set()),
    161: (
        "snmp_open",
        "low",
        "SNMP",
        {"network", "firewall", "server", "printer", "storage"},
    ),
}

CATEGORY_OF_KIND = {"mobile": "mobile", "ai_asset": "ai", "org": "org"}


def category_of_asset(device_class: str | None) -> str:
    return "iot" if device_class in IOT_CLASSES else "infra"


def finding(code: str, severity: str, evidence: str = "") -> tuple[str, str, str]:
    return code, severity, evidence[:300]


def end_of_life(text: str) -> tuple[str, str] | None:
    lowered = text.lower()
    for pattern, product, until in END_OF_LIFE:
        if re.search(pattern, lowered):
            return product, until
    return None


# ---------- checks (pure: data in, findings out) ----------


def check_asset(
    asset: dict, profile: dict | None, ctx: dict, today: date
) -> list[tuple[str, str, str]]:
    found = []
    device_class = (profile or {}).get("device_class") or {
        "router": "network",
        "switch": "network",
        "firewall": "firewall",
        "server": "server",
        "vm": "server",
    }.get(asset["kind"], "other")
    facts = (profile or {}).get("facts") or {}
    if not profile:
        found.append(finding("not_profiled", "low"))
    last = ctx.get("last_sample")
    if last is None:
        found.append(finding("not_monitored", "low"))
    elif last < datetime.now(UTC) - timedelta(days=1):
        found.append(
            finding("not_monitored", "low", f"last check {last.date().isoformat()}")
        )
    snmp = ctx.get("snmp")
    if snmp:
        if snmp.get("version") == "v2c":
            found.append(finding("snmp_v2c", "medium", "SNMP v2c"))
        if snmp.get("error") == "auth":
            found.append(finding("snmp_auth_failed", "low"))
    text = " ".join(
        str(v)
        for v in (
            (profile or {}).get("os"),
            (profile or {}).get("os_version"),
            (profile or {}).get("firmware"),
            (snmp or {}).get("sys_descr"),
        )
        if v
    )
    eol = end_of_life(text) if text else None
    if eol and date.fromisoformat(eol[1]) <= today:
        found.append(
            finding("end_of_life", "high", f"{eol[0]}: support ended {eol[1]}")
        )
    updated = (profile or {}).get("last_update")
    if updated and (today - updated).days > 365:
        found.append(
            finding("stale_updates", "medium", f"last update {updated.isoformat()}")
        )
    flagged = set()
    for port in (profile or {}).get("open_ports") or []:
        rule = RISKY_PORTS.get(port)
        if rule and device_class not in rule[3] and rule[0] not in flagged:
            flagged.add(rule[0])
            found.append(finding(rule[0], rule[1], f"{rule[2]} ({port}/tcp)"))
    ports = set((profile or {}).get("open_ports") or [])
    if (
        80 in ports
        and 443 not in ports
        and device_class
        in ("network", "firewall", "iot", "camera", "printer", "storage")
    ):
        found.append(finding("admin_http", "low", "HTTP 80 without HTTPS 443"))
    if facts.get("default_password") is True:
        found.append(finding("default_password", "critical"))
    if facts.get("internet_exposed") is True:
        found.append(
            finding(
                "internet_exposed",
                "high"
                if device_class in IOT_CLASSES | {"network", "storage"}
                else "medium",
            )
        )
    if device_class in IOT_CLASSES and facts.get("segmented") is False:
        found.append(finding("not_segmented", "medium"))
    if device_class in IOT_CLASSES and facts.get("vendor_support") is False:
        found.append(finding("vendor_unsupported", "high"))
    if device_class in IOT_CLASSES and facts.get("p2p_cloud") is True:
        found.append(finding("p2p_cloud", "medium"))
    if (
        device_class in ("server", "network", "firewall", "storage")
        and facts.get("backup") is False
    ):
        found.append(finding("no_backup", "medium"))
    if (
        device_class in ("server", "network", "firewall", "storage")
        and facts.get("mfa_admin") is False
    ):
        found.append(finding("no_admin_mfa", "medium"))
    if device_class in ("server", "workstation") and facts.get("edr") is False:
        found.append(finding("no_edr", "high"))
    if device_class == "workstation" and facts.get("disk_encryption") is False:
        found.append(finding("no_disk_encryption", "medium"))
    if device_class == "workstation" and facts.get("users_are_admin") is True:
        found.append(finding("users_are_admin", "medium"))
    if facts.get("logging") is False:
        found.append(finding("no_logging", "low"))
    vulns = ctx.get("vulns") or {}
    if vulns.get("overdue"):
        found.append(
            finding(
                "vulns_overdue", "critical", f"{vulns['overdue']} past the fix deadline"
            )
        )
    elif vulns.get("severe"):
        found.append(
            finding("vulns_open", "high", f"{vulns['severe']} critical/high open")
        )
    attacks = ctx.get("attacks") or 0
    if attacks:
        found.append(
            finding("under_attack", "high", f"{attacks} severe attack event(s) in 24 h")
        )
    try:
        if ip_address(str(asset["address"])).is_global:
            found.append(finding("public_address", "low", str(asset["address"])))
    except ValueError:
        pass
    return found


def major(version: str) -> int | None:
    match = re.match(r"\s*(\d{1,3})", version or "")
    return int(match.group(1)) if match else None


def check_mobile(device: dict, today: date) -> list[tuple[str, str, str]]:
    found = []
    facts = device.get("facts") or {}
    minimum = MOBILE_MIN_SUPPORTED.get(device["platform"])
    version = major(device.get("os_version") or "")
    if minimum and version is not None and version < minimum:
        found.append(
            finding(
                "mobile_os_unsupported",
                "high",
                f"{device['platform']} {device['os_version']} (minimum {minimum})",
            )
        )
    if not device.get("os_version"):
        found.append(finding("mobile_unknown_version", "low"))
    patch = device.get("patch_level")
    if patch:
        age = (today - patch).days
        if age > 180:
            found.append(
                finding(
                    "mobile_patch_old",
                    "high",
                    f"security patch {patch.isoformat()} ({age} days)",
                )
            )
        elif age > 90:
            found.append(
                finding(
                    "mobile_patch_old",
                    "medium",
                    f"security patch {patch.isoformat()} ({age} days)",
                )
            )
    if facts.get("rooted") is True:
        found.append(finding("mobile_rooted", "critical"))
    if facts.get("screen_lock") is False:
        found.append(finding("mobile_no_lock", "high"))
    if facts.get("encryption") is False:
        found.append(finding("mobile_no_encryption", "high"))
    if facts.get("adb_network") is True:
        found.append(finding("mobile_adb_network", "high"))
    if facts.get("unknown_sources") is True:
        found.append(finding("mobile_unknown_sources", "medium"))
    if facts.get("usb_debugging") is True:
        found.append(finding("mobile_usb_debugging", "medium"))
    if device["platform"] == "android" and facts.get("play_protect") is False:
        found.append(finding("mobile_no_play_protect", "medium"))
    if facts.get("mdm") is False:
        found.append(finding("mobile_no_mdm", "low"))
    return found


def check_ai_asset(asset: dict, ctx: dict) -> list[tuple[str, str, str]]:
    found = []
    sensitive = asset["data_access"] in ("confidential", "personal")
    if not asset["approved"]:
        found.append(finding("ai_shadow", "high", asset.get("provider") or ""))
    if sensitive and asset["kind"] in ("cloud_service", "ai_api"):
        found.append(
            finding(
                "ai_sensitive_cloud",
                "medium" if asset["approved"] else "high",
                asset["data_access"],
            )
        )
    endpoint = (asset.get("endpoint") or "").strip().lower()
    if endpoint.startswith("http://") and not re.match(
        r"http://(localhost|127\.|\[::1\])", endpoint
    ):
        found.append(finding("ai_plain_http", "medium", asset["endpoint"][:120]))
    if asset["kind"] in ("agent", "mcp_server") and sensitive:
        found.append(finding("ai_excessive_agency", "medium", asset["data_access"]))
    if not (asset.get("owner") or "").strip():
        found.append(finding("ai_no_owner", "low"))
    threats = ctx.get("threats") or 0
    if threats:
        found.append(
            finding(
                "ai_open_threats", "high", f"{threats} open high/critical AI event(s)"
            )
        )
    return found


def check_org(ctx: dict) -> list[tuple[str, str, str]]:
    found = []
    if ctx.get("ai_assets") and ctx.get("firewall_mode", "monitor") in (
        "monitor",
        "alert",
    ):
        found.append(
            finding(
                "ai_firewall_passive",
                "medium",
                f"AI Firewall mode: {ctx.get('firewall_mode', 'monitor')}",
            )
        )
    return found


def risk_of(findings: list[tuple[str, str, str]]) -> int:
    return min(100, sum(WEIGHT[severity] for _, severity, _ in findings))


# ---------- the cycle ----------


def gather(connection, org_id: UUID) -> list[dict]:
    """Every subject with its findings. One pass over the organization's data."""
    today = datetime.now(UTC).date()
    with connection.cursor(row_factory=dict_row) as cursor:
        assets = cursor.execute(
            """SELECT a.id, a.name, a.address, a.kind, p.device_class, p.os, p.os_version, p.firmware, p.last_update,
                      p.open_ports, p.facts, (p.asset_id IS NOT NULL) AS profiled,
                      (SELECT max(observed_at) FROM monitoring_samples m WHERE m.org_id = a.org_id AND m.asset_id = a.id) AS last_sample,
                      s.version AS snmp_version, s.error AS snmp_error, s.sys_descr
               FROM assets a
               LEFT JOIN device_profiles p ON p.org_id = a.org_id AND p.asset_id = a.id
               LEFT JOIN asset_snmp_facts s ON s.org_id = a.org_id AND s.asset_id = a.id
               WHERE a.org_id = %s""",
            (org_id,),
        ).fetchall()
        vulns = {
            r["asset_id"]: r
            for r in cursor.execute(
                """SELECT asset_id,
                          count(*) FILTER (WHERE severity IN ('critical', 'high')) AS severe,
                          count(*) FILTER (WHERE due_at < now()) AS overdue
                   FROM vulnerabilities WHERE org_id = %s AND asset_id IS NOT NULL AND status IN ('open', 'in_progress')
                   GROUP BY asset_id""",
                (org_id,),
            ).fetchall()
        }
        attacks = {
            str(r["dst_ip"]): r["n"]
            for r in cursor.execute(
                """SELECT dst_ip, count(*) AS n FROM security_events
                   WHERE org_id = %s AND family = 'attack' AND severity IN ('critical', 'high')
                     AND occurred_at > now() - interval '24 hours' AND dst_ip IS NOT NULL
                   GROUP BY dst_ip""",
                (org_id,),
            ).fetchall()
        }
        mobiles = cursor.execute(
            "SELECT id, name, platform, os_version, patch_level, facts FROM mobile_devices WHERE org_id = %s",
            (org_id,),
        ).fetchall()
        ai_assets = cursor.execute(
            """SELECT id, name, kind, provider, owner, endpoint, data_access, approved,
                      (SELECT count(*) FROM ai_events e WHERE e.org_id = x.org_id AND e.ai_asset_id = x.id
                         AND e.status = 'open' AND e.severity IN ('high', 'critical') AND NOT e.is_demo) AS threats
               FROM ai_assets x WHERE org_id = %s""",
            (org_id,),
        ).fetchall()
        policy = cursor.execute(
            "SELECT mode FROM ai_firewall_policy WHERE org_id = %s", (org_id,)
        ).fetchone()
    subjects = []
    for a in assets:
        profile = None
        if a["profiled"]:
            profile = {
                k: a[k]
                for k in (
                    "device_class",
                    "os",
                    "os_version",
                    "firmware",
                    "last_update",
                    "open_ports",
                    "facts",
                )
            }
        ctx = {
            "last_sample": a["last_sample"],
            "snmp": {
                "version": a["snmp_version"],
                "error": a["snmp_error"],
                "sys_descr": a["sys_descr"],
            }
            if a["snmp_version"]
            else None,
            "vulns": vulns.get(a["id"]),
            "attacks": attacks.get(str(a["address"]), 0),
        }
        found = check_asset(a, profile, ctx, today)
        subjects.append(
            {
                "kind": "asset",
                "key": str(a["id"]),
                "name": a["name"],
                "profiled": a["profiled"],
                "category": category_of_asset(a["device_class"]),
                "findings": found,
            }
        )
    for m in mobiles:
        subjects.append(
            {
                "kind": "mobile",
                "key": str(m["id"]),
                "name": m["name"],
                "profiled": True,
                "category": "mobile",
                "findings": check_mobile(m, today),
            }
        )
    for x in ai_assets:
        subjects.append(
            {
                "kind": "ai_asset",
                "key": str(x["id"]),
                "name": x["name"],
                "profiled": True,
                "category": "ai",
                "findings": check_ai_asset(x, {"threats": x["threats"]}),
            }
        )
    org_findings = check_org(
        {
            "ai_assets": len(ai_assets),
            "firewall_mode": policy["mode"] if policy else "monitor",
        }
    )
    subjects.append(
        {
            "kind": "org",
            "key": "org",
            "name": "Organization",
            "profiled": True,
            "category": "org",
            "findings": org_findings,
        }
    )
    return subjects


def run(connection, org_id: UUID) -> dict:
    """Assess everything now and store the result: new findings open, gone ones close, deleted subjects vanish."""
    started = time.monotonic()
    now = datetime.now(UTC)
    subjects = gather(connection, org_id)
    opened = []
    with connection.transaction():
        for s in subjects:
            connection.execute(
                """INSERT INTO assessment_subjects (org_id, kind, subject_key, name, category, risk, profiled,
                                                    first_assessed_at, last_assessed_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (org_id, kind, subject_key) DO UPDATE SET
                     name = EXCLUDED.name, category = EXCLUDED.category, risk = EXCLUDED.risk,
                     profiled = EXCLUDED.profiled, last_assessed_at = EXCLUDED.last_assessed_at""",
                (
                    org_id,
                    s["kind"],
                    s["key"],
                    s["name"][:160],
                    s["category"],
                    risk_of(s["findings"]),
                    s["profiled"],
                    now,
                    now,
                ),
            )
            for code, severity, evidence in s["findings"]:
                row = connection.execute(
                    """INSERT INTO assessment_findings (org_id, kind, subject_key, code, category, severity, evidence,
                                                        first_seen, last_seen)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (org_id, kind, subject_key, code) DO UPDATE SET
                         severity = EXCLUDED.severity, evidence = EXCLUDED.evidence, category = EXCLUDED.category,
                         last_seen = EXCLUDED.last_seen,
                         reopened = assessment_findings.reopened + (assessment_findings.status = 'resolved')::int,
                         first_seen = CASE WHEN assessment_findings.status = 'resolved' THEN EXCLUDED.first_seen
                                           ELSE assessment_findings.first_seen END,
                         status = 'open', resolved_at = NULL
                       RETURNING (first_seen = %s) AS is_new""",
                    (
                        org_id,
                        s["kind"],
                        s["key"],
                        code,
                        s["category"],
                        severity,
                        evidence,
                        now,
                        now,
                        now,
                    ),
                ).fetchone()
                if row[0] and severity in ("critical", "high"):
                    opened.append((s, code, severity))
        resolved = connection.execute(
            """UPDATE assessment_findings SET status = 'resolved', resolved_at = %s
               WHERE org_id = %s AND status = 'open' AND last_seen < %s""",
            (now, org_id, now),
        ).rowcount
        keys = [(s["kind"], s["key"]) for s in subjects]
        connection.execute(
            """DELETE FROM assessment_subjects WHERE org_id = %s
               AND (kind, subject_key) NOT IN (SELECT * FROM unnest(%s::text[], %s::text[]))""",
            (org_id, [k for k, _ in keys], [v for _, v in keys]),
        )
        new_count = sum(len(s["findings"]) for s in subjects)
        connection.execute(
            """INSERT INTO assessment_state (org_id, last_run_at, duration_ms, subjects, opened, resolved)
               VALUES (%s, %s, %s, %s, %s, %s)
               ON CONFLICT (org_id) DO UPDATE SET last_run_at = EXCLUDED.last_run_at, duration_ms = EXCLUDED.duration_ms,
                 subjects = EXCLUDED.subjects, opened = EXCLUDED.opened, resolved = EXCLUDED.resolved""",
            (
                org_id,
                now,
                int((time.monotonic() - started) * 1000),
                len(subjects),
                new_count,
                resolved,
            ),
        )
    for s, code, severity in opened[:20]:
        write_event(
            org_id,
            "security",
            "assessment.finding",
            f"New {severity} finding on {s['name']}: {code}",
            level="security",
            details={"kind": s["kind"], "subject": s["key"], "code": code},
        )
    return {
        "subjects": len(subjects),
        "open": new_count,
        "resolved": resolved,
        "new_severe": len(opened),
    }


def run_due(connection) -> int:
    """Called by the agent loop: assess each organization whose last cycle is older than INTERVAL."""
    rows = connection.execute(
        """SELECT o.id FROM organizations o LEFT JOIN assessment_state s ON s.org_id = o.id
           WHERE s.last_run_at IS NULL OR s.last_run_at < now() - %s""",
        (INTERVAL,),
    ).fetchall()
    done = 0
    for (org_id,) in rows:
        try:
            run(connection, org_id)
            done += 1
        except psycopg.Error:
            connection.rollback()
    return done


# ---------- API ----------

router = APIRouter(
    prefix="/assessment",
    tags=["assessment"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)


def problem(status: int, code: str):
    return HTTPException(status, {"code": code})


def clean_facts(values: dict, allowed: set[str]) -> dict:
    unknown = set(values) - allowed
    if unknown:
        raise ValueError(f"unknown facts: {', '.join(sorted(unknown))}")
    return {k: v for k, v in values.items() if v is not None}


class ProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    device_class: Literal[DEVICE_CLASSES]  # type: ignore[valid-type]
    os: str = Field(default="", max_length=80)
    os_version: str = Field(default="", max_length=80)
    firmware: str = Field(default="", max_length=80)
    last_update: date | None = None
    open_ports: list[int] = Field(default_factory=list, max_length=64)
    facts: dict[str, bool | None] = Field(default_factory=dict)
    notes: str = Field(default="", max_length=2000)

    @field_validator("open_ports")
    @classmethod
    def ports(cls, values: list[int]) -> list[int]:
        if any(not 0 < p < 65536 for p in values):
            raise ValueError("ports are 1-65535")
        return sorted(set(values))

    @field_validator("facts")
    @classmethod
    def facts_known(cls, values: dict) -> dict:
        return clean_facts(values, DEVICE_FACTS)


class MobileInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=2, max_length=120)
    owner: str = Field(default="", max_length=120)
    platform: Literal["android", "ios", "other"]
    model: str = Field(default="", max_length=80)
    os_version: str = Field(default="", max_length=40, pattern=r"^[0-9A-Za-z.\- ]*$")
    patch_level: date | None = None
    facts: dict[str, bool | None] = Field(default_factory=dict)
    notes: str = Field(default="", max_length=2000)

    @field_validator("facts")
    @classmethod
    def facts_known(cls, values: dict) -> dict:
        return clean_facts(values, MOBILE_FACTS)


def unavailable(error: psycopg.Error):
    return HTTPException(503, "Service temporarily unavailable")


@router.get("")
def overview(member: Member, limit: int = Query(default=200, ge=1, le=1000)) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            state = cursor.execute(
                "SELECT * FROM assessment_state WHERE org_id = %s", (member.org_id,)
            ).fetchone()
            if state is None:
                run(connection, member.org_id)
                state = cursor.execute(
                    "SELECT * FROM assessment_state WHERE org_id = %s", (member.org_id,)
                ).fetchone()
            subjects = cursor.execute(
                """SELECT s.kind, s.subject_key AS key, s.name, s.category, s.risk, s.profiled, s.first_assessed_at,
                          s.last_assessed_at,
                          count(f.id) FILTER (WHERE f.status = 'open') AS open,
                          count(f.id) FILTER (WHERE f.status = 'open' AND f.severity = 'critical') AS critical,
                          count(f.id) FILTER (WHERE f.status = 'open' AND f.severity = 'high') AS high
                   FROM assessment_subjects s
                   LEFT JOIN assessment_findings f ON f.org_id = s.org_id AND f.kind = s.kind AND f.subject_key = s.subject_key
                   WHERE s.org_id = %s AND NOT (s.kind = 'org' AND s.risk = 0)
                   GROUP BY s.kind, s.subject_key, s.name, s.category, s.risk, s.profiled, s.first_assessed_at, s.last_assessed_at
                   ORDER BY s.risk DESC, s.name LIMIT %s""",
                (member.org_id, limit),
            ).fetchall()
            matrix = cursor.execute(
                """SELECT category, severity, count(*) AS n FROM assessment_findings
                   WHERE org_id = %s AND status = 'open' GROUP BY category, severity""",
                (member.org_id,),
            ).fetchall()
            changes = cursor.execute(
                """SELECT f.kind, f.subject_key AS key, s.name, f.code, f.severity, f.status, f.evidence,
                          greatest(f.first_seen, coalesce(f.resolved_at, f.first_seen)) AS at
                   FROM assessment_findings f JOIN assessment_subjects s USING (org_id, kind, subject_key)
                   WHERE f.org_id = %s ORDER BY greatest(f.first_seen, f.resolved_at) DESC NULLS LAST LIMIT 30""",
                (member.org_id,),
            ).fetchall()
            totals = cursor.execute(
                """SELECT count(*) FILTER (WHERE kind <> 'org') AS subjects,
                          count(*) FILTER (WHERE kind <> 'org' AND first_assessed_at > now() - interval '7 days') AS new_7d,
                          count(*) FILTER (WHERE kind = 'asset') AS assets,
                          count(*) FILTER (WHERE kind = 'asset' AND profiled) AS profiled
                   FROM assessment_subjects WHERE org_id = %s""",
                (member.org_id,),
            ).fetchone()
            resolved_7d = cursor.execute(
                """SELECT count(*) FROM assessment_findings
                   WHERE org_id = %s AND status = 'resolved' AND resolved_at > now() - interval '7 days'""",
                (member.org_id,),
            ).fetchone()["count"]
    except psycopg.Error as error:
        raise unavailable(error) from error
    return {
        "state": state,
        "subjects": subjects,
        "matrix": matrix,
        "changes": changes,
        "totals": {**totals, "resolved_7d": resolved_7d},
        "interval_minutes": int(INTERVAL.total_seconds() // 60),
        "role": member.role,
    }


@router.post("/run")
def run_now(member: Admin) -> dict:
    try:
        with connect_postgres() as connection:
            last = connection.execute(
                "SELECT last_run_at FROM assessment_state WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()
            if last and last[0] > datetime.now(UTC) - timedelta(seconds=20):
                raise problem(429, "too_soon")
            result = run(connection, member.org_id)
    except psycopg.Error as error:
        raise unavailable(error) from error
    write_event(
        member.org_id,
        "security",
        "assessment.run",
        "Assessment run on request",
        actor=member.username,
    )
    return result


SUBJECT_KINDS = ("asset", "mobile", "ai_asset", "org")


@router.get("/subjects/{kind}/{key}")
def subject(kind: Literal[SUBJECT_KINDS], key: str, member: Member) -> dict:  # type: ignore[valid-type]
    if kind != "org":
        try:
            UUID(key)
        except ValueError as error:
            raise problem(404, "not_found") from error
    elif key != "org":
        raise problem(404, "not_found")
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            row = cursor.execute(
                "SELECT * FROM assessment_subjects WHERE org_id = %s AND kind = %s AND subject_key = %s",
                (member.org_id, kind, key),
            ).fetchone()
            details = None
            if kind == "asset":
                details = cursor.execute(
                    """SELECT a.id, a.name, host(a.address) AS address, a.kind, p.device_class, p.os, p.os_version,
                              p.firmware, p.last_update, p.open_ports, p.facts, p.notes, p.updated_at,
                              acc.username AS updated_by, s.sys_descr, s.version AS snmp_version
                       FROM assets a LEFT JOIN device_profiles p ON p.org_id = a.org_id AND p.asset_id = a.id
                       LEFT JOIN local_accounts acc ON acc.id = p.updated_by
                       LEFT JOIN asset_snmp_facts s ON s.org_id = a.org_id AND s.asset_id = a.id
                       WHERE a.org_id = %s AND a.id = %s""",
                    (member.org_id, key),
                ).fetchone()
            elif kind == "mobile":
                details = cursor.execute(
                    """SELECT id, name, owner, platform, model, os_version, patch_level, facts, notes, updated_at
                       FROM mobile_devices WHERE org_id = %s AND id = %s""",
                    (member.org_id, key),
                ).fetchone()
            elif kind == "ai_asset":
                details = cursor.execute(
                    """SELECT id, name, kind, provider, owner, endpoint, data_access, approved
                       FROM ai_assets WHERE org_id = %s AND id = %s""",
                    (member.org_id, key),
                ).fetchone()
            if kind != "org" and details is None:
                raise problem(404, "not_found")
            findings = cursor.execute(
                """SELECT id, code, category, severity, status, evidence, first_seen, last_seen, resolved_at, reopened
                   FROM assessment_findings WHERE org_id = %s AND kind = %s AND subject_key = %s
                   ORDER BY status, CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
                            first_seen DESC""",
                (member.org_id, kind, key),
            ).fetchall()
    except psycopg.Error as error:
        raise unavailable(error) from error
    if details:
        for field in ("id",):
            if field in details:
                details[field] = str(details[field])
    return {
        "kind": kind,
        "key": key,
        "subject": row,
        "details": details,
        "findings": findings,
        "role": member.role,
    }


@router.put("/profiles/{asset_id}")
def save_profile(asset_id: UUID, payload: ProfileInput, member: Admin) -> dict:
    try:
        with connect_postgres() as connection:
            exists = connection.execute(
                "SELECT name FROM assets WHERE org_id = %s AND id = %s",
                (member.org_id, asset_id),
            ).fetchone()
            if not exists:
                raise problem(404, "not_found")
            connection.execute(
                """INSERT INTO device_profiles (org_id, asset_id, device_class, os, os_version, firmware, last_update,
                                                open_ports, facts, notes, updated_by, updated_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, clock_timestamp())
                   ON CONFLICT (org_id, asset_id) DO UPDATE SET device_class = EXCLUDED.device_class, os = EXCLUDED.os,
                     os_version = EXCLUDED.os_version, firmware = EXCLUDED.firmware, last_update = EXCLUDED.last_update,
                     open_ports = EXCLUDED.open_ports, facts = EXCLUDED.facts, notes = EXCLUDED.notes,
                     updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at""",
                (
                    member.org_id,
                    asset_id,
                    payload.device_class,
                    payload.os,
                    payload.os_version,
                    payload.firmware,
                    payload.last_update,
                    payload.open_ports,
                    Jsonb(payload.facts),
                    payload.notes,
                    member.actor_id,
                ),
            )
            connection.commit()
            result = run(connection, member.org_id)
    except psycopg.Error as error:
        raise unavailable(error) from error
    write_event(
        member.org_id,
        "security",
        "assessment.profile",
        f"Device profile saved: {exists[0]}",
        actor=member.username,
    )
    return result


@router.post("/mobile", status_code=201)
def create_mobile(payload: MobileInput, member: Admin) -> dict:
    device_id = uuid4()
    try:
        with connect_postgres() as connection:
            count = connection.execute(
                "SELECT count(*) FROM mobile_devices WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()[0]
            if count >= MAX_MOBILE:
                raise problem(409, "too_many")
            try:
                connection.execute(
                    """INSERT INTO mobile_devices (org_id, id, name, owner, platform, model, os_version, patch_level,
                                                   facts, notes, created_by)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    (
                        member.org_id,
                        device_id,
                        payload.name,
                        payload.owner,
                        payload.platform,
                        payload.model,
                        payload.os_version,
                        payload.patch_level,
                        Jsonb(payload.facts),
                        payload.notes,
                        member.actor_id,
                    ),
                )
            except psycopg.errors.UniqueViolation as error:
                raise problem(409, "name_taken") from error
            connection.commit()
            run(connection, member.org_id)
    except psycopg.Error as error:
        raise unavailable(error) from error
    write_event(
        member.org_id,
        "security",
        "assessment.mobile",
        f"Phone added for assessment: {payload.name}",
        actor=member.username,
    )
    return {"id": str(device_id)}


@router.put("/mobile/{device_id}")
def update_mobile(device_id: UUID, payload: MobileInput, member: Admin) -> dict:
    try:
        with connect_postgres() as connection:
            try:
                updated = connection.execute(
                    """UPDATE mobile_devices SET name = %s, owner = %s, platform = %s, model = %s, os_version = %s,
                         patch_level = %s, facts = %s, notes = %s, updated_at = clock_timestamp()
                       WHERE org_id = %s AND id = %s""",
                    (
                        payload.name,
                        payload.owner,
                        payload.platform,
                        payload.model,
                        payload.os_version,
                        payload.patch_level,
                        Jsonb(payload.facts),
                        payload.notes,
                        member.org_id,
                        device_id,
                    ),
                ).rowcount
            except psycopg.errors.UniqueViolation as error:
                raise problem(409, "name_taken") from error
            if not updated:
                raise problem(404, "not_found")
            connection.commit()
            result = run(connection, member.org_id)
    except psycopg.Error as error:
        raise unavailable(error) from error
    return result


@router.delete("/mobile/{device_id}", status_code=204)
def delete_mobile(device_id: UUID, member: Admin) -> None:
    try:
        with connect_postgres() as connection:
            name = connection.execute(
                "DELETE FROM mobile_devices WHERE org_id = %s AND id = %s RETURNING name",
                (member.org_id, device_id),
            ).fetchone()
            if not name:
                raise problem(404, "not_found")
            connection.commit()
            run(connection, member.org_id)
    except psycopg.Error as error:
        raise unavailable(error) from error
    write_event(
        member.org_id,
        "security",
        "assessment.mobile",
        f"Phone removed from assessment: {name[0]}",
        actor=member.username,
    )
