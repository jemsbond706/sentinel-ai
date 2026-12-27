"""Vulnerability register: findings with CVSS, CVE and CWE, deduplicated by a stable fingerprint, each with
a remediation due date from a fixed SLA. Findings are entered by people for now; assessment adapters will
write the same schema later. Nothing here scans anything."""

import hashlib
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/vulnerabilities",
    tags=["vulnerabilities"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "in_progress", "accepted", "fixed", "false_positive"]
STATUSES: tuple[str, ...] = (
    "open",
    "in_progress",
    "accepted",
    "fixed",
    "false_positive",
)
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}
MAX_ACCEPTANCE_DAYS = 365
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CWE = re.compile(r"^CWE-\d{1,5}$")
CVSS_VECTOR = re.compile(r"^CVSS:(3\.[01]|4\.0)/[A-Z]{1,3}:[A-Z](/[A-Z]{1,3}:[A-Z])+$")
TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"in_progress", "accepted", "fixed", "false_positive"}),
    "in_progress": frozenset({"open", "accepted", "fixed", "false_positive"}),
    "accepted": frozenset({"open", "in_progress", "fixed"}),
    "fixed": frozenset({"open"}),
    "false_positive": frozenset({"open"}),
}
NOTE_REQUIRED = frozenset({"accepted", "fixed", "false_positive"})


class VulnerabilityInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    remediation: str = Field(default="", max_length=4000)
    severity: Severity | None = None
    cvss: Decimal | None = Field(
        default=None, ge=Decimal("0.1"), le=Decimal("10.0"), decimal_places=1
    )
    cvss_vector: str | None = Field(default=None, max_length=200)
    cve: list[str] = Field(default_factory=list, max_length=20)
    cwe: str | None = Field(default=None, max_length=12)
    asset_id: UUID | None = None


class StatusInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Status
    note: str = Field(default="", max_length=2000)
    accepted_until: datetime | None = None


def problem(status: int, code: str, value: str = "") -> HTTPException:
    return HTTPException(status, {"code": code, "value": value[:100]})


def severity_from_cvss(score: Decimal) -> str:
    """CVSS v3/v4 qualitative rating (0.1–3.9 low, 4.0–6.9 medium, 7.0–8.9 high, 9.0–10 critical)."""
    if score >= Decimal("9.0"):
        return "critical"
    if score >= Decimal("7.0"):
        return "high"
    if score >= Decimal("4.0"):
        return "medium"
    return "low"


def normalize_cves(values: list[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        cve = value.strip().upper()
        if not CVE.match(cve):
            raise problem(422, "invalid_cve", cve)
        if cve not in result:
            result.append(cve)
    return sorted(result)


def fingerprint(
    title: str, cves: list[str], cwe: str | None, asset_id: UUID | None
) -> str:
    """Stable identity of a finding: the same issue on the same asset is one row, however often it is reported."""
    basis = "|".join(
        [
            ",".join(cves) if cves else " ".join(title.lower().split()),
            cwe or "",
            str(asset_id or ""),
        ]
    )
    return hashlib.sha256(basis.encode()).hexdigest()


def due(severity: str, start: datetime) -> datetime:
    return start + timedelta(days=SLA_DAYS[severity])


FIELDS = """v.id, v.seq, v.title, v.description, v.remediation, v.severity, v.cvss::float AS cvss,
    v.cvss_vector, v.cve, v.cwe, v.asset_id, v.source, v.status, v.accepted_until, v.due_at, v.occurrences,
    v.first_seen, v.last_seen, v.resolved_at, v.updated_at, a.name AS asset_name,
    host(a.address) AS asset_address, creator.username AS created_by, owner.username AS assignee,
    (SELECT coalesce(array_agg(k.cve ORDER BY k.cve), '{}') FROM kev k WHERE k.cve = ANY(v.cve)) AS kev,
    (SELECT bool_or(k.ransomware) FROM kev k WHERE k.cve = ANY(v.cve)) AS kev_ransomware,
    (SELECT max(e.score)::float FROM epss e WHERE e.cve = ANY(v.cve)) AS epss,
    (SELECT max(e.percentile)::float FROM epss e WHERE e.cve = ANY(v.cve)) AS epss_percentile"""
JOINS = """LEFT JOIN assets a ON a.org_id = v.org_id AND a.id = v.asset_id
    LEFT JOIN local_accounts creator ON creator.id = v.created_by
    LEFT JOIN local_accounts owner ON owner.id = v.assignee_id"""


def shaped(row: dict, now: datetime) -> dict:
    active = row["status"] in ("open", "in_progress")
    acceptance_expired = (
        row["status"] == "accepted"
        and row["accepted_until"] is not None
        and row["accepted_until"] <= now
    )
    return {
        **row,
        "ref": f"VULN-{row['seq']:04d}",
        "overdue": (active or acceptance_expired) and row["due_at"] <= now,
        "acceptance_expired": acceptance_expired,
    }


def fetch(connection, org_id: UUID, vulnerability_id: UUID) -> dict:
    with connection.cursor(row_factory=dict_row) as cursor:
        row = cursor.execute(
            f"SELECT {FIELDS} FROM vulnerabilities v {JOINS} WHERE v.org_id = %s AND v.id = %s",
            (org_id, vulnerability_id),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Vulnerability not found")
    return shaped(row, datetime.now(UTC))


def event(connection, member, vulnerability_id, kind, detail=""):
    connection.execute(
        """INSERT INTO vulnerability_events (org_id, vulnerability_id, actor_id, kind, detail)
           VALUES (%s, %s, %s, %s, %s)""",
        (member.org_id, vulnerability_id, member.actor_id, kind, detail[:2000]),
    )


def record(
    connection,
    member,
    *,
    title: str,
    description: str,
    remediation: str,
    severity: str,
    cvss: Decimal | None,
    cvss_vector: str | None,
    cves: list[str],
    cwe: str | None,
    asset_id: UUID | None,
    source: str = "manual",
) -> tuple[UUID, bool]:
    """Insert a finding, or count one more occurrence of the same finding. Returns (id, duplicate)."""
    digest = fingerprint(title, cves, cwe, asset_id)
    now = datetime.now(UTC)
    if (
        asset_id
        and not connection.execute(
            "SELECT 1 FROM assets WHERE org_id = %s AND id = %s",
            (member.org_id, asset_id),
        ).fetchone()
    ):
        raise problem(404, "asset_not_found")
    existing = connection.execute(
        """UPDATE vulnerabilities SET last_seen = %s, occurrences = occurrences + 1, updated_at = %s
           WHERE org_id = %s AND fingerprint = %s RETURNING id""",
        (now, now, member.org_id, digest),
    ).fetchone()
    if existing:
        event(connection, member, existing[0], "seen_again", source)
        return existing[0], True
    vulnerability_id = uuid4()
    connection.execute(
        """INSERT INTO vulnerabilities (org_id, id, fingerprint, title, description, remediation, severity,
               cvss, cvss_vector, cve, cwe, asset_id, due_at, created_by, first_seen, last_seen, source)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            member.org_id,
            vulnerability_id,
            digest,
            title,
            description,
            remediation,
            severity,
            cvss,
            cvss_vector,
            cves,
            cwe,
            asset_id,
            due(severity, now),
            member.actor_id,
            now,
            now,
            source,
        ),
    )
    event(connection, member, vulnerability_id, "created", severity)
    return vulnerability_id, False


@router.get("")
def list_vulnerabilities(
    member: Member,
    status: Status | None = None,
    severity: Severity | None = None,
    asset_id: UUID | None = None,
    active: bool = False,
    limit: int = Query(default=300, ge=1, le=500),
):
    now = datetime.now(UTC)
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        rows = cursor.execute(
            f"""SELECT {FIELDS} FROM vulnerabilities v {JOINS}
                WHERE v.org_id = %s AND (%s::text IS NULL OR v.status = %s)
                  AND (%s::text IS NULL OR v.severity = %s)
                  AND (%s::uuid IS NULL OR v.asset_id = %s::uuid)
                  AND (NOT %s OR v.status IN ('open', 'in_progress'))
                ORDER BY (v.status NOT IN ('open', 'in_progress')),
                         NOT EXISTS (SELECT 1 FROM kev k WHERE k.cve = ANY(v.cve)),
                         array_position(ARRAY['critical','high','medium','low'], v.severity),
                         v.cvss DESC NULLS LAST, v.due_at
                LIMIT %s""",
            (
                member.org_id,
                status,
                status,
                severity,
                severity,
                asset_id,
                asset_id,
                active,
                limit,
            ),
        ).fetchall()
        summary = cursor.execute(
            """SELECT
                 count(*) FILTER (WHERE status IN ('open', 'in_progress')) AS active,
                 count(*) FILTER (WHERE status IN ('open', 'in_progress') AND severity = 'critical') AS critical,
                 count(*) FILTER (WHERE status IN ('open', 'in_progress') AND severity = 'high') AS high,
                 count(*) FILTER (WHERE status IN ('open', 'in_progress') AND severity = 'medium') AS medium,
                 count(*) FILTER (WHERE status IN ('open', 'in_progress') AND severity = 'low') AS low,
                 count(*) FILTER (WHERE status IN ('open', 'in_progress') AND due_at <= now()) AS overdue,
                 count(*) FILTER (WHERE status = 'accepted') AS accepted,
                 count(*) FILTER (WHERE status = 'fixed' AND resolved_at >= now() - interval '30 days') AS fixed_30d,
                 count(*) FILTER (WHERE status IN ('open', 'in_progress')
                                    AND EXISTS (SELECT 1 FROM kev k WHERE k.cve = ANY(vulnerabilities.cve))) AS exploited
               FROM vulnerabilities WHERE org_id = %s""",
            (member.org_id,),
        ).fetchone()
        people = cursor.execute(
            """SELECT a.username FROM memberships m JOIN local_accounts a ON a.id = m.account_id
               WHERE m.org_id = %s AND NOT a.disabled ORDER BY 1 LIMIT 500""",
            (member.org_id,),
        ).fetchall()
    return {
        "members": [p["username"] for p in people] if member.role == "admin" else [],
        "vulnerabilities": [shaped(r, now) for r in rows],
        "stats": summary,
        "sla_days": SLA_DAYS,
        "role": member.role,
    }


@router.post("", status_code=201)
def create_vulnerability(payload: VulnerabilityInput, member: Admin):
    cves = normalize_cves(payload.cve)
    cwe = payload.cwe.upper() if payload.cwe else None
    if cwe and not CWE.match(cwe):
        raise problem(422, "invalid_cwe", cwe)
    if payload.cvss_vector and not CVSS_VECTOR.match(payload.cvss_vector):
        raise problem(422, "invalid_cvss_vector")
    if payload.cvss is None and payload.severity is None:
        raise problem(422, "severity_required")
    # A CVSS score, when present, decides the severity: the rating is not a matter of opinion.
    severity = (
        severity_from_cvss(payload.cvss)
        if payload.cvss is not None
        else payload.severity
    )
    with connect_postgres() as connection:
        vulnerability_id, duplicate = record(
            connection,
            member,
            title=payload.title,
            description=payload.description,
            remediation=payload.remediation,
            severity=severity,
            cvss=payload.cvss,
            cvss_vector=payload.cvss_vector,
            cves=cves,
            cwe=cwe,
            asset_id=payload.asset_id,
        )
        created = fetch(connection, member.org_id, vulnerability_id)
    if duplicate:
        return {**created, "duplicate": True}
    write_event(
        member.org_id,
        "vulns",
        "vulnerability.created",
        f"{created['ref']} recorded ({severity}{f', CVSS {payload.cvss}' if payload.cvss else ''}): {payload.title[:80]}",
        level="security" if severity in ("high", "critical") else "info",
        actor=member.username,
        details={
            "vulnerability": created["ref"],
            "severity": severity,
            "cve": ",".join(cves)[:200],
        },
    )
    return {**created, "duplicate": False}


@router.get("/{vulnerability_id}")
def get_vulnerability(vulnerability_id: UUID, member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        found = fetch(connection, member.org_id, vulnerability_id)
        events = cursor.execute(
            """SELECT e.id, e.kind, e.detail, e.occurred_at, acc.username AS actor
               FROM vulnerability_events e LEFT JOIN local_accounts acc ON acc.id = e.actor_id
               WHERE e.org_id = %s AND e.vulnerability_id = %s ORDER BY e.id""",
            (member.org_id, vulnerability_id),
        ).fetchall()
    return {
        "vulnerability": found,
        "events": events,
        "transitions": sorted(TRANSITIONS[found["status"]], key=STATUSES.index),
        "role": member.role,
    }


class AssigneeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str | None = Field(default=None, max_length=64)


@router.put("/{vulnerability_id}/assignee", status_code=204)
def assign(vulnerability_id: UUID, payload: AssigneeInput, member: Admin) -> None:
    """Name who has to fix the finding. Only people of the same organization can be named."""
    with connect_postgres() as connection:
        person = None
        if payload.username:
            row = connection.execute(
                """SELECT a.id FROM local_accounts a JOIN memberships m ON m.account_id = a.id
                   WHERE m.org_id = %s AND a.username = %s AND NOT a.disabled""",
                (member.org_id, payload.username),
            ).fetchone()
            if not row:
                raise problem(422, "unknown_person")
            person = row[0]
        changed = connection.execute(
            "UPDATE vulnerabilities SET assignee_id = %s, updated_at = now() WHERE org_id = %s AND id = %s",
            (person, member.org_id, vulnerability_id),
        ).rowcount
        if not changed:
            raise HTTPException(404, "Vulnerability not found")
        event(connection, member, vulnerability_id, "assigned", payload.username or "-")


@router.post("/{vulnerability_id}/status")
def change_status(vulnerability_id: UUID, payload: StatusInput, member: Admin):
    now = datetime.now(UTC)
    accepted_until = None
    if payload.status in NOTE_REQUIRED and len(payload.note) < 3:
        raise problem(422, "note_required")
    if payload.status == "accepted":
        if payload.accepted_until is None:
            raise problem(422, "acceptance_period_required")
        accepted_until = (
            payload.accepted_until
            if payload.accepted_until.tzinfo
            else payload.accepted_until.replace(tzinfo=UTC)
        )
        if not now < accepted_until <= now + timedelta(days=MAX_ACCEPTANCE_DAYS):
            raise problem(422, "invalid_acceptance_period")
    with connect_postgres() as connection:
        row = connection.execute(
            """SELECT status, severity, seq FROM vulnerabilities
               WHERE org_id = %s AND id = %s FOR UPDATE""",
            (member.org_id, vulnerability_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Vulnerability not found")
        current, severity, seq = row
        if payload.status not in TRANSITIONS[current]:
            raise problem(409, "invalid_transition", f"{current}->{payload.status}")
        resolved = payload.status in ("fixed", "false_positive")
        reopened = payload.status == "open" and current in ("fixed", "false_positive")
        connection.execute(
            """UPDATE vulnerabilities SET status = %s, updated_at = %s, accepted_until = %s,
                   resolved_at = CASE WHEN %s THEN %s ELSE NULL END,
                   due_at = CASE WHEN %s THEN %s ELSE due_at END
               WHERE org_id = %s AND id = %s""",
            (
                payload.status,
                now,
                accepted_until,
                resolved,
                now,
                reopened,
                due(severity, now),
                member.org_id,
                vulnerability_id,
            ),
        )
        detail = f"{current}->{payload.status}"
        if accepted_until:
            detail += f" until {accepted_until.date().isoformat()}"
        event(
            connection,
            member,
            vulnerability_id,
            "status",
            f"{detail}: {payload.note}" if payload.note else detail,
        )
        updated = fetch(connection, member.org_id, vulnerability_id)
    write_event(
        member.org_id,
        "vulns",
        "vulnerability.status",
        f"VULN-{seq:04d} {current} → {payload.status}",
        level="warning" if payload.status == "accepted" else "info",
        actor=member.username,
        details={"vulnerability": f"VULN-{seq:04d}", "status": payload.status},
    )
    return updated
