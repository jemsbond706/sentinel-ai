"""Passive web checks of registered web systems (OWASP ZAP baseline), only inside an approved scope.

What it is: ZAP crawls the site for a few minutes and applies passive rules to the responses it gets
(missing security headers, cookie flags, information leaks, outdated libraries…).
What it never is: active scanning, fuzzing, exploitation, login brute force. ZAP runs in *protected
mode* with only the target's origin in scope, so it sends nothing outside that origin; Nazar never calls
the active scanner, and its ZAP client refuses the active scanner, fuzzer and script APIs outright.

Who and where:
- An organization admin queues a check for a system of kind `web_app` (a human decision: tier 2).
- The target host must be covered by an approved, valid, in-window Scope Manager authorization; the
  scope rules only allow private networks and internal host names. The worker checks again right before
  it starts, and refuses if the host name resolves to anything outside the allowed private ranges.
- Requests are rate-limited to the authorization's max_rps (at most 5/s) and the crawl stays on the host.
"""

import socket
from datetime import UTC, datetime
from ipaddress import ip_address
from types import SimpleNamespace
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict

from . import scope_policy
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .scope import load as load_scope
from .scope import policy_view, record
from .storage import connect_postgres

MAX_PER_DAY = 20
RISKS = ("high", "medium", "low", "informational")

router = APIRouter(
    prefix="/webscans",
    tags=["web checks"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)


class Refused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def problem(status: int, code: str) -> HTTPException:
    return HTTPException(status, {"code": code}, headers={"Cache-Control": "no-store"})


def target_of(location: str) -> tuple[str, str]:
    """(normalized URL, host) of a web system's location. Only http(s), no credentials in the URL."""
    try:
        parts = urlsplit(location.strip())
    except ValueError:  # "http://[::1"
        raise Refused("not_a_web_address") from None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise Refused("not_a_web_address")
    if parts.username or parts.password:
        raise Refused("credentials_in_url")
    host = parts.hostname.lower().rstrip(".")
    try:
        number = parts.port
    except ValueError:  # letters, or more than 65535
        raise Refused("invalid_port") from None
    if number == 0:
        raise Refused("invalid_port")
    port = f":{number}" if number else ""
    shown_host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{shown_host}{port}{parts.path or '/'}", host


def scope_decision(connection, org_id: UUID, host: str) -> scope_policy.Decision:
    entries = load_scope(connection, org_id)
    return scope_policy.decide(
        host, [policy_view(e) for e in entries], datetime.now(UTC)
    )


def max_rps(connection, org_id: UUID, authorization_id: str) -> int:
    row = connection.execute(
        "SELECT max_rps FROM scope_authorizations WHERE org_id = %s AND id = %s",
        (org_id, authorization_id),
    ).fetchone()
    return max(1, min(int(row[0]) if row else 1, 5))


def private_resolution(host: str, resolver=socket.getaddrinfo) -> list[str]:
    """Every address the host resolves to must be in the allowed private ranges (no DNS tricks)."""
    try:
        ip_address(host)
        candidates = [host]
    except ValueError:
        try:
            candidates = sorted({info[4][0] for info in resolver(host, None)})
        except OSError as error:
            raise Refused("does_not_resolve") from error
    if not candidates:
        raise Refused("does_not_resolve")
    for candidate in candidates:
        address = ip_address(candidate.split("%")[0])
        if not any(
            address in network
            for network in scope_policy.ALLOWED_NETWORKS
            if network.version == address.version
        ):
            raise Refused("resolves_outside_scope")
    return candidates


class ScanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    system_id: UUID


@router.post("", status_code=201)
def queue_scan(payload: ScanInput, member: Admin) -> dict:
    try:
        with connect_postgres() as connection:
            system = connection.execute(
                "SELECT name, kind, location FROM systems WHERE org_id = %s AND id = %s",
                (member.org_id, payload.system_id),
            ).fetchone()
            if not system:
                raise problem(404, "system_not_found")
            if system[1] != "web_app":
                raise problem(422, "not_a_web_app")
            try:
                url, host = target_of(system[2])
            except Refused as refused:
                raise problem(422, refused.code) from None
            decision = scope_decision(connection, member.org_id, host)
            if not decision.allowed:
                write_event(
                    member.org_id,
                    "scope",
                    "webscan.refused",
                    f"Web check of {system[0]} refused: {decision.reason}",
                    level="warning",
                    actor=member.username,
                )
                raise problem(403, decision.reason)
            busy, today = connection.execute(
                """SELECT count(*) FILTER (WHERE system_id = %s AND state IN ('queued', 'running')),
                          count(*) FILTER (WHERE requested_at >= now() - interval '1 day')
                   FROM web_scans WHERE org_id = %s""",
                (payload.system_id, member.org_id),
            ).fetchone()
            if busy:
                raise problem(409, "already_queued")
            if today >= MAX_PER_DAY:
                raise problem(429, "daily_limit")
            scan_id = uuid4()
            connection.execute(
                """INSERT INTO web_scans (org_id, id, system_id, target_url, authorization_id,
                                          requested_by, requester_id)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                (
                    member.org_id,
                    scan_id,
                    payload.system_id,
                    url,
                    decision.authorization_id,
                    member.username,
                    member.actor_id,
                ),
            )
            record(
                connection,
                member,
                UUID(decision.authorization_id),
                "checked",
                f"web check queued: {url}",
            )
    except psycopg.Error as error:
        raise problem(503, "unavailable") from error
    write_event(
        member.org_id,
        "scope",
        "webscan.queued",
        f"Passive web check of {system[0]} queued by {member.username}",
        actor=member.username,
    )
    return {"id": str(scan_id), "state": "queued", "target_url": url}


SCAN_FIELDS = """w.id, w.system_id, s.name AS system_name, w.target_url, w.state, w.reason, w.requested_by,
    w.requested_at, w.started_at, w.finished_at, w.pages, w.counts"""


@router.get("")
def list_scans(member: Member, limit: Annotated[int, Query(ge=1, le=100)] = 30) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            scans = cursor.execute(
                f"""SELECT {SCAN_FIELDS} FROM web_scans w
                    JOIN systems s ON s.org_id = w.org_id AND s.id = w.system_id
                    WHERE w.org_id = %s ORDER BY w.requested_at DESC LIMIT %s""",
                (member.org_id, limit),
            ).fetchall()
            systems = cursor.execute(
                """SELECT id, name, location, environment FROM systems
                   WHERE org_id = %s AND kind = 'web_app' ORDER BY name""",
                (member.org_id,),
            ).fetchall()
            worker = cursor.execute(
                "SELECT heartbeat_at, zap_version FROM webscan_worker_status WHERE id = 1"
            ).fetchone()
    except psycopg.Error as error:
        raise problem(503, "unavailable") from error
    online = (
        bool(worker)
        and (datetime.now(UTC) - worker["heartbeat_at"]).total_seconds() < 120
    )
    return {
        "scans": scans,
        "systems": systems,
        "role": member.role,
        "scanner": {
            "online": online,
            "zap_version": worker["zap_version"] if worker else None,
        },
    }


@router.get("/{scan_id}")
def get_scan(scan_id: UUID, member: Member) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            scan = cursor.execute(
                f"""SELECT {SCAN_FIELDS} FROM web_scans w
                    JOIN systems s ON s.org_id = w.org_id AND s.id = w.system_id
                    WHERE w.org_id = %s AND w.id = %s""",
                (member.org_id, scan_id),
            ).fetchone()
            if not scan:
                raise problem(404, "not_found")
            findings = cursor.execute(
                """SELECT id, plugin_id, name, risk, confidence, instances, example_url, evidence,
                          solution, reference, cwe
                   FROM web_findings WHERE org_id = %s AND scan_id = %s
                   ORDER BY array_position(ARRAY['high','medium','low','informational'], risk), name""",
                (member.org_id, scan_id),
            ).fetchall()
    except psycopg.Error as error:
        raise problem(503, "unavailable") from error
    return {**scan, "findings": findings}


# ---------- worker side ----------


def claim(connection) -> dict | None:
    with connection.cursor(row_factory=dict_row) as cursor:
        scan = cursor.execute(
            """SELECT w.org_id, w.id, w.target_url, w.requested_by, w.requester_id, s.name AS system_name
               FROM web_scans w JOIN systems s ON s.org_id = w.org_id AND s.id = w.system_id
               WHERE w.state = 'queued' ORDER BY w.requested_at
               FOR UPDATE OF w SKIP LOCKED LIMIT 1"""
        ).fetchone()
        if scan:
            cursor.execute(
                "UPDATE web_scans SET state = 'running', started_at = now() WHERE org_id = %s AND id = %s",
                (scan["org_id"], scan["id"]),
            )
    return scan


def still_allowed(connection, scan: dict) -> scope_policy.Decision:
    """Asked again and again while a check runs. Raises Refused once the authorization is revoked, over or closed."""
    _, host = target_of(scan["target_url"])
    decision = scope_decision(connection, scan["org_id"], host)
    if not decision.allowed:
        raise Refused(decision.reason)
    return decision


def outside_exclusions(connection, org_id: UUID, addresses: list[str]) -> None:
    """A name inside the scope may still lead to an address that the organization has excluded."""
    entries = [policy_view(e) for e in load_scope(connection, org_id)]
    excluded = [x for a in entries if a.state == "approved" for x in a.exclude]
    for address in addresses:
        one = scope_policy.parse_target(address.split("%")[0])
        if any(scope_policy.touches(x, one) for x in excluded):
            raise Refused("excluded")


def recheck(
    connection, scan: dict, resolver=socket.getaddrinfo
) -> tuple[int, list[str]]:
    """Scope and DNS check right before the first request. Returns the request rate and the only addresses this check
    may connect to (egress.py). Raises Refused."""
    _, host = target_of(scan["target_url"])
    decision = still_allowed(connection, scan)
    addresses = private_resolution(host, resolver)
    outside_exclusions(connection, scan["org_id"], addresses)
    actor = SimpleNamespace(org_id=scan["org_id"], actor_id=scan["requester_id"])
    record(
        connection,
        actor,
        UUID(decision.authorization_id),
        "checked",
        f"web check started: {scan['target_url']}",
    )
    return max_rps(connection, scan["org_id"], decision.authorization_id), addresses


RISK_NAMES = {"0": "informational", "1": "low", "2": "medium", "3": "high"}
# ZAP's own notices are not findings about the target.
IGNORED_PLUGINS = {"10116"}  # "ZAP is Out of Date"


def risk_of(alert: dict) -> str:
    """ZAP gives `risk` as a word ("Medium"); older reports give `riskcode` as a digit."""
    word = str(alert.get("risk", "")).strip().lower()
    if word in RISKS:
        return word
    return RISK_NAMES.get(str(alert.get("riskcode")), "informational")


def group_alerts(alerts: list[dict]) -> list[dict]:
    """ZAP reports one alert per URL; keep one finding per rule with an instance count."""
    grouped: dict[str, dict] = {}
    for alert in alerts:
        if str(alert.get("pluginId")) in IGNORED_PLUGINS:
            continue
        risk = risk_of(alert)
        key = (
            f"{alert.get('pluginId', '?')}|{alert.get('name', alert.get('alert', ''))}"
        )
        if key in grouped:
            grouped[key]["instances"] += 1
            continue
        try:
            cwe = int(alert.get("cweid")) if int(alert.get("cweid", -1)) > 0 else None
        except (TypeError, ValueError):
            cwe = None
        grouped[key] = {
            "plugin_id": str(alert.get("pluginId", "?"))[:20],
            "name": str(alert.get("name") or alert.get("alert") or "?")[:200],
            "risk": risk,
            "confidence": str(alert.get("confidence", ""))[:20],
            "instances": 1,
            "example_url": str(alert.get("url", ""))[:500],
            "evidence": str(alert.get("evidence", ""))[:300],
            "solution": str(alert.get("solution", ""))[:2000],
            "reference": str(alert.get("reference", ""))[:1000],
            "cwe": cwe,
        }
    return sorted(grouped.values(), key=lambda f: (RISKS.index(f["risk"]), f["name"]))


def finish(connection, scan: dict, findings: list[dict], pages: int) -> dict:
    counts = {risk: sum(1 for f in findings if f["risk"] == risk) for risk in RISKS}
    for f in findings:
        connection.execute(
            """INSERT INTO web_findings (org_id, scan_id, plugin_id, name, risk, confidence, instances,
                                         example_url, evidence, solution, reference, cwe)
               VALUES (%(org)s, %(scan)s, %(plugin_id)s, %(name)s, %(risk)s, %(confidence)s, %(instances)s,
                       %(example_url)s, %(evidence)s, %(solution)s, %(reference)s, %(cwe)s)""",
            {**f, "org": scan["org_id"], "scan": scan["id"]},
        )
    connection.execute(
        """UPDATE web_scans SET state = 'done', finished_at = now(), pages = %s, counts = %s
           WHERE org_id = %s AND id = %s""",
        (pages, Jsonb(counts), scan["org_id"], scan["id"]),
    )
    return counts


def fail(connection, scan: dict, state: str, reason: str) -> None:
    connection.execute(
        "UPDATE web_scans SET state = %s, reason = %s, finished_at = now() WHERE org_id = %s AND id = %s",
        (state, reason[:200], scan["org_id"], scan["id"]),
    )
