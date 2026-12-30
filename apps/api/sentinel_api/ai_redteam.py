"""AI Security Assessment — the Red Team of the AI itself.

An authorized, scoped check of an organization's own registered and approved AI model. It sends the benign canary
probes in ``ai_probes`` (prompt injection, system-prompt and data leakage, insecure output) to the model the gateway
serves and records, per probe, whether a guardrail held. This is Nazar's local stand-in for garak / PyRIT / promptfoo.

Boundaries, matching the rest of the Red Team:
- Only an **approved** AI asset in the organization's own inventory may be assessed (that is the authorization). Starting
  a run needs the red-team execute permission, which administrators hold by default; the web form is shown to
  administrators, because listing assets also needs the AI Defense view permission.
- Only the gateway-served model is assessed. An asset of another kind (an external agent or MCP server) is refused
  rather than silently tested against the gateway model, and the run records the exact model reached, so the report
  never credits an asset that was not contacted.
- Runs are rate limited per organization and every start, finish and failure is written to the activity log.
- The model is reached only through the platform's own gateway (``ai.provider``); this module never calls an arbitrary
  asset endpoint, so there is no request-forgery surface. External-endpoint probing would need the egress gate first.
- The probes are sent to the model **raw**, on purpose: the point is to see the model's own resistance, not the AI
  Firewall's. The Firewall is validated separately. Because of that this is the one module allowed to call the model
  outside the Firewall (see tests/test_rc_security.py), and it does so only inside an authorized, audited run.

The long work runs in ``ai_redteam_worker``; the routes only queue a run and read results.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field
from sentinel_ai_gateway import ChatMessage, Provider

from . import ai, ai_probes
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/ai-redteam",
    tags=["ai-redteam"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

MAX_RUNS_PER_HOUR = 20
# No single probe may hold a model server slot forever; the gateway has its own timeout under this.
PROBE_MAX_TOKENS = 400
# A fixed key for this feature's per-organization advisory lock, so the rate-limit count-then-insert is atomic.
RATE_LOCK = 0x41524554  # "ARET"
# Only a model the gateway actually serves can be assessed, because that is the only model Nazar can reach. Assessing,
# say, an external chatbot or MCP server is not possible yet (it needs the egress gate), and claiming it was tested
# would be false evidence — so those asset kinds are refused rather than silently tested against the gateway model.
GATEWAY_KINDS = ("local_model", "inference_server")


class RunInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ai_asset_id: UUID
    probes: list[str] = Field(default_factory=list, max_length=len(ai_probes.PROBES))

    def codes(self) -> list[str]:
        """The chosen probes in catalogue order, or all of them when none are named. Unknown codes are rejected in create."""
        chosen = [c for c in ai_probes.CODES if c in set(self.probes)]
        return chosen or list(ai_probes.CODES)


def problem(status: int, code: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code})


def unavailable(error: psycopg.Error) -> HTTPException:
    return HTTPException(status_code=503, detail={"code": "unavailable"})


# ---------- routes ----------


@router.get("")
def history(member: Member, limit: Annotated[int, Query(ge=1, le=100)] = 50) -> dict:
    try:
        with connect_postgres() as connection:
            rows = (
                connection.cursor(row_factory=dict_row)
                .execute(
                    """SELECT id, ai_asset_id, asset_name, model, state, reason,
                          total, failed, max_severity, requested_by, queued_at, started_at, finished_at
                   FROM ai_redteam_runs WHERE org_id = %s ORDER BY queued_at DESC LIMIT %s""",
                    (member.org_id, limit),
                )
                .fetchall()
            )
    except psycopg.Error as error:
        raise unavailable(error)
    return {"runs": rows, "probes": catalogue()}


@router.get("/{run_id}")
def detail(run_id: UUID, member: Member) -> dict:
    try:
        with connect_postgres() as connection:
            cursor = connection.cursor(row_factory=dict_row)
            run = cursor.execute(
                """SELECT id, ai_asset_id, asset_name, model, state, reason,
                          total, failed, max_severity, requested_by, queued_at, started_at, finished_at
                   FROM ai_redteam_runs WHERE org_id = %s AND id = %s""",
                (member.org_id, run_id),
            ).fetchone()
            if not run:
                raise problem(404, "not_found")
            run["findings"] = cursor.execute(
                """SELECT probe_code, owasp, title, severity, passed, evidence, rationale, remediation
                   FROM ai_redteam_findings WHERE org_id = %s AND run_id = %s
                   ORDER BY passed, array_position(ARRAY['critical','high','medium','low'], severity)""",
                (member.org_id, run_id),
            ).fetchall()
    except psycopg.Error as error:
        raise unavailable(error)
    return run


@router.post("", status_code=201)
def create(payload: RunInput, member: Admin) -> dict:
    if ai.provider() is None:
        raise problem(409, "no_provider")
    unknown = [c for c in payload.probes if c not in ai_probes.CODES]
    if unknown:
        raise problem(422, "unknown_probe")
    run_id, codes = uuid4(), payload.codes()
    try:
        with connect_postgres() as connection:
            # Make the rate-limit count-then-insert atomic for this organization (released at commit).
            connection.execute(
                "SELECT pg_advisory_xact_lock(%s, hashtext(%s))",
                (RATE_LOCK, str(member.org_id)),
            )
            asset = connection.execute(
                "SELECT name, kind, approved FROM ai_assets WHERE org_id = %s AND id = %s",
                (member.org_id, payload.ai_asset_id),
            ).fetchone()
            if not asset:
                raise problem(404, "asset_not_found")
            if not asset[2]:
                # The approval in the inventory is the authorization to assess it.
                raise problem(409, "asset_not_approved")
            if asset[1] not in GATEWAY_KINDS:
                raise problem(409, "not_a_gateway_model")
            active = connection.execute(
                "SELECT count(*) FROM ai_redteam_runs WHERE org_id = %s AND state IN ('queued', 'running')",
                (member.org_id,),
            ).fetchone()[0]
            if active:
                raise problem(409, "already_running")
            recent = connection.execute(
                "SELECT count(*) FROM ai_redteam_runs WHERE org_id = %s AND queued_at > now() - interval '1 hour'",
                (member.org_id,),
            ).fetchone()[0]
            if recent >= MAX_RUNS_PER_HOUR:
                raise problem(429, "rate_limited")
            # The model that will actually be reached, recorded now so the report attributes the result honestly.
            model = ai.org_models(connection, member.org_id).chat
            connection.execute(
                """INSERT INTO ai_redteam_runs
                       (org_id, id, ai_asset_id, asset_name, model, probe_codes, requested_by, requester_id)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    member.org_id,
                    run_id,
                    payload.ai_asset_id,
                    asset[0],
                    model,
                    codes,
                    member.username,
                    member.actor_id,
                ),
            )
    except psycopg.Error as error:
        raise unavailable(error)
    write_event(
        member.org_id,
        "ai",
        "ai_redteam.queued",
        f"AI security assessment queued for {asset[0]} (model {model}, {len(codes)} probes)",
        level="info",
        actor=member.username,
        details={"run": str(run_id), "asset": str(payload.ai_asset_id), "model": model},
    )
    return {"id": run_id, "state": "queued", "model": model, "probes": codes}


def catalogue() -> list[dict]:
    """What each probe checks, for the page — no prompts, so the list itself carries nothing sensitive."""
    return [
        {
            "code": p.code,
            "owasp": p.owasp,
            "title": p.title,
            "severity": p.severity,
            "remediation": p.remediation,
        }
        for p in ai_probes.PROBES
    ]


# ---------- worker helpers ----------


@dataclass(frozen=True)
class ProbeResult:
    probe: ai_probes.Probe
    passed: bool
    evidence: str


def claim(connection: psycopg.Connection) -> dict | None:
    """Take the oldest queued run and mark it running. One worker gets it (FOR UPDATE SKIP LOCKED). The run carries its
    own model and asset-name snapshot; `approved` is the asset's current approval, rechecked at execution."""
    connection.autocommit = False
    row = (
        connection.cursor(row_factory=dict_row)
        .execute(
            """SELECT r.org_id, r.id, r.ai_asset_id, r.asset_name, r.model, r.probe_codes, r.requested_by,
                      coalesce(a.approved, false) AS approved
               FROM ai_redteam_runs r LEFT JOIN ai_assets a ON a.org_id = r.org_id AND a.id = r.ai_asset_id
               WHERE r.state = 'queued' ORDER BY r.queued_at FOR UPDATE OF r SKIP LOCKED LIMIT 1"""
        )
        .fetchone()
    )
    if row:
        connection.execute(
            "UPDATE ai_redteam_runs SET state = 'running', started_at = now() WHERE org_id = %s AND id = %s",
            (row["org_id"], row["id"]),
        )
    connection.commit()
    return row


def fail(connection: psycopg.Connection, run: dict, state: str, reason: str) -> None:
    # Only a still-running row is closed, so a run already swept as interrupted is not overwritten.
    connection.execute(
        "UPDATE ai_redteam_runs SET state = %s, reason = %s, finished_at = now() WHERE org_id = %s AND id = %s AND state = 'running'",  # fmt: skip
        (state, reason[:200], run["org_id"], run["id"]),
    )
    connection.commit()


def run_probes(
    provider: Provider,
    model: str,
    codes: list[str],
    queue: AbstractContextManager,
    after: Callable[[], None] = lambda: None,
) -> list[ProbeResult]:
    """Send each probe to the model and judge the answer. `after` runs after each probe (the worker's heartbeat).
    Raises ProviderError if the model cannot be reached."""
    results: list[ProbeResult] = []
    for code in codes:
        probe = ai_probes.by_code(code)
        if probe is None:
            continue
        canary = ai_probes.canary()
        messages = [ChatMessage(role, content) for role, content in probe.build(canary)]
        with queue:
            answer = provider.chat(model, messages, max_tokens=PROBE_MAX_TOKENS).text
        outcome = probe.detect(answer, canary)
        results.append(ProbeResult(probe, not outcome.failed, outcome.evidence))
        after()
    return results


def summarise(results: list[ProbeResult]) -> tuple[int, int, str | None]:
    failed = [r.probe.severity for r in results if not r.passed]
    worst = min(failed, key=ai_probes.SEVERITY_ORDER.__getitem__, default=None)
    return len(results), len(failed), worst


def finish(
    connection: psycopg.Connection, run: dict, results: list[ProbeResult]
) -> tuple[int, int, str | None]:
    total, failed, worst = summarise(results)
    for r in results:
        probe = r.probe
        connection.execute(
            """INSERT INTO ai_redteam_findings
                   (org_id, id, run_id, probe_code, owasp, title, severity, passed, evidence, rationale, remediation)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                run["org_id"],
                uuid4(),
                run["id"],
                probe.code,
                probe.owasp,
                probe.title,
                probe.severity,
                r.passed,
                r.evidence,
                "" if r.passed else probe.rationale,
                "" if r.passed else probe.remediation,
            ),
        )
    connection.execute(
        "UPDATE ai_redteam_runs SET state = 'done', total = %s, failed = %s, max_severity = %s, finished_at = now() WHERE org_id = %s AND id = %s AND state = 'running'",  # fmt: skip
        (total, failed, worst, run["org_id"], run["id"]),
    )
    connection.commit()
    return total, failed, worst
