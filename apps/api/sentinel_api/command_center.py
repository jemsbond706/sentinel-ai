"""AI Agent Command Center (`/command-center`): the fifth direction, next to the four that stay as they are.

Ninety-two agents are listed with their real state; the ones that are built can be run, and every run is a task with a
history. An agent only reads: its questions go through a read-only transaction, so the database itself refuses a write.
A change to anything outside is a plan a second person must approve, and even then nothing executes it (there is no
change adapter): the plan says NOT_EXECUTED. One switch stops every agent at once. Who did what is kept in a chain of
hashes the services can only add to.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, Path, Query, Response
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import Field

from . import agent_connectors, agent_director, agent_policy
from .agent_handlers import HANDLERS, chain, inventory
from .agent_registry import AGENTS, CONNECTORS, INPUT_SCHEMA, OUTPUT_SCHEMA
from .agent_words import output as worded
from .agent_words import say
from .auth import BoundedBodyRoute, no_cache
from .common import Strict, Text, database, fail, log, now
from .inventory import Member
from .storage import connect_postgres

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/command-center", tags=["command-center"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
Lang = Annotated[Literal["uz", "ru", "en"], Query()]
AgentId = Annotated[str, Path(pattern=r"^[BSRAGC][0-9]{2}$")]
Hours = Annotated[int, Field(ge=1, le=720)]
BUSY = 4  # runs of one organization at the same moment
KEEP = timedelta(days=30)
ROUND_SECONDS = 90
NO_CONTROL = {
    "stopped": False,
    "stopped_by": None,
    "stopped_at": None,
    "reason": None,
    "mode": "observer",
}
TASK = "SELECT id, agent_id, state, trigger, requester, created_at, started_at, finished_at, window_hours, error, output FROM cc_tasks"


def sees(can, agent: dict) -> bool:
    """An agent's answers are open to those who may open the records it speaks about."""
    return all(can(scope["module"], scope["action"]) for scope in agent["scopes"])


def control(c, org_id) -> dict:
    return c.execute("SELECT stopped, stopped_by, stopped_at, reason, mode FROM cc_control WHERE org_id = %s", (org_id,)).fetchone() or dict(NO_CONTROL)  # fmt: skip


def audit(c, org_id, actor: str, action: str, **detail) -> None:
    """One more link of the organization's chain. The lock keeps two writers from taking the same number."""
    c.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"cc_audit:{org_id}",)
    )
    last = c.execute("SELECT seq, hash FROM cc_audit WHERE org_id = %s ORDER BY seq DESC LIMIT 1", (org_id,)).fetchone()  # fmt: skip
    seq, previous = (
        (last["seq"] + 1, last["hash"]) if last else (1, agent_policy.GENESIS)
    )
    at = now()
    stamp = at.isoformat()
    c.execute(
        "INSERT INTO cc_audit (org_id, seq, at, at_text, actor, action, detail, prev, hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (org_id, seq, at, stamp, actor[:120], action, Jsonb(detail), previous, agent_policy.link(previous, seq, stamp, actor[:120], action, detail)),
    )  # fmt: skip


def shown(row: dict, lang: str, events: list[dict] | None = None) -> dict:
    took = (
        row["finished_at"] - row["started_at"]
        if row["finished_at"] and row["started_at"]
        else None
    )
    task = {
        "id": row["id"], "agent_id": row["agent_id"], "agent_name": AGENTS[row["agent_id"]]["name"], "state": row["state"], "trigger": row["trigger"],
        "requested_by": row["requester"], "created_at": row["created_at"], "started_at": row["started_at"], "finished_at": row["finished_at"],
        "duration_ms": int(took.total_seconds() * 1000) if took is not None else None, "window_hours": row["window_hours"], "error": row["error"],
        "output": worded(row["output"], lang),
    }  # fmt: skip
    if events is not None:
        task["events"] = [{"at": e["at"], "kind": e["kind"], "text": say(f"event.{e['kind']}", lang, e["detail"])} for e in events]  # fmt: skip
    return task


def event(c, org_id, task_id, kind: str, **detail) -> None:
    c.execute("INSERT INTO cc_task_events (org_id, task_id, kind, detail) VALUES (%s, %s, %s, %s)", (org_id, task_id, kind, Jsonb(detail)))  # fmt: skip


# ---------- running an agent ----------


def carry_out(
    org_id, agent_id: str, start: datetime, end: datetime
) -> tuple[str, dict | None, str | None]:
    """(state, output, error). The agent's questions run where the database refuses any write."""
    read, judge = HANDLERS[agent_id]
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as c,
        ):
            c.execute("SET TRANSACTION READ ONLY")
            c.execute("SET LOCAL statement_timeout = '8s'")
            data = read(c, org_id, start, end)
        return "SUCCEEDED", judge(data, start, end), None
    except psycopg.errors.QueryCanceled:
        return "TIMED_OUT", None, "timeout"
    except Exception as error:  # noqa: BLE001 - one agent's failure is a failed task, not a failed request
        # The kind only: the text of an error can hold data.
        logger.error("Agent %s failed: %s", agent_id, type(error).__name__)
        return "FAILED", None, type(error).__name__[:120]


def begin(c, org_id, agent_id: str, hours: int, trigger: str, actor_id, requester: str, key: str) -> tuple[UUID, bool]:  # fmt: skip
    """(task id, whether it is new). The same key for the same agent is the same task, however often it is sent."""
    new = uuid4()
    made = c.execute(
        """INSERT INTO cc_tasks (org_id, id, agent_id, state, trigger, requested_by, requester, idempotency_key, window_hours, started_at)
           VALUES (%s, %s, %s, 'RUNNING', %s, %s, %s, %s, %s, now()) ON CONFLICT (org_id, agent_id, idempotency_key) DO NOTHING RETURNING id""",
        (org_id, new, agent_id, trigger, actor_id, requester[:120], key, hours),
    ).fetchone()
    if not made:
        return c.execute("SELECT id FROM cc_tasks WHERE org_id = %s AND agent_id = %s AND idempotency_key = %s", (org_id, agent_id, key)).fetchone()["id"], False  # fmt: skip
    event(c, org_id, new, "queued")
    event(c, org_id, new, "started")
    # A person's run is audited. The timetable's own runs are in the task log; a thousand a day would bury the rest.
    if trigger != "scheduled":
        audit(c, org_id, requester, "task.run", agent=agent_id, trigger=trigger, hours=hours)  # fmt: skip
    return new, True


def finish(
    c, org_id, task_id, state: str, output: dict | None, error: str | None
) -> None:
    # A task somebody cancelled meanwhile stays cancelled: its answer is not kept.
    done = c.execute(
        "UPDATE cc_tasks SET state = %s, finished_at = now(), output = %s, error = %s WHERE org_id = %s AND id = %s AND state = 'RUNNING' RETURNING id",
        (state, Jsonb(output) if output else None, error, org_id, task_id),
    ).fetchone()  # fmt: skip
    if done:
        event(c, org_id, task_id, state.lower())


def perform(
    org_id,
    agent_id: str,
    hours: int,
    trigger: str,
    actor_id,
    requester: str,
    key: str,
    guard=None,
) -> UUID:
    """Run one agent as one task. `guard(cursor)` may refuse before anything is written."""

    def first(c):
        if guard:
            guard(c)
        return begin(c, org_id, agent_id, hours, trigger, actor_id, requester, key)

    task_id, new = database(first)
    if new:
        attempt = 1
        while True:
            end = now()
            state, output, error = carry_out(
                org_id, agent_id, end - timedelta(hours=hours), end
            )
            if not agent_policy.retry(state, error, attempt):
                break
            attempt += 1
            if not database(lambda c: again(c, org_id, task_id, attempt, error)):  # noqa: B023 - called at once
                break  # cancelled or stopped meanwhile: the failed attempt is the answer
        database(lambda c: finish(c, org_id, task_id, state, output, error))
    return task_id


def again(c, org_id, task_id, attempt: int, error: str | None) -> bool:
    """Whether the task may be tried once more: still running, and the organization has not stopped its agents."""
    if control(c, org_id)["stopped"]:
        return False
    if not c.execute("SELECT 1 FROM cc_tasks WHERE org_id = %s AND id = %s AND state = 'RUNNING'", (org_id, task_id)).fetchone():  # fmt: skip
        return False
    event(c, org_id, task_id, "retrying", attempt=attempt, after=error)
    return True


def round_(org_id) -> dict:
    """The scheduled turn: every built agent whose time has come, unless the organization stopped them."""
    at = now()

    def due(c):
        if control(c, org_id)["stopped"]:
            return None
        c.execute(
            "DELETE FROM cc_tasks WHERE org_id = %s AND created_at < %s",
            (org_id, at - KEEP),
        )
        off = {r["agent_id"] for r in c.execute("SELECT agent_id FROM cc_agent_settings WHERE org_id = %s AND NOT enabled", (org_id,))}  # fmt: skip
        last = {r["agent_id"]: r["at"] for r in c.execute("SELECT agent_id, max(created_at) AS at FROM cc_tasks WHERE org_id = %s AND trigger = 'scheduled' GROUP BY agent_id", (org_id,))}  # fmt: skip
        ready = [
            key for key, agent in AGENTS.items()
            if key in HANDLERS and agent["schedule_minutes"] and key not in off
            and (key not in last or at - last[key] >= timedelta(minutes=agent["schedule_minutes"] - 1))
        ]  # fmt: skip
        # When the round's time ends before the list does, the rest wait: so the order is a decision, not an accident.
        return agent_policy.queue(ready, last)

    keys = database(due)
    if keys is None:
        return {"skipped": "stopped"}
    began, ran = time.monotonic(), 0
    for key in keys:
        if time.monotonic() - began > ROUND_SECONDS:
            break  # the rest wait for the next turn
        if database(lambda c: control(c, org_id))["stopped"]:
            break  # stopped while this round was going
        perform(
            org_id,
            key,
            24,
            "scheduled",
            None,
            "Nazar",
            f"auto-{key}-{int(at.timestamp()) // 60}",
        )
        ran += 1
    return {"ran": ran, "due": len(keys)}


# ---------- reading ----------


def rows_of(c, member, lang: str, at: datetime) -> tuple[list[dict], dict]:
    found = inventory(c, member.org_id, at)
    rows = []
    for key, agent in AGENTS.items():
        visible, last = sees(member.can, agent), found["last"].get(key)
        health, code = found["health"][key]
        rows.append({
            "id": key, "slug": agent["slug"], "name": agent["name"], "group": agent["group"], "kind": agent["kind"], "purpose": agent["purpose"][lang],
            "implementation": agent["implementation"], "health": health, "reason": say(f"reason.{code}", lang), "enabled": key not in found["off"], "visible": visible,
            "connectors": [{"key": k, "name": CONNECTORS[k][0], "status": found["connectors"][k]["status"]} for k in agent["connectors"]],
            "last_run": {"id": last["id"], "state": last["state"], "finished_at": last["finished_at"]} if last and visible else None,
            "schedule_minutes": agent["schedule_minutes"],
        })  # fmt: skip
    return rows, found


def tally(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return out


@router.get("")
def overview(member: Member, lang: Lang = "uz") -> dict:
    def work(c):
        at = now()
        rows, found = rows_of(c, member, lang, at)
        tasks = c.execute(
            """SELECT (SELECT count(*) FROM cc_tasks WHERE org_id = %(o)s AND created_at > %(d)s) AS last_24h,
                      (SELECT count(*) FROM cc_tasks WHERE org_id = %(o)s AND created_at > %(d)s AND state IN ('FAILED', 'TIMED_OUT')) AS failed_24h,
                      (SELECT count(*) FROM cc_plans WHERE org_id = %(o)s AND state = 'WAITING_APPROVAL' AND expires_at > %(n)s) AS waiting_approval""",
            {"o": member.org_id, "d": at - timedelta(hours=24), "n": at},
        ).fetchone()
        return {
            "control": control(c, member.org_id),
            "counts": {"agents": len(rows), "by_group": tally(r["group"] for r in rows), "by_implementation": tally(r["implementation"] for r in rows), "by_health": tally(r["health"] for r in rows)},
            "tasks": tasks,
            "connectors": {"by_status": tally(v["status"] for v in found["connectors"].values())},
        }  # fmt: skip

    return {
        **database(work),
        "can": {
            k: member.can("agents", k) for k in ("execute", "approve", "configure")
        },
    }


@router.get("/agents")
def agents(member: Member, lang: Lang = "uz") -> dict:
    return {"agents": database(lambda c: rows_of(c, member, lang, now())[0])}


def known(agent_id: str) -> dict:
    if agent_id not in AGENTS:
        raise fail(404, "not_found")
    return AGENTS[agent_id]


@router.get("/agents/{agent_id}")
def agent(agent_id: AgentId, member: Member, lang: Lang = "uz") -> dict:
    found = known(agent_id)

    def work(c):
        at = now()
        row = next(r for r in rows_of(c, member, lang, at)[0] if r["id"] == agent_id)
        stats = c.execute(
            """SELECT count(*) AS runs_7d, count(*) FILTER (WHERE state IN ('FAILED', 'TIMED_OUT')) AS failed_7d,
                      (avg(extract(epoch FROM finished_at - started_at)) * 1000)::int AS avg_ms,
                      count(*) FILTER (WHERE state = 'SUCCEEDED' AND jsonb_path_exists(output, '$.facts[*].refs[*]')) AS with_evidence
               FROM cc_tasks WHERE org_id = %s AND agent_id = %s AND created_at > %s""",
            (member.org_id, agent_id, at - timedelta(days=7)),
        ).fetchone()
        runs = c.execute(f"{TASK} WHERE org_id = %s AND agent_id = %s ORDER BY created_at DESC LIMIT 10", (member.org_id, agent_id)).fetchall() if row["visible"] else []  # fmt: skip
        why = agent_policy.may_run(found, row["enabled"], control(c, member.org_id), member.can) or (None if member.can("agents", "execute") else "no_access")  # fmt: skip
        return {
            **row,
            **{k: found[k] for k in ("inputs", "outputs", "tools", "scopes", "triggers", "version", "policy_version")},
            "input_schema": INPUT_SCHEMA, "output_schema": OUTPUT_SCHEMA,
            "tests": [f"tests/test_agent_handlers.py::{agent_id}"] if agent_id in HANDLERS else [],
            "stats": stats, "runs": [shown(r, lang) for r in runs], "can_run": why is None, "cannot_run_reason": say(f"reason.{why}", lang) if why else None,
        }  # fmt: skip

    return database(work)


class Run(Strict):
    hours: Hours = 24
    idempotency_key: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{8,64}$")] | None = (
        None
    )


@router.post("/agents/{agent_id}/runs")
def run(agent_id: AgentId, payload: Run, member: Member, lang: Lang = "uz") -> dict:
    found = known(agent_id)

    def guard(c):
        off = c.execute("SELECT 1 FROM cc_agent_settings WHERE org_id = %s AND agent_id = %s AND NOT enabled", (member.org_id, agent_id)).fetchone()  # fmt: skip
        why = agent_policy.may_run(
            found, not off, control(c, member.org_id), member.can
        )
        if why:
            raise fail(403 if why == "no_access" else 409, why)
        if c.execute("SELECT count(*) AS n FROM cc_tasks WHERE org_id = %s AND state = 'RUNNING' AND started_at > %s", (member.org_id, now() - timedelta(minutes=2))).fetchone()["n"] >= BUSY:  # fmt: skip
            raise fail(429, "busy")

    task_id = perform(member.org_id, agent_id, payload.hours, "manual", member.actor_id, member.username, payload.idempotency_key or uuid4().hex, guard)  # fmt: skip
    log(member, "security", "command.run", f"Agent {agent_id} was run", agent=agent_id)
    return database(lambda c: detail(c, member, task_id, lang))


class Enabled(Strict):
    enabled: bool


@router.put("/agents/{agent_id}", status_code=204)
def switch(agent_id: AgentId, payload: Enabled, member: Member) -> Response:
    known(agent_id)

    def work(c):
        c.execute(
            """INSERT INTO cc_agent_settings (org_id, agent_id, enabled, updated_by) VALUES (%s, %s, %s, %s)
               ON CONFLICT (org_id, agent_id) DO UPDATE SET enabled = EXCLUDED.enabled, updated_by = EXCLUDED.updated_by, updated_at = now()""",
            (member.org_id, agent_id, payload.enabled, member.actor_id),
        )
        audit(
            c,
            member.org_id,
            member.username,
            "agent.enable" if payload.enabled else "agent.disable",
            agent=agent_id,
        )

    database(work)
    log(member, "security", "command.switch", f"Agent {agent_id} was switched {'on' if payload.enabled else 'off'}", level="security", agent=agent_id)  # fmt: skip
    return Response(status_code=204)


def detail(c, member, task_id, lang: str) -> dict:
    row = c.execute(
        f"{TASK} WHERE org_id = %s AND id = %s", (member.org_id, task_id)
    ).fetchone()
    # A task of an agent the reader may not open looks exactly like a missing one.
    if not row or not sees(member.can, AGENTS[row["agent_id"]]):
        raise fail(404, "not_found")
    events = c.execute("SELECT at, kind, detail FROM cc_task_events WHERE org_id = %s AND task_id = %s ORDER BY id", (member.org_id, task_id)).fetchall()  # fmt: skip
    return shown(row, lang, events)


@router.get("/tasks")
def tasks(
    member: Member,
    lang: Lang = "uz",
    agent: Annotated[str | None, Query(pattern=r"^[BSRAGC][0-9]{2}$")] = None,
    state: Annotated[str | None, Query(pattern=r"^[A-Z_]{3,20}$")] = None,
) -> dict:
    open_to = [
        key
        for key, found in AGENTS.items()
        if sees(member.can, found) and agent in (None, key)
    ]

    def work(c):
        return c.execute(
            f"{TASK} WHERE org_id = %s AND agent_id = ANY(%s) AND (%s::text IS NULL OR state = %s) ORDER BY created_at DESC LIMIT 100",
            (member.org_id, open_to, state, state),
        ).fetchall()

    return {"tasks": [shown(r, lang) for r in database(work)]}


@router.get("/tasks/{task_id}")
def task(task_id: UUID, member: Member, lang: Lang = "uz") -> dict:
    return database(lambda c: detail(c, member, task_id, lang))


@router.post("/tasks/{task_id}/cancel", status_code=204)
def cancel(task_id: UUID, member: Member) -> Response:
    def work(c):
        row = c.execute("SELECT agent_id, state FROM cc_tasks WHERE org_id = %s AND id = %s FOR UPDATE", (member.org_id, task_id)).fetchone()  # fmt: skip
        if not row or not sees(member.can, AGENTS[row["agent_id"]]):
            raise fail(404, "not_found")
        if not agent_policy.may_move(row["state"], "CANCELED"):
            raise fail(409, "already_finished")
        c.execute("UPDATE cc_tasks SET state = 'CANCELED', finished_at = now() WHERE org_id = %s AND id = %s", (member.org_id, task_id))  # fmt: skip
        event(c, member.org_id, task_id, "canceled")
        audit(c, member.org_id, member.username, "task.cancel", agent=row["agent_id"])

    database(work)
    return Response(status_code=204)


@router.get("/connectors")
def connectors(member: Member, lang: Lang = "uz") -> dict:
    found = database(lambda c: agent_connectors.states(c, member.org_id, now()))
    return {
        "connectors": [
            {
                "key": key, "name": name, "category": category, "priority": priority, "adapter": adapter, "status": found[key]["status"],
                "reason": say(f"reason.{found[key]['code']}", lang), "last_seen": found[key]["last_seen"], "instances": found[key]["instances"], "href": page,
                "used_by": [a for a, spec in AGENTS.items() if key in spec["connectors"]], "verification": proof,
            }
            for key, (name, category, priority, adapter, page, proof) in CONNECTORS.items()
        ]
    }  # fmt: skip


# ---------- the Director ----------


def briefing_of(c, member, hours: int, lang: str) -> dict:
    c.execute("SET TRANSACTION READ ONLY")
    c.execute("SET LOCAL statement_timeout = '8s'")
    end = now()
    start = end - timedelta(hours=hours)
    parts, hidden = agent_director.gather(c, member.org_id, member.can, start, end)
    runs = c.execute("SELECT count(*) AS n, count(*) FILTER (WHERE state IN ('FAILED', 'TIMED_OUT')) AS failed FROM cc_tasks WHERE org_id = %s AND created_at >= %s", (member.org_id, start)).fetchone()  # fmt: skip
    return {
        "lang": lang, "hours": hours, "from": start, "to": end, "generated_at": end,
        # Rules and stored records only: no model wrote any of it.
        "mode": "rules",
        "sections": agent_director.compose(parts, hidden, control(c, member.org_id), runs, lang),
        "hidden": [f"{key} {AGENTS[key]['name']}" for key in hidden],
    }  # fmt: skip


@router.get("/director/briefing")
def briefing(
    member: Member, lang: Lang = "uz", hours: Annotated[int, Query(ge=1, le=720)] = 24
) -> dict:
    return database(lambda c: briefing_of(c, member, hours, lang))


class Question(Strict):
    question: Text(500, 1)
    hours: Hours = 24
    lang: Literal["uz", "ru", "en"] = "uz"


@router.post("/director/ask")
def ask(payload: Question, member: Member) -> dict:
    # The question picks sections by pattern and is kept nowhere: it is somebody's text, not an instruction.
    if not agent_director.intent(payload.question):
        return agent_director.answer(payload.question, [], payload.lang)
    found = database(lambda c: briefing_of(c, member, payload.hours, payload.lang))
    return agent_director.answer(payload.question, found["sections"], payload.lang)


# ---------- plans: a proposal, a second person, and no execution ----------

PLAN = """SELECT p.id, p.action, p.target, p.reason, p.state, p.verdict, p.requested_at, p.expires_at, p.decided_at, p.execution,
                 r.username AS requested_by, d.username AS decided_by, p.requested_by = %(a)s AS mine
          FROM cc_plans p JOIN local_accounts r ON r.id = p.requested_by LEFT JOIN local_accounts d ON d.id = p.decided_by
          WHERE p.org_id = %(o)s"""


def plan_shown(row: dict, lang: str, at: datetime) -> dict:
    late = row["state"] == "WAITING_APPROVAL" and row["expires_at"] <= at
    code = row["verdict"]["code"]
    return {
        **row, "state": "EXPIRED" if late else row["state"], "action_text": say(f"action.{row['action']}", lang),
        "verdict": {"allowed": row["verdict"]["allowed"], "code": code, "text": say(f"policy.{code}", lang)},
        "execution_text": say(f"execution.{row['execution']}", lang),
    }  # fmt: skip


@router.get("/plans")
def plans(member: Member, lang: Lang = "uz") -> dict:
    at = now()
    rows = database(lambda c: c.execute(f"{PLAN} ORDER BY (p.state = 'WAITING_APPROVAL') DESC, p.requested_at DESC LIMIT 200", {"o": member.org_id, "a": member.actor_id}).fetchall())  # fmt: skip
    return {
        "plans": [plan_shown(r, lang, at) for r in rows],
        "actions": [
            {"key": key, "text": say(f"action.{key}", lang)}
            for key in agent_policy.ACTIONS
        ],
        "can_decide": member.can("agents", "approve"),
        "can_propose": member.can("agents", "execute"),
    }


class Proposal(Strict):
    # Any name is accepted here so that the policy, not the form, is what refuses an unknown action, and says so.
    action: Annotated[str, Field(pattern=r"^[a-z_]{3,40}$")]
    target: Text(200, 1)
    reason: Text(500, 3)


@router.post("/plans", status_code=201)
def propose(payload: Proposal, member: Member, lang: Lang = "uz") -> dict:
    new, at = uuid4(), now()

    def work(c):
        verdict = agent_policy.propose(
            payload.action, payload.target, control(c, member.org_id)
        )
        c.execute(
            "INSERT INTO cc_plans (org_id, id, action, target, reason, state, verdict, digest, requested_by, requested_at, expires_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (member.org_id, new, payload.action, payload.target, payload.reason, "WAITING_APPROVAL" if verdict["allowed"] else "DENIED", Jsonb(verdict),
             agent_policy.digest(payload.action, payload.target, payload.reason), member.actor_id, at, at + agent_policy.PLAN_TTL),
        )  # fmt: skip
        audit(c, member.org_id, member.username, "plan.propose" if verdict["allowed"] else "plan.deny", proposed=payload.action, target=payload.target, code=verdict["code"])  # fmt: skip
        return c.execute(
            f"{PLAN} AND p.id = %(p)s",
            {"o": member.org_id, "a": member.actor_id, "p": new},
        ).fetchone()

    row = database(work)
    log(member, "security", "command.plan", f"Action proposed: {payload.action}", level="security", proposed=payload.action, state=row["state"])  # fmt: skip
    return plan_shown(row, lang, at)


class Decision(Strict):
    approve: bool
    reason: Text(500, 3)


REFUSED = {"own_request": 403, "permission_denied": 403}


@router.post("/plans/{plan_id}/decision")
def decide(plan_id: UUID, payload: Decision, member: Member) -> dict:
    def work(c):
        row = c.execute("SELECT * FROM cc_plans WHERE org_id = %s AND id = %s FOR UPDATE", (member.org_id, plan_id)).fetchone()  # fmt: skip
        if not row:
            raise fail(404, "not_found")
        may = member.can("agents", "approve")
        why = agent_policy.approve(row, member.actor_id, may, control(c, member.org_id), now()) if payload.approve else agent_policy.reject(row, member.actor_id, may)  # fmt: skip
        if why == "expired":
            # Kept as expired; the refusal is raised once this is saved.
            c.execute(
                "UPDATE cc_plans SET state = 'EXPIRED' WHERE org_id = %s AND id = %s",
                (member.org_id, plan_id),
            )
        if why:
            return why, row
        state = "APPROVED" if payload.approve else "REJECTED"
        c.execute("UPDATE cc_plans SET state = %s, decided_by = %s, decided_at = now(), decision_reason = %s WHERE org_id = %s AND id = %s", (state, member.actor_id, payload.reason, member.org_id, plan_id))  # fmt: skip
        audit(c, member.org_id, member.username, "plan.approve" if payload.approve else "plan.reject", proposed=row["action"], target=row["target"])  # fmt: skip
        return None, {**row, "state": state}

    why, row = database(work)
    if why:
        raise fail(REFUSED.get(why, 409), why)
    log(member, "security", "command.decision", f"Proposed action {row['action']}: {row['state']}", level="security", state=row["state"])  # fmt: skip
    # Approved is not done: nothing here carries a plan out.
    return {"state": row["state"], "execution": agent_policy.EXECUTION}


# ---------- emergency stop and mode ----------


class Stop(Strict):
    reason: Text(300, 3)


def set_control(c, member, action: str, **values) -> None:
    c.execute(
        "INSERT INTO cc_control (org_id) VALUES (%s) ON CONFLICT DO NOTHING",
        (member.org_id,),
    )
    for column, value in values.items():
        c.execute(
            f"UPDATE cc_control SET {column} = %s, updated_at = now() WHERE org_id = %s",
            (value, member.org_id),
        )
    audit(
        c,
        member.org_id,
        member.username,
        action,
        **{k: v for k, v in values.items() if k in ("reason", "mode")},
    )


@router.post("/control/stop", status_code=204)
def stop(payload: Stop, member: Member) -> Response:
    def work(c):
        set_control(c, member, "control.stop", stopped=True, stopped_by=member.username[:120], stopped_at=now(), reason=payload.reason)  # fmt: skip
        for row in c.execute("UPDATE cc_tasks SET state = 'CANCELED', finished_at = now() WHERE org_id = %s AND state IN ('QUEUED', 'RUNNING', 'RETRYING', 'WAITING_INPUT', 'WAITING_APPROVAL') RETURNING id", (member.org_id,)).fetchall():  # fmt: skip
            event(c, member.org_id, row["id"], "canceled")

    database(work)
    log(member, "security", "command.stop", "Every agent was stopped", level="security")
    return Response(status_code=204)


@router.post("/control/resume", status_code=204)
def resume(member: Member) -> Response:
    database(lambda c: set_control(c, member, "control.resume", stopped=False, stopped_by=None, stopped_at=None, reason=None))  # fmt: skip
    log(
        member,
        "security",
        "command.resume",
        "The agents may run again",
        level="security",
    )
    return Response(status_code=204)


class Mode(Strict):
    mode: Literal["observer", "advisor", "supervised"]


@router.put("/control/mode", status_code=204)
def mode(payload: Mode, member: Member) -> Response:
    database(lambda c: set_control(c, member, "control.mode", mode=payload.mode))
    log(
        member,
        "security",
        "command.mode",
        f"Agent mode: {payload.mode}",
        level="security",
        mode=payload.mode,
    )
    return Response(status_code=204)


# ---------- audit ----------


@router.get("/audit")
def audit_log(member: Member, lang: Lang = "uz") -> dict:
    rows = database(lambda c: c.execute("SELECT seq, at, actor, action, detail, hash FROM cc_audit WHERE org_id = %s ORDER BY seq DESC LIMIT 200", (member.org_id,)).fetchall())  # fmt: skip
    return {"entries": [{"seq": r["seq"], "at": r["at"], "actor": r["actor"], "action": r["action"], "text": say(f"audit.{r['action']}", lang, r["detail"]), "hash": r["hash"]} for r in rows]}  # fmt: skip


@router.get("/audit/integrity")
def integrity(member: Member) -> dict:
    return database(lambda c: chain(c, member.org_id)[0])
