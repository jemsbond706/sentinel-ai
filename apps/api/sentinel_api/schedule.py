"""The timetable of Nazar's own background work (`/schedule`).

Every job of every organization runs once per slot of its timetable: (organization, job, slot) is a primary key, so two
workers or a restart cannot repeat it. A failure is tried again after a pause, a job that takes too long is given up,
and each run is kept with what it did.
"""

from __future__ import annotations

import contextvars
import logging
import traceback
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as TooLong
from datetime import datetime, time, timedelta
from types import SimpleNamespace
from typing import Annotated
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, Path
from psycopg.types.json import Jsonb
from pydantic import Field

from . import autopilot, briefing, command_center, forecast, grc, permissions
from .auth import BoundedBodyRoute, no_cache
from .common import RUN, Cancelled, Strict, Text, database, fail, log, now
from .inventory import Member
from .schedule_watchdog import assess

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/schedule", tags=["schedule"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
AT_ONCE = 4
CATCH_UP = timedelta(
    hours=26
)  # a daily, weekly or monthly job missed for longer waits for its next turn
KEEP = 30


def draft(kind: str):
    """A report nobody has approved, in the organization's own data. Only a person can approve it."""

    def work(org_id) -> dict:
        machine = SimpleNamespace(org_id=org_id, actor_id=None, username="Nazar", units=None, role="admin", granted=True,
            matrix={m: frozenset(a) for m, a in permissions.ROLES["org_admin"][2].items()}, can=lambda m, a: a in permissions.ROLES["org_admin"][2].get(m, ()))  # fmt: skip
        end = now().replace(minute=0, second=0, microsecond=0)
        start = end - timedelta(days=briefing.KINDS[kind][0])

        def save(c):
            c.execute("SET LOCAL statement_timeout = '60s'")
            if c.execute("SELECT 1 FROM briefings WHERE org_id = %s AND kind = %s AND starts_at = %s AND ends_at = %s AND created_by IS NULL", (org_id, kind, start, end)).fetchone():  # fmt: skip
                return {"existed": True}
            doc = briefing.write(c, machine, kind, "uz", start, end)
            c.execute("INSERT INTO briefings (org_id, id, kind, language, starts_at, ends_at, version, body) VALUES (%s, %s, %s, 'uz', %s, %s, 1, %s)", (org_id, uuid4(), kind, start, end, Jsonb(doc)))  # fmt: skip
            return {"report": kind}

        return database(save)

    return work


# key -> (when, work). `when` is minutes, or the local time of a day with an optional weekday or "first of the month".
JOBS = {
    "correlate": ({"every": 5}, autopilot.correlate),
    "escalate": ({"every": 5}, autopilot.escalate),
    "refresh_cases": ({"every": 15}, autopilot.refresh),
    "forecast": ({"every": 60}, forecast.compute),
    "agent_round": ({"every": 15}, command_center.round_),
    "grc_round": ({"every": 60}, grc.round_),
    "daily_report": ({"at": time(6, 10)}, draft("daily")),
    "weekly_report": ({"at": time(6, 25), "weekday": 1}, draft("weekly")),
    "monthly_report": ({"at": time(6, 40), "first": True}, draft("monthly")),
}  # fmt: skip
DEFAULT = {"enabled": True, "every_minutes": None, "at_time": None, "weekday": None, "timezone": "UTC", "timeout_seconds": 120, "retries": 2}  # fmt: skip


def slot(key: str, setting: dict, at: datetime) -> datetime:
    """The start of the turn that `at` falls into."""
    when = JOBS[key][0]
    if "every" in when:
        step = (setting["every_minutes"] or when["every"]) * 60
        return datetime.fromtimestamp(at.timestamp() // step * step, at.tzinfo)
    zone = ZoneInfo(setting["timezone"])
    clock, weekday = setting["at_time"] or when["at"], setting["weekday"] or when.get("weekday")  # fmt: skip
    day = at.astimezone(zone).date()
    if datetime.combine(day, clock, zone) > at:
        day -= timedelta(days=1)
    if when.get("weekday"):
        day -= timedelta(days=(day.isoweekday() - weekday) % 7)
    elif when.get("first"):
        day = day.replace(day=1)
    return datetime.combine(day, clock, zone).astimezone(at.tzinfo)


def upcoming(key: str, setting: dict, at: datetime) -> datetime:
    probe, last = at, slot(key, setting, at)
    step = timedelta(minutes=5) if "every" in JOBS[key][0] else timedelta(hours=12)
    while slot(key, setting, probe) == last:
        probe += step
    return slot(key, setting, probe)


def settings(c, org_id) -> dict[str, dict]:
    kept = {r["key"]: r for r in c.execute("SELECT * FROM job_settings WHERE org_id = %s", (org_id,))}  # fmt: skip
    return {k: {**DEFAULT, **{f: v for f, v in kept.get(k, {}).items() if f in DEFAULT}} for k in JOBS}  # fmt: skip


def claim(c, org_id, key: str, setting: dict, at: datetime) -> datetime | None:
    """Take this turn, or a failed one whose pause is over. None: somebody else has it, or it is done."""
    turn = slot(key, setting, at)
    if "every" not in JOBS[key][0] and at - turn > CATCH_UP:
        return None
    got = c.execute("INSERT INTO job_runs (org_id, key, slot, state) VALUES (%s, %s, %s, 'running') ON CONFLICT DO NOTHING RETURNING slot", (org_id, key, turn)).fetchone()  # fmt: skip
    if not got:
        # Pauses of 1, 2, 4... minutes. A run whose worker died is taken over once it cannot still be running.
        got = c.execute(
            """UPDATE job_runs SET state = 'running', attempts = attempts + 1, started_at = now(), finished_at = NULL WHERE org_id = %s AND key = %s AND slot = %s AND attempts <= %s
                 AND ((state = 'retry' AND finished_at < now() - make_interval(mins => (2 ^ (attempts - 1))::int)) OR (state = 'running' AND started_at < now() - make_interval(secs => %s))) RETURNING slot""",
            (org_id, key, turn, setting["retries"], setting["timeout_seconds"] * 2 + 60),
        ).fetchone()  # fmt: skip
    return got["slot"] if got else None


def finish(org_id, key: str, turn: datetime, state: str, detail: dict) -> None:
    database(lambda c: c.execute("UPDATE job_runs SET state = %s, finished_at = now(), detail = %s WHERE org_id = %s AND key = %s AND slot = %s AND state = 'running'", (state, Jsonb(detail), org_id, key, turn)))  # fmt: skip


def perform(org_id, key: str, turn: datetime, setting: dict) -> str:
    pool = ThreadPoolExecutor(1)
    context = contextvars.copy_context()
    context.run(RUN.set, (org_id, key, turn))
    try:
        detail = pool.submit(context.run, JOBS[key][1], org_id).result(timeout=setting["timeout_seconds"])  # fmt: skip
        state = "done"
    except TooLong:
        # The database gives the statement up by itself. Trying again could overlap with it, so this turn is lost.
        state, detail = "failed", {"error": "timeout"}
    except Cancelled:
        return "cancelled"
    except Exception as error:  # noqa: BLE001 - one job must not stop the others
        frame = traceback.extract_tb(error.__traceback__)[-1]
        # The place and the kind; the text of an error can hold data.
        logger.error("Job %s failed: %s at %s:%s", key, type(error).__name__, frame.name, frame.lineno)  # fmt: skip
        used = database(lambda c: c.execute("SELECT attempts FROM job_runs WHERE org_id = %s AND key = %s AND slot = %s", (org_id, key, turn)).fetchone())["attempts"]  # fmt: skip
        state, detail = "retry" if used <= setting["retries"] else "failed", {"error": type(error).__name__}  # fmt: skip
    finally:
        pool.shutdown(wait=False)
    finish(org_id, key, turn, state, detail or {})
    return state


def tick(at: datetime | None = None) -> list[tuple]:
    """Everything that is due, for every organization, a few at a time."""
    at, todo = at or now(), []

    def gather(c):
        for org in c.execute("SELECT id FROM organizations").fetchall():
            for key, setting in settings(c, org["id"]).items():
                turn = claim(c, org["id"], key, setting, at) if setting["enabled"] else None  # fmt: skip
                if turn:
                    todo.append((org["id"], key, turn, setting))

    database(gather)
    # Per organization in the order of JOBS: grouping before escalation, both before the reports.
    lanes: dict = {}
    for item in todo:
        lanes.setdefault(item[0], []).append(item)
    with ThreadPoolExecutor(AT_ONCE) as pool:
        done = list(pool.map(lambda lane: [(i[0], i[1], perform(*i)) for i in lane], lanes.values()))  # fmt: skip
    return [x for lane in done for x in lane]


def tidy() -> None:
    database(lambda c: c.execute("DELETE FROM job_runs WHERE started_at < now() - make_interval(days => %s)", (KEEP,)))  # fmt: skip


# ---------- API ----------

Key = Annotated[str, Path(pattern=r"^[a-z_]{3,40}$")]


def known(key: str) -> None:
    if key not in JOBS:
        raise fail(404, "not_found")


@router.get("")
def listing(member: Member) -> dict:
    def work(c):
        last = {r["key"]: r for r in c.execute("SELECT DISTINCT ON (key) key, slot, state, attempts, started_at, finished_at, detail FROM job_runs WHERE org_id = %s ORDER BY key, slot DESC", (member.org_id,))}  # fmt: skip
        good = {r["key"]: r["at"] for r in c.execute("SELECT key, max(finished_at) AS at FROM job_runs WHERE org_id = %s AND state = 'done' GROUP BY key", (member.org_id,))}  # fmt: skip
        week = {r["key"]: r for r in c.execute("SELECT key, count(*) AS runs, count(*) FILTER (WHERE state = 'failed') AS failed, round((avg(extract(epoch FROM finished_at - started_at)) * 1000)::numeric)::int AS ms FROM job_runs WHERE org_id = %s AND started_at > now() - interval '7 days' GROUP BY key", (member.org_id,))}  # fmt: skip
        out = []
        at = now()
        for key, setting in settings(c, member.org_id).items():
            when = JOBS[key][0]
            kind = "every" if "every" in when else "monthly" if when.get("first") else "weekly" if when.get("weekday") else "daily"  # fmt: skip
            row = {"key": key, "kind": kind, **setting, "every_minutes": (setting["every_minutes"] or when["every"]) if kind == "every" else None,
                "at_time": None if kind == "every" else f"{setting['at_time'] or when['at']:%H:%M}", "weekday": (setting["weekday"] or when["weekday"]) if kind == "weekly" else None}  # fmt: skip
            current = slot(key, setting, at)
            if not setting["enabled"] or (
                "every" not in when and at - current > CATCH_UP
            ):
                current = None
            out.append({**row, "next_at": upcoming(key, setting, at) if setting["enabled"] else None, "last": last.get(key), "last_done": good.get(key), "week": week.get(key), "watchdog": assess(last.get(key), setting, at, current)})  # fmt: skip
        return {
            "jobs": out,
            "queue": c.execute(
                "SELECT count(*) FILTER (WHERE next_try_at IS NOT NULL) AS waiting, count(*) FILTER (WHERE next_try_at IS NULL) AS stuck FROM alert_errors WHERE org_id = %s",
                (member.org_id,),
            ).fetchone(),
            "can_configure": member.can("settings", "configure"),
        }

    return database(work)


class JobInput(Strict):
    enabled: bool = True
    every_minutes: Annotated[int, Field(ge=5, le=1440, multiple_of=5)] | None = None
    at_time: time | None = None
    weekday: Annotated[int, Field(ge=1, le=7)] | None = None
    timezone: Text(60, 1) = "UTC"
    timeout_seconds: Annotated[int, Field(ge=5, le=900)] = 120
    retries: Annotated[int, Field(ge=0, le=5)] = 2


@router.put("/{key}", status_code=204)
def change(key: Key, payload: JobInput, member: Member) -> None:
    known(key)
    try:
        ZoneInfo(payload.timezone)
    except (ZoneInfoNotFoundError, ValueError, OSError) as error:
        raise fail(422, "bad_timezone") from error
    if payload.at_time and payload.at_time.tzinfo:
        raise fail(422, "bad_time")
    p = payload.model_dump()
    database(lambda c: c.execute(
        f"""INSERT INTO job_settings (org_id, key, updated_by, {", ".join(p)}) VALUES (%(o)s, %(k)s, %(u)s, {", ".join(f"%({x})s" for x in p)})
            ON CONFLICT (org_id, key) DO UPDATE SET updated_by = EXCLUDED.updated_by, {", ".join(f"{x} = EXCLUDED.{x}" for x in p)}""",
        {**p, "o": member.org_id, "k": key, "u": member.actor_id}))  # fmt: skip
    log(member, "system", "schedule.changed", key, level="security", enabled=payload.enabled)  # fmt: skip


@router.post("/{key}/run")
def run_now(key: Key, member: Member) -> dict:
    """One extra run now, recorded like any other. Not while the same job is running."""
    known(key)

    def take(c):
        setting = settings(c, member.org_id)[key]
        c.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 45))", (f"{member.org_id}{key}",))  # fmt: skip
        if c.execute("SELECT 1 FROM job_runs WHERE org_id = %s AND key = %s AND (state = 'running' AND started_at > now() - interval '15 minutes' OR started_at > now() - interval '10 seconds')", (member.org_id, key)).fetchone():  # fmt: skip
            raise fail(409, "already_running")
        turn = now()
        c.execute("INSERT INTO job_runs (org_id, key, slot, state) VALUES (%s, %s, %s, 'running')", (member.org_id, key, turn))  # fmt: skip
        return turn, setting

    turn, setting = database(take)
    log(member, "system", "schedule.run", key)
    # The person is waiting: no more than half a minute, and no second attempt behind their back.
    return {"state": perform(member.org_id, key, turn, {**setting, "timeout_seconds": min(setting["timeout_seconds"], 30), "retries": 0})}  # fmt: skip


@router.post("/{key}/cancel")
def cancel(key: Key, member: Member) -> dict:
    """Stop the run that is going on or waiting to be tried again. Its work goes back whole."""
    known(key)
    got = database(lambda c: c.execute("UPDATE job_runs SET state = 'cancelled', finished_at = now(), detail = detail || %s WHERE org_id = %s AND key = %s AND state IN ('running', 'retry') RETURNING slot", (Jsonb({"by": member.username}), member.org_id, key)).fetchall())  # fmt: skip
    if not got:
        raise fail(409, "not_running")
    log(member, "system", "schedule.cancelled", key, level="security")
    return {"cancelled": len(got)}


@router.get("/{key}/runs")
def runs(key: Key, member: Member) -> dict:
    known(key)
    return {"runs": database(lambda c: c.execute("SELECT slot, state, attempts, started_at, finished_at, detail FROM job_runs WHERE org_id = %s AND key = %s ORDER BY slot DESC LIMIT 100", (member.org_id, key)).fetchall())}  # fmt: skip
