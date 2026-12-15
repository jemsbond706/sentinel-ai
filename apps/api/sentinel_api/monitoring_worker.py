import asyncio
import logging
import os
import signal
import time
from contextlib import asynccontextmanager
from uuid import uuid4

import psycopg

from .activity import write_event
from .collector import SimulatedIcmpProvider
from .collector_mock import FIXTURES, Target, check
from .storage import connect_postgres

logger = logging.getLogger(__name__)


def record_event(connection, org_id, alert_id, kind, occurred_at, actor_id=None):
    connection.execute(
        """INSERT INTO monitoring_alert_events
           (org_id, alert_id, kind, occurred_at, actor_id) VALUES (%s, %s, %s, %s, %s)""",
        (org_id, alert_id, kind, occurred_at, actor_id),
    )


def resolve_alert(connection, org_id, asset_id, kind="recovered", actor_id=None):
    row = connection.execute(
        """UPDATE monitoring_alerts SET resolved_at = clock_timestamp()
           WHERE org_id = %s AND asset_id = %s AND resolved_at IS NULL
           RETURNING id, resolved_at""",
        (org_id, asset_id),
    ).fetchone()
    if row:
        record_event(connection, org_id, row[0], kind, row[1], actor_id)
    return bool(row)


def observe(connection, org_id, asset_id, name, address, reachable, observed_at):
    """Open or resolve the asset's availability alert after one sample. Returns the activity event to
    write once the transaction commits (action, level, message, asset_id), or None."""
    if reachable:
        if resolve_alert(connection, org_id, asset_id):
            return (
                "alert.recovered",
                "info",
                f"{name} ({address}) is reachable again",
                asset_id,
            )
        return None
    alert = connection.execute(
        """INSERT INTO monitoring_alerts (org_id, id, asset_id, device_name, opened_at)
           VALUES (%s, %s, %s, %s, %s)
           ON CONFLICT (org_id, asset_id) WHERE resolved_at IS NULL
           DO NOTHING RETURNING id""",
        (org_id, uuid4(), asset_id, name, observed_at),
    ).fetchone()
    if not alert:
        return None
    record_event(connection, org_id, alert[0], "opened", observed_at)
    return ("alert.opened", "error", f"{name} ({address}) is unreachable", asset_id)


def process_due_organization() -> bool:
    with connect_postgres() as connection:
        schedule = connection.execute(
            """SELECT org_id, iteration FROM monitoring_schedules
               WHERE enabled AND next_run <= clock_timestamp()
               ORDER BY next_run, org_id LIMIT 1 FOR UPDATE SKIP LOCKED"""
        ).fetchone()
        if not schedule:
            return False

        org_id, iteration = schedule
        policy = connection.execute(
            "SELECT enabled, targets FROM collector_policies WHERE org_id = %s",
            (org_id,),
        ).fetchone()
        collector_enabled = bool(policy and policy[0])
        targets = (
            {target.address: target for target in map(Target.model_validate, policy[1])}
            if collector_enabled
            else {}
        )
        eligible_addresses = list(targets) if collector_enabled else list(FIXTURES)
        assets = connection.execute(
            """SELECT id, name, host(address) FROM assets
               WHERE org_id = %s AND simulated AND address = ANY(%s::inet[])
               ORDER BY address FOR UPDATE""",
            (org_id, eligible_addresses),
        ).fetchall()
        provider = SimulatedIcmpProvider()
        up = down = 0
        events = []
        for asset_id, name, address in assets:
            target = targets.get(address)
            result = asyncio.run(check(target, iteration // 2)) if target else None
            observation = (
                result.availability
                if result
                else provider.sample(FIXTURES[address], iteration // 2)
            )
            observed = connection.execute(
                """INSERT INTO monitoring_samples
                   (org_id, asset_id, reachable, latency_ms, scheduled, collector_protocol, collector_error)
                   VALUES (%s, %s, %s, %s, true, %s, %s) RETURNING observed_at""",
                (
                    org_id,
                    asset_id,
                    observation.reachable,
                    observation.latency_ms,
                    target.protocol if target else None,
                    result.error if result else None,
                ),
            ).fetchone()[0]
            event = observe(
                connection,
                org_id,
                asset_id,
                name,
                address,
                observation.reachable,
                observed,
            )
            if event:
                events.append(event)
            if observation.reachable:
                up += 1
            else:
                down += 1

        connection.execute(
            """UPDATE monitoring_schedules
               SET iteration = iteration + 1, last_run = clock_timestamp(),
                   next_run = clock_timestamp() + interval_seconds * interval '1 second'
               WHERE org_id = %s""",
            (org_id,),
        )
    # Written after the transaction commits, so the log never shows a rolled-back change.
    for action, level, message, asset_id in events:
        write_event(
            org_id,
            "monitoring",
            action,
            message,
            level=level,
            details={"asset_id": asset_id},
        )
    write_event(
        org_id,
        "monitoring",
        "cycle.completed",
        f"Synthetic check cycle {iteration}: {up} up, {down} down",
        level="debug",
        details={"iteration": iteration, "up": up, "down": down},
    )
    return True


HEARTBEAT = os.getenv("WORKER_HEARTBEAT_FILE", "")
MAX_BACKOFF_SECONDS = 30.0


def heartbeat() -> None:
    """Touch the heartbeat file that the container health check reads."""
    if HEARTBEAT:
        with open(HEARTBEAT, "w", encoding="ascii") as handle:
            handle.write(str(time.time()))


def next_delay(failures: int) -> float:
    """1 s while healthy; exponential backoff (2, 4, … 30 s) after consecutive failures."""
    return 1.0 if failures == 0 else min(MAX_BACKOFF_SECONDS, 2.0**failures)


async def poll(stop: asyncio.Event) -> None:
    failures = 0
    while not stop.is_set():
        try:
            for _ in range(16):
                if stop.is_set() or not await asyncio.to_thread(
                    process_due_organization
                ):
                    break
            failures = 0
            heartbeat()
        except psycopg.Error as error:
            failures += 1
            logger.warning(
                "Synthetic monitoring transaction failed: %s (retry in %.0f s)",
                type(error).__name__,
                next_delay(failures),
            )
        except Exception:  # noqa: BLE001 - one bad organization must not stop the worker
            failures += 1
            logger.exception("Synthetic monitoring iteration failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=next_delay(failures))
        except TimeoutError:
            pass


@asynccontextmanager
async def lifespan(_app):
    if os.getenv("MONITORING_WORKER_ENABLED", "false") != "true":
        yield
        return
    stop = asyncio.Event()
    task = asyncio.create_task(poll(stop))
    try:
        yield
    finally:
        stop.set()
        await task


async def main() -> None:
    """Run until SIGTERM/SIGINT. As PID 1 in a container the process gets no default
    signal handling, so without this `docker stop` would wait and then SIGKILL mid-transaction."""
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    await poll(stop)
    logger.info("Synthetic monitoring worker stopped")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
