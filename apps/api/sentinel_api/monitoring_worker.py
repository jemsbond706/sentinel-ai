import asyncio
import logging
import os
from contextlib import asynccontextmanager
import psycopg

from .alerts import open_alert, record_event, resolve_alert
from .collector import SimulatedIcmpProvider
from .collector_mock import FIXTURES, Target, check
from .detections import process_detections
from .live_worker import heartbeat, load_live_work, process_collector_job, run_live_work
from .storage import connect_postgres

__all__ = ["record_event", "resolve_alert", "process_due_organization"]

logger = logging.getLogger(__name__)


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
            if observation.reachable:
                resolve_alert(connection, org_id, asset_id)
                continue

            open_alert(connection, org_id, asset_id, name, observed)

        live_work = load_live_work(connection, org_id)

        connection.execute(
            """UPDATE monitoring_schedules
               SET iteration = iteration + 1, last_run = clock_timestamp(),
                   next_run = clock_timestamp() + interval_seconds * interval '1 second'
               WHERE org_id = %s""",
            (org_id,),
        )
    # Real network checks run after the schedule row is released.
    run_live_work(live_work)
    return True


DETECTION_SECONDS = 15


async def poll(stop: asyncio.Event) -> None:
    last_detection = 0.0
    loop = asyncio.get_running_loop()
    while not stop.is_set():
        try:
            for _ in range(16):
                if stop.is_set() or not await asyncio.to_thread(
                    process_due_organization
                ):
                    break
            for _ in range(4):
                if stop.is_set() or not await asyncio.to_thread(process_collector_job):
                    break
            if loop.time() - last_detection >= DETECTION_SECONDS:
                last_detection = loop.time()
                await asyncio.to_thread(process_detections)
            await asyncio.to_thread(heartbeat, "collector")
        except psycopg.Error as error:
            logger.warning("Monitoring transaction failed: %s", type(error).__name__)
        try:
            await asyncio.wait_for(stop.wait(), timeout=1)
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


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(poll(asyncio.Event()))
