"""Background worker: scheduled connector reads, the daily score snapshot and controlled self-healing."""

from __future__ import annotations

import logging
import signal
import threading
import time

from . import autopilot, coverage, datacenter, engine, healing, passport, schedule
from .common import database
from .monitoring_worker import heartbeat

logger = logging.getLogger(__name__)
TICK = 20
SNAPSHOT = 3600


def snapshots() -> None:
    for org in database(lambda c: c.execute("SELECT id FROM organizations").fetchall()):

        def save(c, org_id=org["id"]):
            rows = passport.actual(passport.estate(c, org_id))[0]
            coverage.snapshot(c, org_id, coverage.computed(c, org_id, rows))

        try:
            database(save)
        except Exception:  # noqa: BLE001 - one organization's data must not stop the others
            logger.exception("Score snapshot failed")


def timetable(stop: threading.Event) -> None:
    """In its own thread, so a long report never delays the reading of equipment."""
    while not stop.is_set():
        try:
            schedule.tick()
        except Exception:  # noqa: BLE001
            logger.exception("Schedule failed")
        stop.wait(TICK)


def run(stop: threading.Event) -> None:
    last = 0.0
    threading.Thread(target=timetable, args=(stop,), daemon=True).start()
    while not stop.is_set():
        healthy = True
        for name, job in (
            ("connectors", engine.due),
            ("datacenter", datacenter.due),
            ("healing", healing.tend),
        ):
            try:
                job()
            except Exception:  # noqa: BLE001
                healthy = False
                logger.exception("%s failed", name)
        if time.monotonic() - last > SNAPSHOT or not last:
            snapshots()
            datacenter.tidy()
            schedule.tidy()
            autopilot.tidy()
            last = time.monotonic()
        try:
            database(lambda c: c.execute("INSERT INTO intelligence_status VALUES (1, now()) ON CONFLICT (id) DO UPDATE SET heartbeat_at = now()"))  # fmt: skip
            if healthy:
                heartbeat()
        except Exception:  # noqa: BLE001
            logger.warning("Heartbeat failed")
        stop.wait(TICK)


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    stop = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.set())
    run(stop)


if __name__ == "__main__":
    main()
