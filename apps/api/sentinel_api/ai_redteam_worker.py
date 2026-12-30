"""Runs queued AI security assessments (Red Team of the AI): sends the ``ai_probes`` canaries to the organization's own
model through the gateway and records, per probe, whether a guardrail held.

Started as the compose service ``ai-redteam-worker``. It reaches models only through ``ai.provider`` — never an
arbitrary endpoint — so it needs no outbound network of its own beyond the model server the gateway is configured for.
"""

from __future__ import annotations

import os
import signal
import time
from datetime import UTC, datetime
from pathlib import Path

import psycopg
from sentinel_ai_gateway import ProviderError

from . import ai
from .activity import write_event
from .ai_redteam import claim, fail, finish, run_probes
from .storage import connect_postgres

STUCK_MINUTES = 30


def log(message: str) -> None:
    print(f"{datetime.now(UTC).isoformat(timespec='seconds')} ai-redteam {message}", flush=True)  # fmt: skip


def heartbeat(provider_name: str) -> None:
    path = os.getenv("WORKER_HEARTBEAT_FILE")
    if path:
        Path(path).touch()
    try:
        with connect_postgres() as connection:
            connection.execute(
                """INSERT INTO ai_redteam_worker_status (id, heartbeat_at, provider) VALUES (1, now(), %s)
                   ON CONFLICT (id) DO UPDATE SET heartbeat_at = now(), provider = EXCLUDED.provider""",
                (provider_name,),
            )
            # A run left behind by a crash does not stay "running" forever.
            connection.execute(
                f"""UPDATE ai_redteam_runs SET state = 'failed', reason = 'interrupted', finished_at = now()
                    WHERE state = 'running' AND started_at < now() - interval '{STUCK_MINUTES} minutes'"""
            )
    except psycopg.Error as error:
        log(f"heartbeat failed: {type(error).__name__}")


def event(run: dict, action: str, message: str, level: str) -> None:
    write_event(run["org_id"], "ai", action, message, level=level, actor=run["requested_by"], details={"run": str(run["id"])})  # fmt: skip


def process(provider) -> bool:
    """Run one queued assessment. Returns False when the queue is empty."""
    with connect_postgres() as connection:
        run = claim(connection)
    if not run:
        return False
    # Identify the run by its id in logs, never by the asset name, which the user controls.
    rid, model = str(run["id"]), run["model"] or "the gateway model"
    log(f"assessment started (run {rid}, model {model})")
    event(run, "ai_redteam.started", f"AI security assessment started for {run['asset_name']} (model {model})", "info")  # fmt: skip
    try:
        # Approval can be withdrawn after queueing; that ends the run instead of probing a now-unapproved model.
        if not run["approved"]:
            with connect_postgres() as connection:
                fail(connection, run, "stopped", "unapproved")
            event(run, "ai_redteam.stopped", f"AI security assessment of {run['asset_name']} stopped: approval withdrawn", "warning")  # fmt: skip
            return True
        results = run_probes(provider, run["model"], list(run["probe_codes"]), ai.queue(), after=touch_heartbeat)  # fmt: skip
        if not results:
            with connect_postgres() as connection:
                fail(connection, run, "failed", "no_probes")
            event(run, "ai_redteam.failed", f"AI security assessment of {run['asset_name']} ran no probes", "warning")  # fmt: skip
            return True
    except ProviderError as error:
        with connect_postgres() as connection:
            fail(connection, run, "failed", error.code)
        event(run, "ai_redteam.failed", f"AI security assessment of {run['asset_name']} could not reach the model: {error.code}", "warning")  # fmt: skip
        log(f"failed (run {rid}: {error.code})")
        return True
    except Exception as error:
        # Anything unexpected closes the run honestly rather than leaving it 'running' for the sweep.
        with connect_postgres() as connection:
            fail(connection, run, "failed", "internal_error")
        event(run, "ai_redteam.failed", f"AI security assessment of {run['asset_name']} failed unexpectedly", "warning")  # fmt: skip
        log(f"unexpected error (run {rid}): {type(error).__name__}")
        return True
    with connect_postgres() as connection:
        total, failed, worst = finish(connection, run, results)
    event(
        run,
        "ai_redteam.done",
        f"AI security assessment of {run['asset_name']} finished: {failed} of {total} probes failed"
        + (f", worst {worst}" if worst else ""),
        "warning" if failed else "info",
    )
    log(f"assessment finished (run {rid}): {failed}/{total} failed")
    return True


def touch_heartbeat() -> None:
    # A long run (several slow probes) must not look stuck to the healthcheck between claim and finish.
    path = os.getenv("WORKER_HEARTBEAT_FILE")
    if path:
        Path(path).touch()


def main() -> None:
    provider = ai.provider()
    if provider is None:
        log("no AI provider is configured; the AI red team worker stays off")
        raise SystemExit(2)
    stop = False

    def halt(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, halt)
    signal.signal(signal.SIGINT, halt)
    log(f"connected to provider {provider.name}")
    while not stop:
        heartbeat(provider.name)
        busy = False
        try:
            busy = process(provider)
        except psycopg.Error as error:
            log(f"database unavailable: {type(error).__name__}")
        except (
            Exception
        ) as error:  # keep the worker alive; the stuck sweep closes the run
            log(f"unexpected error: {type(error).__name__}")
        if not busy:
            for _ in range(10):
                if stop:
                    break
                time.sleep(1)


if __name__ == "__main__":
    main()
