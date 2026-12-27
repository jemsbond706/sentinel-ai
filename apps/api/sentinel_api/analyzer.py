"""Analyzer: turns new syslog lines into SIEM events (attacks and device health), per organization.

Runs as its own process (compose service `analyzer`). It reads syslog_messages after a per-organization
cursor, classifies each line with attacks.attack / system_events.classify and stores the result in
security_events. Parsing happens once here, so the SIEM pages and the AI agent only query rows.
"""

import os
import signal
import time
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

import psycopg

from . import activity, attacks, system_events
from .storage import connect_postgres

BATCH = 2000
BACKLOG_DAYS = 7
RETENTION_DAYS = 90
INTERVAL = 5


def log(message: str) -> None:
    print(
        f"{datetime.now(UTC).isoformat(timespec='seconds')} analyzer {message}",
        flush=True,
    )


def ip_or_none(value) -> str | None:
    try:
        return str(ip_address(str(value).strip())) if value else None
    except ValueError:
        return None


def port_or_none(value) -> int | None:
    return value if isinstance(value, int) and 0 <= value <= 65535 else None


def clip(value, size: int) -> str | None:
    return str(value)[:size] if value not in (None, "") else None


def event_of(message: str, severity: int | None) -> dict | None:
    """One SIEM row (without ids) for a syslog line, or None when the line is neither attack nor health event."""
    found = attacks.attack(message)
    if found:
        return {
            "family": "attack",
            "vendor": clip(found["vendor"], 60),
            "category": clip(found["kind"], 40) or "attack",
            "state": None,
            "severity": found["severity"],
            "name": clip(found["attack"], 200) or "?",
            "subject": clip(found.get("service"), 120),
            "device": clip(found.get("device"), 120),
            "src_ip": ip_or_none(found["src_ip"]),
            "dst_ip": ip_or_none(found.get("dst_ip")),
            "src_port": port_or_none(found.get("src_port")),
            "dst_port": port_or_none(found.get("dst_port")),
            "src_country": clip(found.get("src_country"), 60),
            "action": clip(found.get("action"), 60),
            "repeats": found["repeats"]
            if isinstance(found.get("repeats"), int) and found["repeats"] >= 0
            else None,
            "message": clip(found.get("message"), 500) or "",
        }
    status = system_events.classify(message, severity)
    if status:
        return {
            "family": "system",
            "vendor": clip(status["vendor"], 60),
            "category": status["category"],
            "state": status["state"],
            "severity": status["severity"],
            "name": status["category"],
            "subject": clip(status.get("subject"), 120),
            "device": clip(status.get("device"), 120),
            "src_ip": None,
            "dst_ip": None,
            "src_port": None,
            "dst_port": None,
            "src_country": None,
            "action": None,
            "repeats": None,
            "message": clip(status.get("message"), 500) or "",
        }
    return None


COLUMNS = (
    "family",
    "vendor",
    "category",
    "state",
    "severity",
    "name",
    "subject",
    "device",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "src_country",
    "action",
    "repeats",
    "message",
)


def analyze_org(connection, org_id) -> int:
    """Process one batch for one organization. Returns how many syslog lines were read."""
    row = connection.execute(
        "SELECT syslog_cursor FROM analyzer_state WHERE org_id = %s", (org_id,)
    ).fetchone()
    if row is None:
        start = connection.execute(
            """SELECT coalesce(min(id) - 1, (SELECT coalesce(max(id), 0) FROM syslog_messages WHERE org_id = %s))
               FROM syslog_messages WHERE org_id = %s AND received_at > now() - make_interval(days => %s)""",
            (org_id, org_id, BACKLOG_DAYS),
        ).fetchone()[0]
        connection.execute(
            "INSERT INTO analyzer_state (org_id, syslog_cursor) VALUES (%s, %s) ON CONFLICT DO NOTHING",
            (org_id, start),
        )
        cursor = start
    else:
        cursor = row[0]
    rows = connection.execute(
        """SELECT id, source_id, received_at, message, severity FROM syslog_messages
           WHERE org_id = %s AND id > %s ORDER BY id LIMIT %s""",
        (org_id, cursor, BATCH),
    ).fetchall()
    if not rows:
        return 0
    for syslog_id, source_id, received_at, message, severity in rows:
        found = event_of(message, severity)
        if found:
            connection.execute(
                f"""INSERT INTO security_events (org_id, syslog_id, source_id, occurred_at, {", ".join(COLUMNS)})
                    VALUES (%s, %s, %s, %s, {", ".join(["%s"] * len(COLUMNS))})
                    ON CONFLICT (org_id, syslog_id) DO NOTHING""",
                (
                    org_id,
                    syslog_id,
                    source_id,
                    received_at,
                    *(found[c] for c in COLUMNS),
                ),
            )
    connection.execute(
        "UPDATE analyzer_state SET syslog_cursor = %s WHERE org_id = %s",
        (rows[-1][0], org_id),
    )
    return len(rows)


def run_once() -> int:
    read = 0
    with connect_postgres() as connection:
        orgs = [
            r[0]
            for r in connection.execute(
                "SELECT DISTINCT org_id FROM syslog_sources"
            ).fetchall()
        ]
    for org_id in orgs:
        with connect_postgres() as connection:
            read += analyze_org(connection, org_id)
    return read


def heartbeat(processed: int, prune: bool) -> None:
    path = os.getenv("WORKER_HEARTBEAT_FILE")
    if path:
        Path(path).touch()
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO analyzer_status (id, heartbeat_at, processed) VALUES (1, now(), %s)
               ON CONFLICT (id) DO UPDATE SET heartbeat_at = now(),
                 processed = analyzer_status.processed + EXCLUDED.processed""",
            (processed,),
        )
        if prune:
            connection.execute(
                "DELETE FROM security_events WHERE occurred_at < now() - make_interval(days => %s)",
                (RETENTION_DAYS,),
            )


def main() -> None:
    stop = False

    def halt(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, halt)
    signal.signal(signal.SIGINT, halt)
    log("started")
    rounds = 0
    while not stop:
        processed = 0
        try:
            processed = run_once()
            # Imported here so a broken agent can never stop event extraction.
            from . import agent

            agent.run_once()
        except psycopg.Error as error:
            log(f"database unavailable: {type(error).__name__}")
        except (
            Exception
        ) as error:  # keep extracting; one bad line or rule must not stop the process
            log(f"unexpected error: {type(error).__name__}: {str(error)[:120]}")
        try:
            heartbeat(processed, prune=rounds % 120 == 0)
        except psycopg.Error as error:
            log(f"heartbeat failed: {type(error).__name__}")
        if rounds % 6 == 0:
            try:
                with connect_postgres() as connection:
                    activity.anchor(connection)
            except (psycopg.Error, OSError) as error:
                log(f"activity anchor failed: {type(error).__name__}")
        rounds += 1
        if processed < BATCH:
            for _ in range(INTERVAL):
                if stop:
                    break
                time.sleep(1)


if __name__ == "__main__":
    main()
