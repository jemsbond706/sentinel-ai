"""Threat intelligence worker (compose profile `intel`): the only Nazar process that downloads blocklists.

Each round it refreshes one due feed (Spamhaus DROP, Feodo, blocklist.de, CINS, CISA KEV, EPSS, then the
security knowledge bases in security_kb.py: ATT&CK, D3FEND, CAPEC, CWE, Sigma and the standards library),
asks NVD about a few register CVEs when that is enabled, answers lookups people asked for in the web UI,
and asks the configured reputation services about the busiest public attacker addresses of the last
24 hours that have no fresh answer yet.
"""

import os
import signal
import time
from datetime import UTC, datetime
from pathlib import Path

import psycopg
from redis.exceptions import RedisError

from . import security_kb as kb
from . import threat_intel as intel
from .storage import connect_postgres, connect_redis

INTERVAL = 30
ENRICH_PER_ROUND = 10
QUEUE = "nazar:intel:queue"
DAILY = {"kev": 24, "epss": 24}


def log(message: str) -> None:
    print(
        f"{datetime.now(UTC).isoformat(timespec='seconds')} intel {message}", flush=True
    )


def refresh_one(connection) -> str | None:
    """Download the first feed that is due; one per round keeps every round short."""
    for feed, spec in intel.FEEDS.items():
        if intel.due(connection, feed, spec["hours"]):
            count = intel.refresh_feed(connection, feed)
            log(f"feed {feed}: {'failed' if count < 0 else f'{count} entries'}")
            return feed
    for feed, hours in DAILY.items():
        if intel.due(connection, feed, hours):
            count = (intel.refresh_kev if feed == "kev" else intel.refresh_epss)(
                connection
            )
            log(f"feed {feed}: {'failed' if count < 0 else f'{count} entries'}")
            return feed
    for feed, spec in kb.FEEDS.items():
        if intel.due(connection, feed, spec["hours"]):
            count = spec["refresh"](connection)
            log(f"feed {feed}: {'failed' if count < 0 else f'{count} entries'}")
            return feed
    return None


def queued(limit: int) -> list[str]:
    try:
        with connect_redis() as client:
            items = [client.rpop(QUEUE) for _ in range(limit)]
    except RedisError:
        return []
    return [i.decode() if isinstance(i, bytes) else i for i in items if i]


def busiest_unknown(connection, limit: int) -> list[str]:
    rows = connection.execute(
        """SELECT host(e.src_ip) FROM security_events e
           WHERE e.family = 'attack' AND e.src_ip IS NOT NULL AND e.occurred_at > now() - interval '24 hours'
             AND NOT EXISTS (SELECT 1 FROM intel_ip i WHERE i.ip = e.src_ip
                             AND i.fetched_at > now() - make_interval(hours => %s))
           GROUP BY e.src_ip ORDER BY count(*) DESC LIMIT %s""",
        (intel.CACHE_HOURS, limit * 4),
    ).fetchall()
    return [ip for (ip,) in rows if intel.public_ip(ip)][:limit]


def enrich(connection) -> int:
    if not intel.configured():
        queued(50)  # nothing can answer; do not let the queue grow
        return 0
    addresses = list(
        dict.fromkeys(
            queued(ENRICH_PER_ROUND) + busiest_unknown(connection, ENRICH_PER_ROUND)
        )
    )
    done = 0
    for ip in addresses[: ENRICH_PER_ROUND * 2]:
        if intel.public_ip(ip) and intel.cached(connection, ip) is None:
            intel.remember(connection, ip, intel.ask_providers(ip))
            done += 1
    return done


def heartbeat(connection) -> None:
    connection.execute(
        """INSERT INTO intel_status (id, heartbeat_at, providers, nvd) VALUES (1, now(), %s, %s)
           ON CONFLICT (id) DO UPDATE SET heartbeat_at = now(), providers = EXCLUDED.providers,
             nvd = EXCLUDED.nvd""",
        (intel.configured(), kb.nvd_enabled()),
    )
    connection.commit()
    if path := os.getenv("WORKER_HEARTBEAT_FILE"):
        Path(path).touch()


def main() -> None:
    stop = False

    def halt(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, halt)
    signal.signal(signal.SIGINT, halt)
    log(
        f"started; reputation services: {', '.join(intel.configured()) or 'none (feeds only)'};"
        f" NVD: {'on' if kb.nvd_enabled() else 'off'}"
    )
    while not stop:
        try:
            with connect_postgres() as connection:
                heartbeat(connection)
                refresh_one(connection)
                connection.commit()
                if n := kb.refresh_nvd(connection):
                    log(f"NVD: {n} CVE(s) updated")
                connection.commit()
                if n := enrich(connection):
                    log(f"looked up {n} attacker address(es)")
                heartbeat(connection)
        except psycopg.Error as error:
            log(f"database unavailable: {type(error).__name__}")
        except Exception as error:  # one bad feed or answer must not stop the worker
            log(f"unexpected error: {type(error).__name__}: {str(error)[:120]}")
        for _ in range(INTERVAL):
            if stop:
                break
            time.sleep(1)


if __name__ == "__main__":
    main()
