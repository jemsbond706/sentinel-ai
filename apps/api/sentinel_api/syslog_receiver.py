"""Syslog receiver: a separate process (its own container) so that a message flood can never slow the API.

UDP and TCP on one unprivileged port, and TLS with client certificates on another when it is configured. A message is accepted only from a sender inside an enabled, registered
source network; each source has a token-bucket rate limit, the in-memory queue is bounded, and storage is
bounded by age and by a per-organization row cap. Nothing in a message is executed or interpreted."""

import asyncio
import logging
import os
import signal
import ssl
import time
from collections import Counter, deque
from datetime import UTC, datetime

import psycopg

from .syslog_parse import (
    FrameError,
    Framer,
    Source,
    SourceMap,
    TokenBucket,
    parse,
    validate_network,
)
from .storage import connect_postgres

logger = logging.getLogger("sentinel.syslog")


def env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        return default
    return max(low, min(high, value))


PORT = env_int("SYSLOG_PORT", 5514, 1024, 65535)
RATE = env_int("SYSLOG_RATE_PER_SOURCE", 50, 1, 5000)
BURST = env_int("SYSLOG_BURST_PER_SOURCE", 500, 1, 50000)
MAX_PENDING = env_int("SYSLOG_MAX_PENDING", 20000, 100, 500000)
TLS_PORT = env_int("SYSLOG_TLS_PORT", 6514, 1024, 65535)
BATCH = 1000
RETENTION_DAYS = env_int("SYSLOG_RETENTION_DAYS", 90, 1, 1095)
MAX_PER_ORG = env_int("SYSLOG_MAX_MESSAGES_PER_ORG", 1000000, 1000, 50_000_000)
MAX_TCP = env_int("SYSLOG_MAX_TCP_CONNECTIONS", 200, 1, 5000)
TCP_IDLE_SECONDS = 120
REFRESH_SECONDS = 5
HEARTBEAT = os.getenv("WORKER_HEARTBEAT_FILE", "")


class Receiver:
    def __init__(self) -> None:
        self.sources = SourceMap([])
        self.buckets: dict = {}
        self.pending: deque = deque()
        self.refused: Counter = (
            Counter()
        )  # source id, of messages over a weaker channel than it must use
        self.stats: dict = {}  # source id -> [received, dropped, last_seen, last_sender]
        self.unknown: Counter = Counter()
        self.tcp_connections = 0
        self.refused_tcp = 0
        self.wake = asyncio.Event()

    def count(self, source: Source, accepted: bool, sender: str) -> None:
        entry = self.stats.setdefault(source.id, [source.org_id, 0, 0, None, None])
        entry[1 if accepted else 2] += 1
        entry[3] = datetime.now(UTC)
        entry[4] = sender

    def note_unknown(self, sender: str) -> None:
        if (
            len(self.unknown) < 1000 or sender in self.unknown
        ):  # bounded memory under spoofed floods
            self.unknown[sender] += 1

    def accept(self, raw: bytes, sender: str, transport: str) -> bool:
        source = self.sources.match(sender)
        if source is None:
            self.note_unknown(sender)
            return False
        if not source.takes(transport):
            self.refused[(source.org_id, source.id)] += 1
            return True
        now = time.monotonic()
        bucket = self.buckets.get(source.id)
        if bucket is None:
            bucket = self.buckets[source.id] = TokenBucket(RATE, BURST, now)
        if not bucket.allow(now) or len(self.pending) >= MAX_PENDING:
            self.count(source, False, sender)
            return True
        parsed = parse(raw)
        self.pending.append((source, sender, transport, datetime.now(UTC), parsed))
        self.count(source, True, sender)
        if len(self.pending) >= BATCH:
            self.wake.set()
        return True

    # Database work runs in a thread; the event loop keeps receiving meanwhile.
    def load_sources(self) -> None:
        with connect_postgres() as connection:
            rows = connection.execute(
                "SELECT org_id, id, network::text, transport FROM syslog_sources WHERE enabled"
            ).fetchall()
        sources = []
        for org_id, source_id, network, transport in rows:
            try:
                sources.append(
                    Source(org_id, source_id, validate_network(network), transport)
                )
            except ValueError:
                logger.warning("Ignoring invalid syslog source network %s", network)
        self.sources = SourceMap(sources)
        live = {source.id for source in sources}
        self.buckets = {
            key: value for key, value in self.buckets.items() if key in live
        }

    def flush(self) -> int:
        batch = [self.pending.popleft() for _ in range(min(BATCH, len(self.pending)))]
        stats, self.stats = self.stats, {}
        refused, self.refused = self.refused, Counter()
        if not batch and not stats and not refused:
            return 0
        columns: list[list] = [[] for _ in range(14)]
        for source, sender, transport, received, p in batch:
            for column, value in zip(
                columns,
                (
                    source.org_id,
                    source.id,
                    received,
                    sender,
                    transport,
                    p.format,
                    p.facility,
                    p.severity,
                    p.event_time,
                    p.hostname,
                    p.app,
                    p.procid,
                    p.msgid,
                    p.message,
                ),
                strict=True,
            ):
                column.append(value)
        try:
            with connect_postgres() as connection:
                if batch:
                    # The join re-checks at write time that the source still exists, is enabled and still
                    # covers the sender: a source deleted a moment ago cannot receive messages.
                    connection.execute(
                        """INSERT INTO syslog_messages (org_id, source_id, received_at, sender, transport, format,
                               facility, severity, event_time, hostname, app, procid, msgid, message)
                           SELECT s.org_id, s.id, m.received_at, m.sender, m.transport, m.format, m.facility,
                                  m.severity, m.event_time, m.hostname, m.app, m.procid, m.msgid, m.message
                           FROM unnest(%s::uuid[], %s::uuid[], %s::timestamptz[], %s::inet[], %s::text[],
                                       %s::text[], %s::smallint[], %s::smallint[], %s::timestamptz[], %s::text[],
                                       %s::text[], %s::text[], %s::text[], %s::text[]) WITH ORDINALITY
                                AS m(org_id, source_id, received_at, sender, transport, format, facility, severity,
                                     event_time, hostname, app, procid, msgid, message, position)
                           JOIN syslog_sources s ON s.org_id = m.org_id AND s.id = m.source_id
                                AND s.enabled AND m.sender <<= s.network
                           -- Identity values follow arrival order, so "newest first" really is newest first.
                           ORDER BY m.position""",
                        columns,
                    )
                for source_id, (
                    org_id,
                    received,
                    dropped,
                    seen,
                    sender,
                ) in stats.items():
                    connection.execute(
                        """UPDATE syslog_sources SET received = received + %s, dropped = dropped + %s,
                               last_seen = greatest(last_seen, %s), last_sender = %s
                           WHERE org_id = %s AND id = %s""",
                        (received, dropped, seen, sender, org_id, source_id),
                    )
                for (org_id, source_id), n in refused.items():
                    connection.execute(
                        "UPDATE syslog_sources SET refused = refused + %s WHERE org_id = %s AND id = %s",
                        (n, org_id, source_id),
                    )
        except psycopg.Error:
            self.refused.update(refused)
            # Put the batch and the counters back so the next flush retries them. Whatever no longer fits in
            # the bounded queue is lost; it is logged, never silently ignored.
            room = MAX_PENDING - len(self.pending)
            self.pending.extendleft(reversed(batch[:room]))
            if len(batch) > room:
                logger.warning("Syslog queue full: %d messages lost", len(batch) - room)
            for source_id, (org_id, received, dropped, seen, sender) in stats.items():
                current = self.stats.setdefault(source_id, [org_id, 0, 0, seen, sender])
                current[1] += received
                current[2] += dropped
            raise
        return len(batch)

    def heartbeat(self) -> None:
        with connect_postgres() as connection:
            connection.execute(
                """INSERT INTO syslog_receiver_status (id, heartbeat_at, port, retention_days, rate_per_source,
                       burst_per_source, max_per_org)
                   VALUES (1, clock_timestamp(), %s, %s, %s, %s, %s)
                   ON CONFLICT (id) DO UPDATE SET heartbeat_at = EXCLUDED.heartbeat_at, port = EXCLUDED.port,
                       retention_days = EXCLUDED.retention_days, rate_per_source = EXCLUDED.rate_per_source,
                       burst_per_source = EXCLUDED.burst_per_source, max_per_org = EXCLUDED.max_per_org""",
                (PORT, RETENTION_DAYS, RATE, BURST, MAX_PER_ORG),
            )
        if HEARTBEAT:
            with open(HEARTBEAT, "w", encoding="ascii") as handle:
                handle.write(str(time.time()))

    def retention(self) -> int:
        """Delete by age, then trim each organization to its row cap. Small batches keep every statement
        well inside the 2 s statement timeout."""
        removed = 0
        with connect_postgres() as connection:
            organizations = [
                row[0]
                for row in connection.execute(
                    "SELECT DISTINCT org_id FROM syslog_sources"
                ).fetchall()
            ]
        for org_id in organizations:
            for _ in range(200):
                with connect_postgres() as connection:
                    count = connection.execute(
                        """DELETE FROM syslog_messages WHERE org_id = %s AND id IN (
                               SELECT id FROM syslog_messages WHERE org_id = %s
                                 AND received_at < now() - %s * interval '1 day'
                               ORDER BY id LIMIT 5000)""",
                        (org_id, org_id, RETENTION_DAYS),
                    ).rowcount
                removed += count
                if count < 5000:
                    break
            with connect_postgres() as connection:
                boundary = connection.execute(
                    """SELECT id FROM syslog_messages WHERE org_id = %s
                       ORDER BY id DESC OFFSET %s LIMIT 1""",
                    (org_id, MAX_PER_ORG),
                ).fetchone()
            if boundary:
                logger.warning(
                    "An organization reached %d syslog messages before they were %d days old",
                    MAX_PER_ORG,
                    RETENTION_DAYS,
                )
                with connect_postgres() as connection:
                    connection.execute(
                        "UPDATE syslog_sources SET trimmed_at = now() WHERE org_id = %s",
                        (org_id,),
                    )
            while boundary:
                with connect_postgres() as connection:
                    count = connection.execute(
                        """DELETE FROM syslog_messages WHERE org_id = %s AND id IN (
                               SELECT id FROM syslog_messages WHERE org_id = %s AND id <= %s
                               ORDER BY id LIMIT 5000)""",
                        (org_id, org_id, boundary[0]),
                    ).rowcount
                removed += count
                if count < 5000:
                    break
        return removed

    def report_unknown(self) -> None:
        if self.refused_tcp:
            logger.warning(
                "Refused %d TCP connections over the limit of %d",
                self.refused_tcp,
                MAX_TCP,
            )
            self.refused_tcp = 0
        if not self.unknown:
            return
        total = sum(self.unknown.values())
        top = ", ".join(f"{ip} ({n})" for ip, n in self.unknown.most_common(5))
        logger.warning(
            "Dropped %d messages from %d unregistered senders: %s",
            total,
            len(self.unknown),
            top,
        )
        self.unknown.clear()


class UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, receiver: Receiver):
        self.receiver = receiver

    def datagram_received(self, data: bytes, addr) -> None:
        self.receiver.accept(data, addr[0], "udp")


def tls_context() -> ssl.SSLContext | None:
    """TLS is on when a certificate is given. Senders must always show one signed by SYSLOG_TLS_CA."""
    certificate = os.getenv("SYSLOG_TLS_CERT", "")
    if not certificate:
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, os.environ["SYSLOG_TLS_KEY"])
    context.load_verify_locations(os.environ["SYSLOG_TLS_CA"])
    context.verify_mode = ssl.CERT_REQUIRED
    return context


async def handle_tcp(
    receiver: Receiver,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    transport: str = "tcp",
) -> None:
    sender = writer.get_extra_info("peername")[0]
    # Unregistered senders and connections over the limit are closed before anything is read.
    if receiver.sources.match(sender) is None:
        receiver.note_unknown(sender)
        writer.close()
        return
    if receiver.tcp_connections >= MAX_TCP:
        receiver.refused_tcp += (
            1  # reported once a minute, so a connection flood cannot flood the log
        )
        writer.close()
        return
    receiver.tcp_connections += 1
    framer = Framer()
    try:
        while True:
            data = await asyncio.wait_for(reader.read(16384), TCP_IDLE_SECONDS)
            if not data:
                break
            for frame in framer.feed(data):
                if not receiver.accept(frame, sender, transport):
                    return  # the source was disabled or deleted while connected
    except (TimeoutError, FrameError, ConnectionError):
        pass
    finally:
        receiver.tcp_connections -= 1
        writer.close()


async def run(stop: asyncio.Event) -> None:
    receiver = Receiver()
    loop = asyncio.get_running_loop()
    failures = 0
    while True:
        try:
            await asyncio.to_thread(receiver.load_sources)
            await asyncio.to_thread(receiver.heartbeat)
            break
        except psycopg.Error as error:
            failures += 1
            logger.warning("Database not ready (%s); retrying", type(error).__name__)
            if failures > 60 or stop.is_set():
                raise
            await asyncio.sleep(2)
    transport, _ = await loop.create_datagram_endpoint(
        lambda: UdpProtocol(receiver), local_addr=("0.0.0.0", PORT)
    )
    server = await asyncio.start_server(
        lambda r, w: handle_tcp(receiver, r, w), "0.0.0.0", PORT, limit=65536
    )
    context, secure = tls_context(), None
    if context:
        secure = await asyncio.start_server(
            lambda r, w: handle_tcp(receiver, r, w, "tls"),
            "0.0.0.0",
            TLS_PORT,
            limit=65536,
            ssl=context,
            ssl_handshake_timeout=10,
        )
        logger.info("Syslog over TLS listening on %d/tcp", TLS_PORT)
    logger.info(
        "Syslog receiver listening on %d/udp and %d/tcp (%d sources, %d msg/s per source)",
        PORT,
        PORT,
        receiver.sources.count,
        RATE,
    )
    last_refresh = last_report = time.monotonic()
    last_retention = 0.0
    failures = 0
    try:
        while not stop.is_set():
            try:
                await asyncio.wait_for(receiver.wake.wait(), timeout=1)
            except TimeoutError:
                pass
            receiver.wake.clear()
            now = time.monotonic()
            try:
                while await asyncio.to_thread(receiver.flush) >= BATCH:
                    pass
                if now - last_refresh >= REFRESH_SECONDS:
                    await asyncio.to_thread(receiver.load_sources)
                    await asyncio.to_thread(receiver.heartbeat)
                    last_refresh = now
                if now - last_retention >= 3600:
                    removed = await asyncio.to_thread(receiver.retention)
                    if removed:
                        logger.info("Retention removed %d syslog messages", removed)
                    last_retention = now
                failures = 0
            except psycopg.Error as error:
                failures += 1
                logger.warning(
                    "Syslog database write failed: %s (%d pending)",
                    type(error).__name__,
                    len(receiver.pending),
                )
                await asyncio.sleep(min(30, 2**failures))
            if now - last_report >= 60:
                receiver.report_unknown()
                last_report = now
    finally:
        transport.close()
        server.close()
        if secure:
            secure.close()
        try:
            await asyncio.to_thread(receiver.flush)
        except psycopg.Error:
            logger.warning(
                "Final flush failed; %d messages lost", len(receiver.pending)
            )


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )

    async def entry() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for name in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(name, stop.set)
        await run(stop)

    asyncio.run(entry())


if __name__ == "__main__":
    main()
