"""Syslog receiver (UDP and TCP).

Messages are accepted only from inventory devices whose "syslog" switch is on.
The sender is matched by source IP. When the receiver runs behind NAT (for
example Docker Desktop on Windows, where every packet appears to come from the
Docker gateway), it can match the syslog HOSTNAME field instead, but only when
exactly one syslog-enabled device across all organizations has that IP or name.

Run with:  python -m sentinel_api.syslog_receiver
"""

import asyncio
import logging
import os
import time
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address

from psycopg.types.json import Jsonb

from .flows import Flow, extract
from .geoip import is_public
from .live_worker import heartbeat
from .storage import connect_postgres
from .syslog_parse import SyslogMessage, frames, parse

logger = logging.getLogger("sentinel.syslog")

REFRESH_SECONDS = 15
FLUSH_SECONDS = 1.0
BATCH = 500
QUEUE_LIMIT = 20000
TCP_IDLE_SECONDS = 300
MAX_TCP_CLIENTS = 256


def _int_env(name: str, default: int, low: int, high: int) -> int:
    try:
        return min(max(int(os.getenv(name, str(default))), low), high)
    except ValueError:
        return default


@dataclass(frozen=True)
class Owner:
    org_id: object
    asset_id: object


class Router:
    """Maps a message to the organization and asset that own its sender."""

    def __init__(self, match_hostname: bool):
        self.match_hostname = match_hostname
        self.by_address: dict[str, list[Owner]] = {}
        self.by_name: dict[str, list[Owner]] = {}
        self.sites: dict = {}
        self.loaded_at = 0.0

    def load(self, rows) -> None:
        by_address: dict[str, list[Owner]] = defaultdict(list)
        by_name: dict[str, list[Owner]] = defaultdict(list)
        for org_id, asset_id, address, name, sys_name in rows:
            owner = Owner(org_id, asset_id)
            by_address[address].append(owner)
            for value in {name, sys_name}:
                if value:
                    by_name[value.strip().lower()].append(owner)
        self.by_address, self.by_name = dict(by_address), dict(by_name)
        self.loaded_at = time.monotonic()

    def refresh(self) -> None:
        with connect_postgres() as connection:
            self.load(
                connection.execute(
                    """SELECT org_id, id, host(address), name, sys_name FROM assets
                       WHERE syslog_enabled AND NOT simulated"""
                ).fetchall()
            )
            self.sites = {
                row[0]: (row[1], row[2])
                for row in connection.execute(
                    "SELECT org_id, site_lat, site_lon FROM org_settings"
                ).fetchall()
            }

    def owners(self, source: str, message: SyslogMessage) -> list[Owner]:
        owners = self.by_address.get(source)
        if owners:
            return owners
        if not self.match_hostname or not message.hostname:
            return []
        hostname = message.hostname.strip().lower()
        try:
            candidates = self.by_address.get(str(ip_address(hostname)), [])
        except ValueError:
            candidates = self.by_name.get(hostname, [])
        # A name shared by several devices or tenants is ambiguous: drop it.
        return candidates if len(candidates) == 1 else []


class Receiver:
    def __init__(self):
        self.router = Router(
            os.getenv("SYSLOG_MATCH_HOSTNAME", "true").lower() == "true"
        )
        self.queue: list[tuple] = []
        self.rate = _int_env("SYSLOG_MAX_RATE", 500, 1, 100000)  # per source / s
        self.buckets: dict[str, list[float]] = {}
        self.stats = defaultdict(int)
        self.tcp_clients = 0

    def allow(self, source: str) -> bool:
        now = time.monotonic()
        tokens, updated = self.buckets.get(source, (self.rate, now))
        tokens = min(self.rate, tokens + (now - updated) * self.rate)
        if tokens < 1:
            self.buckets[source] = [tokens, now]
            return False
        self.buckets[source] = [tokens - 1, now]
        return True

    def accept(self, data: bytes, source: str, transport: str) -> None:
        self.stats["received"] += 1
        if not data.strip():
            return
        if not self.allow(source):
            self.stats["rate_limited"] += 1
            return
        message = parse(data)
        owners = self.router.owners(source, message)
        if not owners:
            self.stats["unknown_source"] += 1
            return
        if len(self.queue) >= QUEUE_LIMIT:
            self.stats["queue_full"] += 1
            return
        flow = extract(message)
        if flow:
            self.stats["flows"] += 1
        for owner in owners:
            self.queue.append((owner, source, transport, message, flow))
        self.stats["accepted"] += 1

    def flush(self) -> int:
        batch, self.queue = self.queue[:BATCH], self.queue[BATCH:]
        if not batch:
            return 0
        with connect_postgres() as connection, connection.cursor() as cursor:
            cursor.executemany(
                """INSERT INTO syslog_messages (org_id, asset_id, source, transport, facility,
                       severity, hostname, app, vendor, event_type, message, fields)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                [
                    (
                        owner.org_id,
                        owner.asset_id,
                        source,
                        transport,
                        message.facility,
                        message.severity,
                        (message.hostname or "")[:255] or None,
                        (message.app or "")[:64] or None,
                        message.vendor,
                        (message.event_type or "")[:120] or None,
                        message.message,
                        Jsonb(message.fields),
                    )
                    for owner, source, transport, message, _flow in batch
                ],
            )
            flows = [
                (owner, flow, message.vendor)
                for owner, _s, _t, message, flow in batch
                if flow is not None
            ]
            if flows:
                cursor.executemany(
                    """INSERT INTO traffic_events (org_id, asset_id, vendor, action, src, dst,
                           dst_port, src_country, src_city, src_lat, src_lon, dst_country,
                           dst_city, dst_lat, dst_lon)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    [
                        self.flow_row(owner, flow, vendor)
                        for owner, flow, vendor in flows
                    ],
                )
        self.stats["stored"] += len(batch)
        return len(batch)

    def flow_row(self, owner: Owner, flow: Flow, vendor: str | None) -> tuple:
        site = self.router.sites.get(owner.org_id, (41.3111, 69.2797))

        def place(value, address):
            if value:
                return (value.country, value.city, value.lat, value.lon)
            if not is_public(address):
                return (None, None, *site)  # our side of the connection
            return (None, None, None, None)  # public address without GeoIP data

        return (
            owner.org_id,
            owner.asset_id,
            vendor,
            flow.action,
            flow.src,
            flow.dst,
            flow.dst_port,
            *place(flow.src_place, flow.src),
            *place(flow.dst_place, flow.dst),
        )

    def prune(self) -> None:
        days = _int_env("SYSLOG_RETENTION_DAYS", 30, 1, 3650)
        with connect_postgres() as connection:
            for table in ("syslog_messages", "traffic_events"):
                connection.execute(
                    f"""DELETE FROM {table}
                        WHERE received_at < clock_timestamp() - %s * interval '1 day'""",
                    (days,),
                )


class UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, receiver: Receiver):
        self.receiver = receiver

    def datagram_received(self, data, addr):
        self.receiver.accept(data, addr[0], "udp")


async def handle_tcp(receiver: Receiver, reader, writer) -> None:
    source = writer.get_extra_info("peername")[0]
    if receiver.tcp_clients >= MAX_TCP_CLIENTS:
        writer.close()
        return
    receiver.tcp_clients += 1
    buffer = bytearray()
    try:
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), TCP_IDLE_SECONDS)
            if not chunk:
                break
            buffer.extend(chunk)
            for frame in frames(buffer):
                receiver.accept(frame, source, "tcp")
    except (TimeoutError, ConnectionError):
        pass
    finally:
        receiver.tcp_clients -= 1
        writer.close()


async def maintenance(receiver: Receiver, stop: asyncio.Event) -> None:
    last_prune = 0.0
    while not stop.is_set():
        try:
            if time.monotonic() - receiver.router.loaded_at > REFRESH_SECONDS:
                await asyncio.to_thread(receiver.router.refresh)
            while await asyncio.to_thread(receiver.flush) == BATCH:
                pass
            if time.monotonic() - last_prune > 3600:
                await asyncio.to_thread(receiver.prune)
                last_prune = time.monotonic()
            await asyncio.to_thread(
                heartbeat,
                "syslog",
                {
                    **receiver.stats,
                    "devices": sum(map(len, receiver.router.by_address.values())),
                    "tcp_clients": receiver.tcp_clients,
                },
            )
        except Exception as error:  # database hiccup: keep listening
            logger.warning("Syslog maintenance failed: %s", type(error).__name__)
        try:
            await asyncio.wait_for(stop.wait(), FLUSH_SECONDS)
        except TimeoutError:
            pass


async def serve(stop: asyncio.Event | None = None) -> None:
    stop = stop or asyncio.Event()
    host = os.getenv("SYSLOG_LISTEN_HOST", "0.0.0.0")
    port = _int_env("SYSLOG_LISTEN_PORT", 5514, 1, 65535)
    receiver = Receiver()
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: UdpProtocol(receiver), local_addr=(host, port)
    )
    server = await asyncio.start_server(
        lambda reader, writer: handle_tcp(receiver, reader, writer), host, port
    )
    logger.info("Syslog receiver listening on %s:%s (udp+tcp)", host, port)
    try:
        await maintenance(receiver, stop)
    finally:
        transport.close()
        server.close()
        await asyncio.to_thread(receiver.flush)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(serve())
