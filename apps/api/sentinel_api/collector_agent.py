"""Nazar collector agent: runs inside the customer network and checks reachability of assigned assets.

It only connects out to the Nazar API (HTTPS), so no inbound port is needed. It uses the system `ping`
command, so it needs no raw-socket privilege. Standard library only, so it can run from a single file:

    NAZAR_URL=https://nazar.example.org NAZAR_ENROLLMENT_TOKEN=nze_... python collector_agent.py

The first run exchanges the one-time enrollment token for a secret stored in NAZAR_STATE_FILE (mode 0600).
Later runs use the stored secret. If Nazar revokes the collector, the agent stops.

Safety on this side too: it pings only what Nazar assigned, only unicast private, shared or documentation
addresses, at most PARALLEL at a time, one echo each with a timeout; results wait in a bounded queue while
Nazar is unreachable and are resent (Nazar drops duplicates).
"""

import ipaddress
import json
import logging
import os
import platform
import re
import signal
import socket
import ssl
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

VERSION = "1.0.0"
PARALLEL = 8
QUEUE_LIMIT = 2000
BATCH = 200
logger = logging.getLogger("nazar.collector")

ALLOWED = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "fc00::/7",
        "2001:db8::/32",
    )
]
TIME = re.compile(r"time[=<]\s*([0-9]+(?:[.,][0-9]+)?)\s*ms", re.IGNORECASE)


class Revoked(Exception):
    """Nazar no longer accepts this collector's secret."""


def safe_address(text: str) -> str | None:
    """The address in canonical form when it may be pinged, else None."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if (
        address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or not any(address in network for network in ALLOWED)
    ):
        return None
    return str(address)


def ping_command(address: str, timeout_ms: int, system: str | None = None) -> list[str]:
    system = system or platform.system()
    v6 = ":" in address
    if system == "Windows":
        return ["ping", "-6" if v6 else "-4", "-n", "1", "-w", str(timeout_ms), address]
    seconds = str(max(1, round(timeout_ms / 1000)))
    if system == "Darwin":  # macOS: -W is in milliseconds; ping6 has no timeout flag
        if v6:
            return ["ping6", "-n", "-c", "1", address]
        return ["ping", "-n", "-c", "1", "-W", str(timeout_ms), address]
    return ["ping", "-6" if v6 else "-4", "-n", "-c", "1", "-W", seconds, address]


def parse_latency(output: str) -> int | None:
    match = TIME.search(output)
    if not match:
        return None
    return max(0, round(float(match.group(1).replace(",", "."))))


def ping(address: str, timeout_ms: int, run=subprocess.run) -> dict:
    """One ICMP echo. The address was checked by safe_address; it is passed as a separate argument."""
    try:
        done = run(
            ping_command(address, timeout_ms),
            capture_output=True,
            text=True,
            timeout=timeout_ms / 1000 + 2,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"reachable": False, "latency_ms": None, "error": "timeout"}
    except OSError as error:
        raise RuntimeError(f"cannot run ping: {error}") from error
    latency = parse_latency(done.stdout)
    # Windows `ping` exits 0 for "Destination host unreachable" replies from a router; require a time.
    if done.returncode == 0 and latency is not None:
        return {"reachable": True, "latency_ms": latency, "error": None}
    return {"reachable": False, "latency_ms": None, "error": "unreachable"}


class Client:
    def __init__(self, base: str, opener=urlopen, insecure_http: bool = False):
        base = base.rstrip("/")
        if not base.startswith("https://") and not insecure_http:
            raise ValueError(
                "NAZAR_URL must start with https:// (NAZAR_ALLOW_HTTP=true for a lab)"
            )
        self.base, self.opener, self.secret = base, opener, ""
        self.context = ssl.create_default_context()

    def call(self, method: str, path: str, body=None, secret: str | None = None):
        data = None if body is None else json.dumps(body, default=str).encode()
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"nazar-collector/{VERSION}",
        }
        token = secret if secret is not None else self.secret
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(self.base + path, data=data, method=method, headers=headers)
        kwargs = {"timeout": 15}
        if self.base.startswith("https://"):
            kwargs["context"] = self.context
        try:
            with self.opener(request, **kwargs) as response:
                text = response.read(1_000_000).decode()
        except HTTPError as error:
            if error.code == 401:
                raise Revoked(path) from error
            raise
        return json.loads(text) if text else None

    def enroll(self, token: str) -> dict:
        return self.call(
            "POST",
            "/collector-agent/enroll",
            {"token": token, "host": socket.gethostname()[:120], "version": VERSION},
            secret="",
        )


def load_secret(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle).get("secret", "")
    except (OSError, ValueError):
        return ""


def save_secret(path: str, enrolled: dict) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "collector_id": str(enrolled["collector_id"]),
                "secret": enrolled["secret"],
            },
            handle,
        )


class Agent:
    def __init__(self, client: Client, pinger=ping, clock=lambda: datetime.now(UTC)):
        self.client, self.pinger, self.clock = client, pinger, clock
        self.queue: list[dict] = []
        self.lock = threading.Lock()

    def check(self, tasks: dict) -> list[dict]:
        timeout = min(max(int(tasks.get("timeout_ms", 1000)), 200), 5000)
        work = []
        for target in tasks.get("targets", [])[:500]:
            address = safe_address(str(target.get("address", "")))
            if address is None:
                logger.warning(
                    "Refusing to ping %r: not a private unicast address",
                    target.get("address"),
                )
                continue
            work.append((target["asset_id"], address))

        def one(item):
            asset_id, address = item
            observed = self.clock()
            result = self.pinger(address, timeout)
            return {"asset_id": asset_id, "observed_at": observed.isoformat(), **result}

        with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
            return list(pool.map(one, work))

    def enqueue(self, results: list[dict]) -> None:
        with self.lock:
            self.queue.extend(results)
            if len(self.queue) > QUEUE_LIMIT:
                dropped = len(self.queue) - QUEUE_LIMIT
                del self.queue[:dropped]
                logger.warning(
                    "Result queue full: dropped the %d oldest results", dropped
                )

    def flush(self) -> None:
        while True:
            with self.lock:
                batch = self.queue[:BATCH]
            if not batch:
                return
            answer = self.client.call(
                "POST", "/collector-agent/results", {"results": batch}
            )
            with self.lock:
                del self.queue[: len(batch)]
            if answer and answer.get("rejected"):
                logger.info(
                    "Nazar rejected %s results (no longer assigned or too old)",
                    answer["rejected"],
                )

    def cycle(self) -> int:
        """One round: fetch tasks, ping, send. Returns the number of seconds until the next round."""
        tasks = self.client.call("GET", "/collector-agent/tasks")
        self.enqueue(self.check(tasks))
        try:
            self.flush()
        except (URLError, HTTPError, OSError, ValueError) as error:
            logger.warning(
                "Could not send results (%s); %d queued", error, len(self.queue)
            )
        return min(max(int(tasks.get("interval_seconds", 60)), 30), 3600)


def run(stop: threading.Event) -> int:
    base = os.environ.get("NAZAR_URL", "")
    state = os.environ.get("NAZAR_STATE_FILE", "nazar-collector.json")
    client = Client(
        base, insecure_http=os.environ.get("NAZAR_ALLOW_HTTP", "") == "true"
    )
    client.secret = load_secret(state)
    if not client.secret:
        token = os.environ.get("NAZAR_ENROLLMENT_TOKEN", "").strip()
        if not token:
            logger.error("No stored secret and no NAZAR_ENROLLMENT_TOKEN")
            return 2
        try:
            enrolled = client.enroll(token)
        except Revoked:
            logger.error("Enrollment token is not valid (used, expired or revoked)")
            return 3
        save_secret(state, enrolled)
        client.secret = enrolled["secret"]
        logger.info("Enrolled as collector %s", enrolled.get("name"))
    agent = Agent(client)
    failures = 0
    while not stop.is_set():
        try:
            delay = agent.cycle()
            failures = 0
        except Revoked:
            logger.error("Nazar revoked this collector; stopping")
            return 4
        except (URLError, HTTPError, OSError, ValueError) as error:
            failures += 1
            delay = min(300, 5 * 2**failures)
            logger.warning("Nazar unreachable (%s); retry in %d s", error, delay)
        stop.wait(delay)
    return 0


def main() -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    return run(stop)


if __name__ == "__main__":
    raise SystemExit(main())
