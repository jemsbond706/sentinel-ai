"""Nazar collector agent: runs inside the customer network and checks reachability of assigned assets.

It only connects out to the Nazar API (HTTPS), so no inbound port is needed. It uses the system `ping`
command, so it needs no raw-socket privilege. Standard library only, so it can run from a single file:

    NAZAR_URL=https://nazar.example.org NAZAR_ENROLLMENT_TOKEN=nze_... python collector_agent.py

The first run exchanges the one-time enrollment token for a secret stored in NAZAR_STATE_FILE (mode 0600).
Later runs use the stored secret. If Nazar revokes the collector, the agent stops.

Safety on this side too: it pings only what Nazar assigned, only unicast private, shared or documentation
addresses, at most PARALLEL at a time, one echo each with a timeout; results wait in a bounded queue while
Nazar is unreachable and are resent (Nazar drops duplicates).

Optional SNMP (v2c or v3): with NAZAR_SNMP_FILE pointing to a local JSON file of profiles and the `pysnmp`
package installed, the agent also reads sysName, sysDescr, sysObjectID and sysUpTime from each assigned device
whose address a profile matches. Communities and SNMPv3 keys stay in that file on this machine: they are never
sent to Nazar, only the four read values are.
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

VERSION = "1.1.0"
PARALLEL = 8
QUEUE_LIMIT = 2000
BATCH = 200
BATCH_BYTES = 200 * 1024  # Nazar accepts up to 256 KiB per request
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
SNMP_OIDS = {
    "sys_descr": "1.3.6.1.2.1.1.1.0",
    "sys_object_id": "1.3.6.1.2.1.1.2.0",
    "uptime": "1.3.6.1.2.1.1.3.0",
    "sys_name": "1.3.6.1.2.1.1.5.0",
}
SNMP_AUTH = ("SHA", "SHA-256", "SHA-512")
# AES-256 derives its key as RFC 3826 drafts and net-snmp do (Blumenthal). AES-256-C is Cisco's key extension
# (Reeder). They differ only with SHA-1 authentication, whose hash is shorter than an AES-256 key.
SNMP_PRIV = ("AES-128", "AES-256", "AES-256-C")
OBJECT_ID = re.compile(r"\.?[0-9][0-9.]{0,127}")
# Nazar refuses these batches for what they contain, so sending them again would block the queue for ever.
UNSENDABLE = {400, 413, 422}
TIME = re.compile(r"time[=<]\s*([0-9]+(?:[.,][0-9]+)?)\s*ms", re.IGNORECASE)


class SnmpProfile:
    """One set of SNMP credentials and the networks it applies to. Never printed with its secrets."""

    def __init__(self, raw: dict):
        if not isinstance(raw, dict):
            raise ValueError("each profile must be an object")
        self.name = str(raw.get("name", "")).strip()[:40] or "profile"
        self.version = raw.get("version")
        if self.version not in ("v2c", "v3"):
            raise ValueError(f"{self.name}: version must be v2c or v3")
        self.port = int(raw.get("port", 161))
        if not 1 <= self.port <= 65535:
            raise ValueError(f"{self.name}: port must be 1-65535")
        self.networks = [
            ipaddress.ip_network(str(n), strict=False) for n in raw.get("match", [])
        ]
        if not self.networks:
            raise ValueError(
                f"{self.name}: match needs at least one network, e.g. 10.0.0.0/24"
            )
        self.community = raw.get("community")
        self.username = raw.get("username")
        self.auth_protocol = raw.get("auth_protocol", "SHA-256")
        self.auth_key = raw.get("auth_key")
        self.priv_protocol = raw.get("priv_protocol", "AES-128")
        self.priv_key = raw.get("priv_key")
        if self.version == "v2c":
            if not isinstance(self.community, str) or not self.community:
                raise ValueError(f"{self.name}: v2c needs a community")
        else:
            if (
                not self.username
                or self.auth_protocol not in SNMP_AUTH
                or self.priv_protocol not in SNMP_PRIV
            ):
                raise ValueError(
                    f"{self.name}: v3 needs username, auth_protocol {SNMP_AUTH} and priv_protocol {SNMP_PRIV}"
                )
            # authPriv only: a key shorter than 8 characters is rejected by the standard.
            for label, key in (
                ("auth_key", self.auth_key),
                ("priv_key", self.priv_key),
            ):
                if not isinstance(key, str) or len(key) < 8:
                    raise ValueError(
                        f"{self.name}: {label} must have at least 8 characters"
                    )

    def covers(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        return any(ip in network for network in self.networks)

    def __repr__(self) -> str:
        return f"SnmpProfile(name={self.name!r}, version={self.version!r}, port={self.port})"


def load_snmp_profiles(path: str) -> list[SnmpProfile]:
    """Profiles from the local file; an empty list when no file is configured."""
    if not path:
        return []
    if os.name == "posix" and os.stat(path).st_mode & 0o077:
        logger.warning(
            "%s can be read by other accounts; run: chmod 600 %s", path, path
        )
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    raw = data.get("profiles") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        raise ValueError('the SNMP file needs {"profiles": [...]}')
    return [SnmpProfile(item) for item in raw[:50]]


def snmp_available() -> bool:
    try:
        import pysnmp.hlapi.v3arch.asyncio  # noqa: F401
    except ImportError:
        return False
    return True


def _snmp_auth(profile: SnmpProfile):
    from pysnmp.hlapi.v3arch import asyncio as snmp

    if profile.version == "v2c":
        return snmp.CommunityData(profile.community, mpModel=1)
    auth = {
        "SHA": snmp.usmHMACSHAAuthProtocol,
        "SHA-256": snmp.usmHMAC192SHA256AuthProtocol,
        "SHA-512": snmp.usmHMAC384SHA512AuthProtocol,
    }[profile.auth_protocol]
    privacy = {
        "AES-128": snmp.usmAesCfb128Protocol,
        "AES-256": snmp.usmAesBlumenthalCfb256Protocol,
        "AES-256-C": snmp.usmAesCfb256Protocol,
    }[profile.priv_protocol]
    return snmp.UsmUserData(
        profile.username,
        authKey=profile.auth_key,
        privKey=profile.priv_key,
        authProtocol=auth,
        privProtocol=privacy,
    )


def _snmp_error(indication) -> str:
    text = str(indication).lower()
    if "timeout" in text or "no snmp response" in text:
        return "timeout"
    if any(
        word in text
        for word in ("digest", "usm", "unknown user", "decrypt", "authoriz", "wrong")
    ):
        return "auth"
    return "error"


async def _snmp_get(address: str, profile: SnmpProfile, timeout: float) -> dict:
    from pysnmp.hlapi.v3arch import asyncio as snmp

    engine = snmp.SnmpEngine()
    try:
        target = await snmp.UdpTransportTarget.create(
            (address, profile.port), timeout=timeout, retries=1
        )
        indication, status, _index, binds = await snmp.get_cmd(
            engine,
            _snmp_auth(profile),
            target,
            snmp.ContextData(),
            *(snmp.ObjectType(snmp.ObjectIdentity(oid)) for oid in SNMP_OIDS.values()),
        )
    except Exception:  # pysnmp raises many internal types; report a safe code only
        return {"ok": False, "version": profile.version, "error": "error"}
    finally:
        engine.close_dispatcher()
    if indication:
        return {
            "ok": False,
            "version": profile.version,
            "error": _snmp_error(indication),
        }
    if status:
        return {"ok": False, "version": profile.version, "error": "error"}
    by_oid = {oid: key for key, oid in SNMP_OIDS.items()}
    values: dict = {}
    for name, value in binds:
        key = by_oid.get(str(name).lstrip("."))
        if key is None or value.__class__.__name__ in {
            "NoSuchObject",
            "NoSuchInstance",
            "EndOfMibView",
        }:
            continue
        values[key] = str(value) if key == "sys_object_id" else value.prettyPrint()
    uptime = values.get("uptime", "")
    return {
        "ok": True,
        "version": profile.version,
        "sys_name": (values.get("sys_name") or "")[:255] or None,
        "sys_descr": (values.get("sys_descr") or "")[:500] or None,
        "sys_object_id": object_id
        if OBJECT_ID.fullmatch(object_id := values.get("sys_object_id") or "")
        else None,
        "uptime_seconds": int(uptime) // 100 if uptime.isdigit() else None,
    }


def snmp_read(address: str, profile: SnmpProfile, timeout_ms: int) -> dict:
    """The four system values from one device, or {ok: False, error} with a safe error code."""
    if not snmp_available():
        return {"ok": False, "version": profile.version, "error": "unavailable"}
    import asyncio

    return asyncio.run(_snmp_get(address, profile, max(timeout_ms, 500) / 1000))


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
    def __init__(
        self,
        client: Client,
        pinger=ping,
        clock=lambda: datetime.now(UTC),
        profiles: list[SnmpProfile] | None = None,
        snmp=snmp_read,
    ):
        self.client, self.pinger, self.clock = client, pinger, clock
        self.profiles, self.snmp = profiles or [], snmp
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
            result = {
                "asset_id": asset_id,
                "observed_at": observed.isoformat(),
                **self.pinger(address, timeout),
            }
            profile = next((p for p in self.profiles if p.covers(address)), None)
            if profile is not None:
                result["snmp"] = self.snmp(address, profile, timeout)
            return result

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
                batch, size = [], 0
                for item in self.queue[:BATCH]:
                    size += len(json.dumps(item)) + 2
                    if batch and size > BATCH_BYTES:
                        break
                    batch.append(item)
            if not batch:
                return
            try:
                answer = self.client.call(
                    "POST", "/collector-agent/results", {"results": batch}
                )
            except HTTPError as error:
                if error.code not in UNSENDABLE:
                    raise
                logger.warning(
                    "Nazar refused a batch of %d results (HTTP %d); dropped it",
                    len(batch),
                    error.code,
                )
                answer = None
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
    try:
        profiles = load_snmp_profiles(os.environ.get("NAZAR_SNMP_FILE", ""))
    except (OSError, ValueError) as error:
        logger.error("SNMP profiles not loaded: %s", error)
        return 5
    if profiles:
        logger.info(
            "SNMP profiles: %s%s",
            ", ".join(p.name for p in profiles),
            ""
            if snmp_available()
            else " (install pysnmp to use them: pip install pysnmp==7.1.36)",
        )
    agent = Agent(client, profiles=profiles)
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
