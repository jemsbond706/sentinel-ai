"""Real network checks: ICMP echo, TCP connect and SNMP v2c/v3 GET.

Callers must check scope (see scope.py) before calling anything here. The
functions never raise for network failures; they return a result with a short,
safe error code instead.
"""

import asyncio
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Literal

from icmplib import async_ping
from icmplib.exceptions import ICMPLibError, SocketPermissionError

from .vendors import identify

ErrorCode = Literal["unreachable", "timeout", "refused", "auth", "error"]

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"


def default_timeout() -> float:
    try:
        return min(max(float(os.getenv("LIVE_TIMEOUT_SECONDS", "1.5")), 0.2), 10.0)
    except ValueError:
        return 1.5


@dataclass(frozen=True)
class SnmpCredentials:
    version: Literal["v2c", "v3"]
    port: int = 161
    community: str | None = None
    username: str | None = None
    auth_protocol: str | None = None
    auth_key: str | None = None
    priv_protocol: str | None = None
    priv_key: str | None = None

    def __repr__(self) -> str:  # never print secrets in logs
        return f"SnmpCredentials(version={self.version!r}, port={self.port})"


@dataclass
class CheckOutcome:
    ok: bool
    latency_ms: int | None = None
    error: ErrorCode | None = None


@dataclass
class SnmpFacts:
    ok: bool
    error: ErrorCode | None = None
    latency_ms: int | None = None
    sys_name: str | None = None
    sys_descr: str | None = None
    sys_object_id: str | None = None
    uptime_seconds: int | None = None
    vendor: str | None = None


@dataclass
class ProbeReport:
    address: str
    icmp: CheckOutcome | None = None
    tcp: dict[int, CheckOutcome] = field(default_factory=dict)
    snmp: SnmpFacts | None = None
    snmp_version: str = "v2c"

    @property
    def reachable(self) -> bool:
        if self.icmp is not None and self.icmp.ok:
            return True
        if any(outcome.ok for outcome in self.tcp.values()):
            return True
        return bool(self.snmp and self.snmp.ok)

    @property
    def primary(self) -> tuple[str | None, CheckOutcome | SnmpFacts | None]:
        if self.icmp is not None:
            return "icmp", self.icmp
        if self.tcp:
            port = min(self.tcp)
            return "tcp", self.tcp[port]
        if self.snmp is not None:
            return f"snmp{self.snmp_version}", self.snmp
        return None, None

    @property
    def latency_ms(self) -> int | None:
        values = [
            outcome.latency_ms
            for outcome in (self.icmp, *self.tcp.values(), self.snmp)
            if outcome is not None and outcome.ok and outcome.latency_ms is not None
        ]
        return min(values) if values else None

    def detail(self) -> dict:
        return {
            "icmp": asdict(self.icmp) if self.icmp else None,
            "tcp": [
                {"port": port, **asdict(outcome)}
                for port, outcome in sorted(self.tcp.items())
            ],
            "snmp": asdict(self.snmp) if self.snmp else None,
        }


async def icmp(address: str, timeout: float | None = None) -> CheckOutcome:
    timeout = timeout or default_timeout()
    for privileged in (False, True):
        try:
            host = await async_ping(
                address, count=2, interval=0.2, timeout=timeout, privileged=privileged
            )
        except SocketPermissionError:
            continue  # unprivileged ICMP disabled; try raw socket if permitted
        except (ICMPLibError, OSError):
            return CheckOutcome(False, None, "error")
        if host.is_alive:
            return CheckOutcome(True, max(0, round(host.min_rtt)), None)
        return CheckOutcome(False, None, "unreachable")
    return CheckOutcome(False, None, "error")


async def tcp(address: str, port: int, timeout: float | None = None) -> CheckOutcome:
    timeout = timeout or default_timeout()
    started = time.perf_counter()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, port), timeout
        )
    except TimeoutError:
        return CheckOutcome(False, None, "timeout")
    except ConnectionRefusedError:
        return CheckOutcome(False, None, "refused")
    except OSError:
        return CheckOutcome(False, None, "unreachable")
    latency = round((time.perf_counter() - started) * 1000)
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1)
    except (TimeoutError, OSError):
        pass
    return CheckOutcome(True, latency, None)


def _auth_data(credentials: SnmpCredentials):
    from pysnmp.hlapi.v3arch import asyncio as snmp

    if credentials.version == "v2c":
        return snmp.CommunityData(credentials.community or "", mpModel=1)
    auth = {
        "SHA": snmp.usmHMACSHAAuthProtocol,
        "SHA-256": snmp.usmHMAC192SHA256AuthProtocol,
        "SHA-512": snmp.usmHMAC384SHA512AuthProtocol,
    }[credentials.auth_protocol or "SHA-256"]
    privacy = {
        "AES-128": snmp.usmAesCfb128Protocol,
        "AES-256": snmp.usmAesCfb256Protocol,
    }[credentials.priv_protocol or "AES-128"]
    return snmp.UsmUserData(
        credentials.username,
        authKey=credentials.auth_key,
        privKey=credentials.priv_key,
        authProtocol=auth,
        privProtocol=privacy,
    )


def _classify(indication) -> ErrorCode:
    text = str(indication).lower()
    if "timeout" in text or "no snmp response" in text:
        return "timeout"
    if any(
        word in text
        for word in ("digest", "usm", "unknown user", "decrypt", "authoriz", "wrong")
    ):
        return "auth"
    return "error"


async def snmp_facts(
    address: str, credentials: SnmpCredentials, timeout: float | None = None
) -> SnmpFacts:
    from pysnmp.hlapi.v3arch import asyncio as snmp

    timeout = timeout or default_timeout()
    engine = snmp.SnmpEngine()
    started = time.perf_counter()
    try:
        target = await snmp.UdpTransportTarget.create(
            (address, credentials.port), timeout=timeout, retries=1
        )
        indication, status, _index, binds = await snmp.get_cmd(
            engine,
            _auth_data(credentials),
            target,
            snmp.ContextData(),
            *(
                snmp.ObjectType(snmp.ObjectIdentity(oid))
                for oid in (SYS_DESCR, SYS_OBJECT_ID, SYS_UPTIME, SYS_NAME)
            ),
        )
    except Exception:  # pysnmp raises many internal types; report a safe code
        return SnmpFacts(False, "error")
    finally:
        engine.close_dispatcher()
    if indication:
        return SnmpFacts(False, _classify(indication))
    if status:
        return SnmpFacts(False, "error")
    values: dict[str, str] = {}
    for name, value in binds:
        if value.__class__.__name__ in {
            "NoSuchObject",
            "NoSuchInstance",
            "EndOfMibView",
        }:
            continue
        key = str(name).lstrip(".")
        values[key] = str(value) if key == SYS_OBJECT_ID else value.prettyPrint()
    uptime = values.get(SYS_UPTIME)
    descr = (values.get(SYS_DESCR) or "")[:500] or None
    object_id = values.get(SYS_OBJECT_ID)
    return SnmpFacts(
        ok=True,
        latency_ms=round((time.perf_counter() - started) * 1000),
        sys_name=(values.get(SYS_NAME) or "")[:255] or None,
        sys_descr=descr,
        sys_object_id=object_id,
        uptime_seconds=int(uptime) // 100 if uptime and uptime.isdigit() else None,
        vendor=identify(object_id, descr),
    )


async def probe(
    address: str,
    *,
    check_icmp: bool = True,
    tcp_ports: list[int] | tuple[int, ...] = (),
    snmp_credentials: SnmpCredentials | None = None,
    timeout: float | None = None,
) -> ProbeReport:
    report = ProbeReport(address)
    tasks: dict[str, asyncio.Task] = {}
    async with asyncio.TaskGroup() as group:
        if check_icmp:
            tasks["icmp"] = group.create_task(icmp(address, timeout))
        for port in tcp_ports:
            tasks[f"tcp:{port}"] = group.create_task(tcp(address, port, timeout))
        if snmp_credentials:
            tasks["snmp"] = group.create_task(
                snmp_facts(address, snmp_credentials, timeout)
            )
    for key, task in tasks.items():
        if key == "icmp":
            report.icmp = task.result()
        elif key == "snmp":
            report.snmp = task.result()
        else:
            report.tcp[int(key.split(":")[1])] = task.result()
    if snmp_credentials:
        report.snmp_version = snmp_credentials.version
    return report


async def sweep(
    addresses: list[str],
    *,
    tcp_ports: list[int] | tuple[int, ...] = (),
    snmp_credentials: SnmpCredentials | None = None,
    concurrency: int = 64,
    timeout: float | None = None,
) -> list[ProbeReport]:
    """Probe many hosts. Returns only hosts that answered at least one check."""
    limit = asyncio.Semaphore(concurrency)

    async def one(address: str) -> ProbeReport:
        async with limit:
            return await probe(
                address,
                tcp_ports=tcp_ports,
                snmp_credentials=snmp_credentials,
                timeout=timeout,
            )

    reports = await asyncio.gather(*(one(address) for address in addresses))
    return [report for report in reports if report.reachable]
