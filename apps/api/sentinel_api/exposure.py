"""Attack surface review of the organization's own approved assets.

This is the defensive side of red teaming: it looks at the organization's
devices the way an outside attacker would, but only with harmless checks: TCP
connects to a fixed list of management/database ports, reading the TLS
certificate on HTTPS ports and the SSH greeting banner. It never sends
credentials, exploits or payloads, and only runs against live assets inside the
organization's approved networks.
"""

import asyncio
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509

from .live_probe import default_timeout, tcp


@dataclass(frozen=True)
class PortCheck:
    key: str
    port: int
    severity: str
    mitre: str
    title: str


PORT_CHECKS = (
    PortCheck("telnet", 23, "high", "T1021", "Telnet management (cleartext)"),
    PortCheck("ftp", 21, "medium", "T1071.002", "FTP service (cleartext)"),
    PortCheck("rdp", 3389, "high", "T1021.001", "Remote Desktop exposed"),
    PortCheck("smb", 445, "high", "T1021.002", "SMB file sharing exposed"),
    PortCheck("vnc", 5900, "high", "T1021.005", "VNC remote control exposed"),
    PortCheck(
        "winbox", 8291, "medium", "T1133", "MikroTik Winbox management reachable"
    ),
    PortCheck("routeros_api", 8728, "medium", "T1133", "MikroTik API without TLS"),
    PortCheck("http_admin", 80, "low", "T1557", "HTTP without TLS"),
    PortCheck("mysql", 3306, "high", "T1190", "MySQL database reachable"),
    PortCheck("mssql", 1433, "high", "T1190", "Microsoft SQL Server reachable"),
    PortCheck("postgres", 5432, "high", "T1190", "PostgreSQL reachable"),
    PortCheck("redis", 6379, "high", "T1190", "Redis reachable"),
    PortCheck("mongodb", 27017, "high", "T1190", "MongoDB reachable"),
    PortCheck("elasticsearch", 9200, "high", "T1190", "Elasticsearch reachable"),
    PortCheck("docker_api", 2375, "critical", "T1610", "Docker API without TLS"),
)
TLS_PORTS = (443, 8443)
SEVERITY_WEIGHT = {"critical": 25, "high": 10, "medium": 4, "low": 1}


@dataclass
class Finding:
    check_key: str
    severity: str
    detail: dict


def _certificate(address: str, port: int, timeout: float) -> bytes | None:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    import socket

    try:
        with socket.create_connection((address, port), timeout=timeout) as raw:
            with context.wrap_socket(raw) as secured:
                return secured.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None


async def _tls_findings(address: str, port: int, timeout: float) -> list[Finding]:
    data = await asyncio.to_thread(_certificate, address, port, timeout)
    if not data:
        return []
    try:
        certificate = x509.load_der_x509_certificate(data)
    except ValueError:
        return []
    findings = []
    expires = certificate.not_valid_after_utc
    days = (expires - datetime.now(UTC)).days
    detail = {
        "port": port,
        "expires": expires.isoformat(),
        "days_left": days,
        "subject": certificate.subject.rfc4514_string()[:200],
    }
    if days < 0:
        findings.append(Finding(f"tls_expired:{port}", "high", detail))
    elif days < 30:
        findings.append(Finding(f"tls_expiring:{port}", "medium", detail))
    if certificate.issuer == certificate.subject:
        findings.append(Finding(f"tls_self_signed:{port}", "low", detail))
    return findings


async def _ssh_banner(address: str, timeout: float) -> str | None:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, 22), timeout
        )
    except (OSError, TimeoutError):
        return None
    try:
        line = await asyncio.wait_for(reader.readline(), timeout)
    except (OSError, TimeoutError):
        line = b""
    finally:
        writer.close()
    return line.decode("ascii", "replace").strip()[:120] or None


async def assess(
    address: str,
    *,
    snmp_version: str | None,
    syslog: bool,
    timeout: float | None = None,
) -> list[Finding]:
    timeout = timeout or default_timeout()
    findings: list[Finding] = []
    results = await asyncio.gather(
        *(tcp(address, check.port, timeout) for check in PORT_CHECKS)
    )
    for check, outcome in zip(PORT_CHECKS, results, strict=True):
        if outcome.ok:
            findings.append(Finding(check.key, check.severity, {"port": check.port}))
    for port in TLS_PORTS:
        findings += await _tls_findings(address, port, timeout)
    banner = await _ssh_banner(address, timeout)
    if banner and banner.startswith("SSH-1."):
        findings.append(Finding("ssh_v1", "high", {"banner": banner}))
    if snmp_version == "v2c":
        findings.append(
            Finding(
                "snmp_v2c", "medium", {"note": "community string is sent in cleartext"}
            )
        )
    if not syslog:
        findings.append(
            Finding("no_logs", "low", {"note": "device does not forward logs"})
        )
    return findings


def score(severities: list[str]) -> int:
    return max(0, 100 - sum(SEVERITY_WEIGHT.get(value, 0) for value in severities))


CHECK_MITRE = {check.key: check.mitre for check in PORT_CHECKS} | {
    "tls_expired": "T1557",
    "tls_expiring": "T1557",
    "tls_self_signed": "T1557",
    "ssh_v1": "T1021.004",
    "snmp_v2c": "T1602.001",
    "no_logs": "T1562.002",
}
