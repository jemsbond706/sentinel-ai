"""Runs queued passive web checks through an OWASP ZAP daemon (protected mode, spider + passive rules only).

Started with `--profile webscan` next to the ZAP container. Never calls ZAP's active scanner.
"""

import json
import os
import signal
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import psycopg

from .activity import write_event
from .egress import Gate
from .storage import connect_postgres
from .webscan import (
    Refused,
    claim,
    fail,
    finish,
    group_alerts,
    recheck,
    still_allowed,
    target_of,
)

SPIDER_MINUTES = 2
WAIT_SECONDS = 240
MAX_CHILDREN = 50
MAX_DEPTH = 5
FORBIDDEN = (
    "ascan",
    "fuzz",
    "bruteforce",
    "forceduser",
    "script",
    "openapi/action",
    "graphql/action",
)


class ZapError(Exception):
    pass


class Zap:
    def __init__(self, base: str, key: str, opener=urlopen):
        self.base = base.rstrip("/")
        self.key = key
        self.opener = opener

    def call(self, path: str, **params):
        # Defence in depth: this client cannot reach the active scanner or fuzzers at all.
        if any(part in path.lower() for part in FORBIDDEN):
            raise ZapError("forbidden ZAP component")
        url = f"{self.base}/JSON/{path}/?{urlencode(params)}"
        request = Request(url, headers={"X-ZAP-API-Key": self.key})
        try:
            with self.opener(request, timeout=30) as response:  # noqa: S310 - internal ZAP daemon
                return json.loads(response.read())
        except HTTPError as error:
            raise ZapError(f"ZAP {path}: HTTP {error.code}") from None
        except (URLError, TimeoutError, OSError, ValueError) as error:
            raise ZapError(f"ZAP {path}: {type(error).__name__}") from None


def host_regex(url: str) -> str:
    """Context regex that keeps the crawl on exactly this scheme, host and port."""
    scheme, rest = url.split("://", 1)
    origin = rest.split("/", 1)[0]
    escaped = "".join("\\" + ch if ch in ".[]()*+?{}^$|\\" else ch for ch in origin)
    return f"^{scheme}://{escaped}(/.*)?$"


def through(zap: Zap, gate: Gate | None) -> None:
    """All requests of the scanner go through the gate; without one it has no way out at all."""
    if gate is None:
        zap.call("network/action/setHttpProxyEnabled", enabled="false")
        return
    for exclusion in zap.call("network/view/getHttpProxyExclusions").get("getHttpProxyExclusions", []):  # fmt: skip
        zap.call("network/action/removeHttpProxyExclusion", host=exclusion["host"])
    zap.call(
        "network/action/setHttpProxy",
        host=os.getenv("WEBSCAN_GATE_HOST", "webscan"),
        port=str(gate.address[1]),
        realm="",
        username=gate.user,
        password=gate.password,
    )
    zap.call("network/action/setHttpProxyAuthEnabled", enabled="true")
    zap.call("network/action/setHttpProxyEnabled", enabled="true")


def run(
    zap: Zap,
    url: str,
    rps: int,
    sleep=time.sleep,
    clock=time.monotonic,
    gate: Gate | None = None,
    guard=lambda: None,
) -> tuple[list[dict], int]:
    """One passive check. Returns (alerts, pages crawled). `guard` raises Refused when the authorization has ended."""
    zap.call("core/action/setMode", mode="protect")
    zap.call("core/action/newSession", overwrite="true")
    context = "nazar"
    zap.call("context/action/newContext", contextName=context)
    zap.call(
        "context/action/includeInContext", contextName=context, regex=host_regex(url)
    )
    # Protected mode: ZAP performs anything that sends requests only inside this in-scope context.
    zap.call(
        "context/action/setContextInScope", contextName=context, booleanInScope="true"
    )
    if _has_rule(zap):
        zap.call("network/action/removeRateLimitRule", description="nazar")
    zap.call(
        "network/action/addRateLimitRule",
        description="nazar",
        enabled="true",
        matchRegex="true",
        matchString=".*",
        requestsPerSecond=str(rps),
        groupBy="rule",
    )
    if gate is not None:
        through(zap, gate)
    zap.call("spider/action/setOptionMaxDuration", Integer=str(SPIDER_MINUTES))
    zap.call("spider/action/setOptionThreadCount", Integer="1")
    zap.call("spider/action/setOptionMaxDepth", Integer=str(MAX_DEPTH))
    zap.call("spider/action/setOptionMaxChildren", Integer=str(MAX_CHILDREN))
    zap.call("spider/action/setOptionSendRefererHeader", Boolean="false")
    # Passive means read-only: the crawler never fills in or submits forms (no logins, no writes).
    zap.call("spider/action/setOptionProcessForm", Boolean="false")
    zap.call("spider/action/setOptionPostForm", Boolean="false")
    scan_id = zap.call(
        "spider/action/scan",
        url=url,
        contextName=context,
        recurse="true",
        subtreeOnly="true",
    )["scan"]
    deadline = clock() + WAIT_SECONDS
    while int(zap.call("spider/view/status", scanId=scan_id)["status"]) < 100:
        if clock() > deadline:
            zap.call("spider/action/stop", scanId=scan_id)
            break
        try:
            guard()
        except Refused:
            if gate is not None:
                gate.close()  # first the way out, then the scanner: it may be slow to answer
            zap.call("spider/action/stop", scanId=scan_id)
            raise
        sleep(3)
    pages = len(zap.call("spider/view/results", scanId=scan_id).get("results", []))
    deadline = clock() + WAIT_SECONDS
    while (
        int(zap.call("pscan/view/recordsToScan")["recordsToScan"]) > 0
        and clock() < deadline
    ):
        sleep(2)
    alerts = zap.call(
        "core/view/alerts", baseurl=url.rstrip("/"), start="0", count="2000"
    ).get("alerts", [])
    return alerts, pages


def _has_rule(zap: Zap) -> bool:
    try:
        rules = zap.call("network/view/getRateLimitRules").get("getRateLimitRules", [])
    except ZapError:
        return False
    return any(
        isinstance(rule, dict) and rule.get("description") == "nazar" for rule in rules
    )


def log(message: str) -> None:
    print(
        f"{datetime.now(UTC).isoformat(timespec='seconds')} webscan {message}",
        flush=True,
    )


def heartbeat(version: str | None) -> None:
    path = os.getenv("WORKER_HEARTBEAT_FILE")
    if path:
        Path(path).touch()
    try:
        with connect_postgres() as connection:
            connection.execute(
                """INSERT INTO webscan_worker_status (id, heartbeat_at, zap_version) VALUES (1, now(), %s)
                   ON CONFLICT (id) DO UPDATE SET heartbeat_at = now(), zap_version = EXCLUDED.zap_version""",
                (version,),
            )
            # A scan left running by a crash is not silently "running" forever.
            connection.execute(
                """UPDATE web_scans SET state = 'failed', reason = 'interrupted', finished_at = now()
                   WHERE state = 'running' AND started_at < now() - interval '30 minutes'"""
            )
    except psycopg.Error as error:
        log(f"heartbeat failed: {type(error).__name__}")


def process(zap: Zap) -> bool:
    """Run one queued check. Returns False when the queue is empty."""
    with connect_postgres() as connection:
        scan = claim(connection)
    if not scan:
        return False
    name = scan["system_name"]
    try:
        with connect_postgres() as connection:
            rps, addresses = recheck(connection, scan)
    except Refused as refused:
        with connect_postgres() as connection:
            fail(connection, scan, "refused", refused.code)
        write_event(
            scan["org_id"],
            "scope",
            "webscan.refused",
            f"Web check of {name} refused at start: {refused.code}",
            level="warning",
        )
        log(f"refused ({refused.code})")
        return True
    log("check started")
    url = target_of(scan["target_url"])[0]

    def guard() -> None:
        # Not being able to ask is not a permission to go on.
        try:
            with connect_postgres() as connection:
                still_allowed(connection, scan)
        except psycopg.Error as error:
            raise Refused("unavailable") from error

    try:
        with Gate(url, addresses) as gate:
            alerts, pages = run(zap, url, rps, gate=gate, guard=guard)
    except Refused as refused:
        with connect_postgres() as connection:
            fail(connection, scan, "stopped", refused.code)
        write_event(
            scan["org_id"],
            "scope",
            "webscan.stopped",
            f"Web check of {name} stopped while running: {refused.code}",
            level="security",
        )
        log(f"stopped ({refused.code})")
        return True
    except ZapError as error:
        with connect_postgres() as connection:
            fail(connection, scan, "failed", str(error))
        write_event(
            scan["org_id"],
            "scope",
            "webscan.failed",
            f"Web check of {name} failed: {error}",
            level="warning",
        )
        log(f"failed ({error})")
        return True
    findings = group_alerts(alerts)
    with connect_postgres() as connection:
        counts = finish(connection, scan, findings, pages)
    write_event(
        scan["org_id"],
        "scope",
        "webscan.done",
        f"Web check of {name} finished: {pages} pages, high {counts['high']}, medium {counts['medium']}, "
        f"low {counts['low']}, info {counts['informational']}",
        level="warning" if counts["high"] else "info",
        actor=scan["requested_by"],
    )
    log(f"check finished: {pages} pages, {len(findings)} findings")
    return True


def main() -> None:
    base, key = os.getenv("ZAP_URL", "http://zap:8090"), os.getenv("ZAP_API_KEY", "")
    if len(key) < 24:
        log("ZAP_API_KEY must be set (24+ characters); the web check worker stays off")
        sys.exit(2)
    zap = Zap(base, key)
    stop = False

    def halt(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, halt)
    signal.signal(signal.SIGINT, halt)
    version = None
    while not stop:
        if version is None:
            try:
                version = zap.call("core/view/version")["version"]
                log(f"connected to ZAP {version}")
            except ZapError as error:
                log(f"waiting for ZAP ({error})")
        heartbeat(version)
        busy = False
        if version is not None:
            try:
                busy = process(zap)
            except psycopg.Error as error:
                log(f"database unavailable: {type(error).__name__}")
            except (
                Exception
            ) as error:  # keep the worker alive; the scan is marked by the 30 min sweep
                log(f"unexpected error: {type(error).__name__}")
        if not busy:
            for _ in range(10):
                if stop:
                    break
                time.sleep(1)


if __name__ == "__main__":
    main()
