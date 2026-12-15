"""Real server metrics from Prometheus (node_exporter): CPU, memory, disk, load, uptime and reachability.

The Prometheus address comes only from the server environment (PROMETHEUS_URL), never from a request, so
this cannot be turned into a request forgery. Metrics are visible only to members of the organizations in
PROMETHEUS_ORGS: one Prometheus usually watches one organization's servers.

Not configured, unreachable and stale are reported as such, never as zeros.
"""

import json
import os
from typing import Literal
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import urlopen

import psycopg
from fastapi import APIRouter, Depends, HTTPException

from .auth import no_cache
from .inventory import Member
from .storage import connect_postgres

TIMEOUT = 3
WARN = {"cpu": 85.0, "memory": 90.0, "disk": 85.0}
CRITICAL = {"disk": 95.0, "memory": 97.0}
# Real data disks only: no memory/overlay filesystems, no Windows drives or WSL plumbing, no read-only mounts
# (a read-only image reports 0 bytes free and would always look "full").
FS = (
    'fstype!~"tmpfs|overlay|squashfs|nsfs|ramfs|rootfs|9p|drvfs|fuse.*",'
    'mountpoint!~"/(boot|snap|usr/src|usr/lib/wsl|mnt/wsl).*"'
)
QUERIES = {
    "up": "up",
    "cpu": '100 * (1 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])))',
    "memory": "100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)",
    "disk": f"max by (instance) ((100 * (1 - node_filesystem_avail_bytes{{{FS}}} / node_filesystem_size_bytes{{{FS}}}))"
    " unless on (instance, mountpoint) node_filesystem_readonly == 1)",
    "load": "node_load1",
    "cores": 'count by (instance) (node_cpu_seconds_total{mode="idle"})',
    "uptime": "time() - node_boot_time_seconds",
    "memory_total": "node_memory_MemTotal_bytes",
}
State = Literal["healthy", "warning", "critical", "down"]

router = APIRouter(
    prefix="/metrics", tags=["metrics"], dependencies=[Depends(no_cache)]
)


def configured_url() -> str | None:
    url = os.getenv("PROMETHEUS_URL", "").strip().rstrip("/")
    return url if url.startswith(("http://", "https://")) else None


def allowed_orgs() -> set[str]:
    return {
        slug.strip()
        for slug in os.getenv("PROMETHEUS_ORGS", "").split(",")
        if slug.strip()
    }


def query(url: str, promql: str) -> list[dict]:
    with urlopen(
        f"{url}/api/v1/query?{urlencode({'query': promql})}", timeout=TIMEOUT
    ) as response:  # noqa: S310 - server-configured URL
        body = json.loads(response.read())
    if body.get("status") != "success":
        raise ValueError("query failed")
    return body["data"]["result"]


def number(value) -> float | None:
    try:
        result = float(value)
    except (TypeError, ValueError):
        return None
    return None if result != result else round(result, 1)  # NaN → None


def state_of(server: dict) -> tuple[State, list[str]]:
    if not server["up"]:
        return "down", ["unreachable"]
    reasons = [key for key, limit in CRITICAL.items() if (server[key] or 0) >= limit]
    if reasons:
        return "critical", reasons
    reasons = [key for key, limit in WARN.items() if (server[key] or 0) >= limit]
    return ("warning", reasons) if reasons else ("healthy", [])


def collect(url: str) -> list[dict]:
    results = {name: query(url, promql) for name, promql in QUERIES.items()}
    servers: dict[str, dict] = {}
    for item in results["up"]:
        labels = item["metric"]
        instance = labels.get("instance", "?")
        if labels.get("job") == "prometheus":
            continue
        servers[instance] = {
            "instance": instance,
            "name": labels.get("name") or instance.split(":")[0],
            "job": labels.get("job", ""),
            "up": item["value"][1] == "1",
            "observed_at": float(item["value"][0]),
            **{key: None for key in QUERIES if key != "up"},
        }
    for key in QUERIES:
        if key == "up":
            continue
        for item in results[key]:
            server = servers.get(item["metric"].get("instance", ""))
            if server is not None:
                server[key] = number(item["value"][1])
    out = []
    for server in sorted(servers.values(), key=lambda s: s["name"].lower()):
        server["state"], server["reasons"] = state_of(server)
        if server["cores"] is not None:
            server["cores"] = int(server["cores"])
        out.append(server)
    return out


def org_slug(org_id) -> str | None:
    try:
        with connect_postgres() as connection:
            row = connection.execute(
                "SELECT slug FROM organizations WHERE id = %s", (org_id,)
            ).fetchone()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    return row[0] if row else None


@router.get("/servers")
def servers(member: Member) -> dict:
    url = configured_url()
    if not url:
        return {"state": "not_configured", "servers": []}
    if org_slug(member.org_id) not in allowed_orgs():
        return {"state": "not_shared", "servers": []}
    try:
        found = collect(url)
    except (URLError, TimeoutError, OSError, ValueError, KeyError):
        return {"state": "unreachable", "servers": []}
    return {"state": "ok", "source": "prometheus", "servers": found}
