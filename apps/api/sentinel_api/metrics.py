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

from .auth import BoundedBodyRoute, no_cache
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
    prefix="/metrics",
    tags=["metrics"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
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


# Panels drawn from Prometheus: name -> [(series, PromQL)]. `instance` names stay the operator's own labels.
RANGES = {
    "traffic": [
        (
            "in",
            'sum(rate(node_network_receive_bytes_total{device!~"lo|veth.*|br.*|docker.*"}[2m])) * 8',
        ),
        (
            "out",
            'sum(rate(node_network_transmit_bytes_total{device!~"lo|veth.*|br.*|docker.*"}[2m])) * 8',
        ),
    ],
    "cpu_ram": [
        ("CPU", '100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[2m])))'),
        (
            "RAM",
            "100 * (1 - sum(node_memory_MemAvailable_bytes) / sum(node_memory_MemTotal_bytes))",
        ),
    ],
    "gpu": [("GPU", "avg(DCGM_FI_DEV_GPU_UTIL)")],
}
RANGES["resources"] = [
    *RANGES["gpu"],
    *RANGES["cpu_ram"],
    (
        "VRAM",
        "100 * sum(DCGM_FI_DEV_FB_USED) / (sum(DCGM_FI_DEV_FB_USED) + sum(DCGM_FI_DEV_FB_FREE))",
    ),
]

NIC = 'device!~"lo|veth.*|br-.*|docker.*"'
# Tables of current values: name -> (label columns, {column: PromQL}). Rows join on the label columns.
TABLES: dict[str, tuple[dict[str, str], dict[str, str]]] = {
    "interfaces": (
        {"server.name": "instance", "interface.name": "device"},
        {
            "interface.up": f"node_network_up{{{NIC}}}",
            "interface.in": f"rate(node_network_receive_bytes_total{{{NIC}}}[2m]) * 8",
            "interface.out": f"rate(node_network_transmit_bytes_total{{{NIC}}}[2m]) * 8",
            "interface.errors": f"increase(node_network_receive_errs_total{{{NIC}}}[1h]) + increase(node_network_transmit_errs_total{{{NIC}}}[1h])",
        },
    ),
    "storage": (
        {"server.name": "instance", "storage.mount": "mountpoint"},
        {
            "storage.used": f"100 * (1 - node_filesystem_avail_bytes{{{FS}}} / node_filesystem_size_bytes{{{FS}}})",
            "storage.free": f"node_filesystem_avail_bytes{{{FS}}}",
            "storage.size": f"node_filesystem_size_bytes{{{FS}}}",
        },
    ),
    "hardware": (
        {
            "server.name": "instance",
            "hardware.chip": "chip",
            "hardware.sensor": "sensor",
        },
        {"hardware.temperature": "node_hwmon_temp_celsius"},
    ),
    "services": (
        {"server.name": "instance", "service.name": "name"},
        {"service.up": 'node_systemd_unit_state{state="active"}'},
    ),
    "containers": (
        {"server.name": "instance", "container.name": "name"},
        {
            "container.cpu": '100 * sum by (instance, name, exported_name) (rate(container_cpu_usage_seconds_total{name!=""}[2m]))',
            "container.memory": 'sum by (instance, name, exported_name) (container_memory_working_set_bytes{name!=""})',
        },
    ),
    "gpus": (
        {"server.name": "instance", "gpu.name": "gpu"},
        {
            "gpu.load": "DCGM_FI_DEV_GPU_UTIL",
            "gpu.memory": "100 * DCGM_FI_DEV_FB_USED / (DCGM_FI_DEV_FB_USED + DCGM_FI_DEV_FB_FREE)",
            "gpu.temperature": "DCGM_FI_DEV_GPU_TEMP",
        },
    ),
}
ERRORS = (URLError, TimeoutError, OSError, ValueError, KeyError)


def available(member) -> str:
    """The Prometheus address, or a clear reason why this organization has no server metrics."""
    url = configured_url()
    if not url:
        raise HTTPException(409, {"code": "metrics_not_configured"})
    if org_slug(member.org_id) not in allowed_orgs():
        raise HTTPException(409, {"code": "metrics_not_shared"})
    return url


def series(member, name: str, start: float, end: float, step: int) -> list[dict]:
    url = available(member)
    out = []
    try:
        for label, promql in RANGES[name]:
            args = urlencode(
                {"query": promql, "start": start, "end": end, "step": step}
            )
            with urlopen(
                f"{url}/api/v1/query_range?{args}", timeout=TIMEOUT
            ) as response:  # noqa: S310
                body = json.loads(response.read())
            if body.get("status") != "success":
                raise ValueError("query failed")
            for item in body["data"]["result"][:1]:
                out += [
                    {"t": float(t), "k": label, "v": number(v)}
                    for t, v in item["values"]
                ]
    except ERRORS as error:
        raise HTTPException(502, {"code": "metrics_unreachable"}) from error
    if not out:
        # Prometheus answers but nobody exports this figure: not the same as zero.
        raise HTTPException(409, {"code": "metrics_missing"})
    return out


def table(member, name: str, limit: int) -> tuple[list[str], list[dict]]:
    url = available(member)
    labels, queries = TABLES[name]
    rows: dict[tuple, dict] = {}
    try:
        for column, promql in queries.items():
            for item in query(url, promql):
                metric = item["metric"]
                # A target with a `name` label of its own pushes the exporter's `name` to `exported_name`.
                key = tuple(
                    metric.get(f"exported_{label}", metric.get(label, ""))
                    for label in labels.values()
                )
                if name == "services" and not key[-1].endswith(".service"):
                    continue
                row = rows.setdefault(
                    key, {"_id": "|".join(key), **dict(zip(labels, key, strict=True))}
                )
                if metric.get("name") and (
                    name not in ("services", "containers") or "exported_name" in metric
                ):
                    row["server.name"] = metric["name"]
                row[column] = number(item["value"][1])
    except ERRORS as error:
        raise HTTPException(502, {"code": "metrics_unreachable"}) from error
    if not rows:
        raise HTTPException(409, {"code": "metrics_missing"})
    lead = next(iter(queries))
    found = sorted(rows.values(), key=lambda r: (-(r.get(lead) or 0), r["_id"]))
    return [*labels, *queries], found[:limit]


def load(member) -> list[dict]:
    """CPU, memory and disk of each server now, busiest first."""
    url = available(member)
    try:
        return sorted(collect(url), key=lambda s: -(s["cpu"] or 0))
    except ERRORS as error:
        raise HTTPException(502, {"code": "metrics_unreachable"}) from error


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
