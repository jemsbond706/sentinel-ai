"""Live topology of the organization's real devices.

Links come from three places, in this order of trust:
  * ``manual``   a person drew it;
  * ``inferred`` Nazar derived it from addresses and device kinds (gateway of a subnet, switch inside it,
                 firewall at the core), unless a person removed it (stored as ``hidden``);
Positions a person dragged are kept; other devices are laid out by the browser.

Every node carries its current problems (unreachable, open alerts, active incidents, open vulnerabilities,
attacks aimed at it, active pentest), so the page can point at trouble without another request.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from uuid import UUID

from fastapi import APIRouter, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from .activity import write_event
from .auth import BoundedBodyRoute
from .incidents import reference as incident_ref
from .inventory import Admin, Member
from .pentest import ref as engagement_ref
from .storage import connect_postgres

router = APIRouter(prefix="/topology", route_class=BoundedBodyRoute)

MAX_NODES = 500
INFRA = ("firewall", "router", "switch")
SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
    "information": 0,
}


@dataclass(frozen=True)
class Device:
    id: str
    address: str
    kind: str


def subnet(address: str) -> str:
    """The /24 (IPv4) or /64 (IPv6) a device sits in: the unit Nazar treats as one LAN segment."""
    ip = ip_address(address)
    return str(ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))


def infer_links(devices: list[Device]) -> list[tuple[str, str]]:
    """Links derived from addresses and kinds alone. Deterministic: the same devices give the same links.

    Inside a subnet: endpoints hang off the switch, the switch off the gateway (router or firewall).
    Between subnets: every gateway hangs off the core (the first firewall, else the first router).
    A subnet without any infrastructure device is joined to the core directly. With no infrastructure
    at all nothing is inferred: Nazar does not guess a network it cannot see.
    """
    order = sorted(
        devices, key=lambda d: (ip_address(d.address).version, ip_address(d.address))
    )
    groups: dict[str, list[Device]] = {}
    for device in order:
        groups.setdefault(subnet(device.address), []).append(device)
    first = lambda items, kinds: next((d for d in items if d.kind in kinds), None)  # noqa: E731
    core = first(order, ("firewall",)) or first(order, ("router",))
    if core is None:
        return []
    links: list[tuple[str, str]] = []
    for members in groups.values():
        gateway = first(members, ("firewall", "router"))
        switch = first(members, ("switch",))
        hub = switch or gateway or core
        if gateway and gateway.id != core.id:
            links.append((core.id, gateway.id))
        if switch:
            links.append(((gateway or core).id, switch.id))
        for device in members:
            if device.id in {
                core.id,
                getattr(gateway, "id", None),
                getattr(switch, "id", None),
            }:
                continue
            links.append((hub.id, device.id))
    seen: set[tuple[str, str]] = set()
    unique = []
    for a, b in links:
        key = pair(a, b)
        if a != b and key not in seen:
            seen.add(key)
            unique.append((a, b))
    return unique


def pair(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a < b else (b, a)


def worst(*severities: str | None) -> str | None:
    present = [s for s in severities if s]
    return max(present, key=lambda s: SEVERITY_RANK.get(s, 0)) if present else None


def health(node: dict) -> str:
    """One word the map colours by: down, critical, warning, ok or unknown (never checked)."""
    if node["reachable"] is False:
        return "down"
    if (
        node["incident_severity"] == "critical"
        or node["vuln_severity"] == "critical"
        or node["attacks"] >= 10
    ):
        return "critical"
    if node["alerts"] or node["incidents"] or node["vulns"] or node["attacks"]:
        return "warning"
    if node["reachable"] is None:
        return "unknown"
    return "ok"


@router.get("")
def topology(member: Member):
    org = member.org_id
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        nodes = cursor.execute(
            """SELECT a.id::text, a.name, host(a.address) AS address, a.kind, a.simulated,
                      latest.reachable, latest.latency_ms, latest.observed_at, p.x, p.y
               FROM assets a
               LEFT JOIN LATERAL (
                   SELECT reachable, latency_ms, observed_at FROM monitoring_samples
                   WHERE org_id = a.org_id AND asset_id = a.id ORDER BY observed_at DESC LIMIT 1
               ) latest ON true
               LEFT JOIN topology_positions p ON p.org_id = a.org_id AND p.asset_id = a.id
               WHERE a.org_id = %s ORDER BY a.address LIMIT %s""",
            (org, MAX_NODES),
        ).fetchall()
        alerts = cursor.execute(
            """SELECT asset_id::text, id::text, opened_at, acknowledged_at FROM monitoring_alerts
               WHERE org_id = %s AND resolved_at IS NULL AND asset_id IS NOT NULL ORDER BY opened_at""",
            (org,),
        ).fetchall()
        incidents = cursor.execute(
            """SELECT asset_id::text, id::text, seq, title, severity, status, created_at FROM incidents
               WHERE org_id = %s AND asset_id IS NOT NULL AND status NOT IN ('resolved', 'closed')
               ORDER BY array_position(ARRAY['critical','high','medium','low'], severity), created_at DESC""",
            (org,),
        ).fetchall()
        vulns = cursor.execute(
            """SELECT asset_id::text, id::text, seq, title, severity, due_at, due_at < now() AS overdue
               FROM vulnerabilities
               WHERE org_id = %s AND asset_id IS NOT NULL AND status IN ('open', 'in_progress')
               ORDER BY array_position(ARRAY['critical','high','medium','low'], severity), due_at""",
            (org,),
        ).fetchall()
        attacks = cursor.execute(
            """SELECT host(dst_ip) AS address, count(*)::int AS events, count(DISTINCT src_ip)::int AS sources,
                      max(occurred_at) AS last_at,
                      (array_agg(name ORDER BY occurred_at DESC))[1] AS last_name,
                      (array_agg(host(src_ip) ORDER BY occurred_at DESC))[1] AS last_source
               FROM security_events
               WHERE org_id = %s AND family = 'attack' AND dst_ip IS NOT NULL
                 AND occurred_at > now() - interval '24 hours'
               GROUP BY dst_ip""",
            (org,),
        ).fetchall()
        stored = cursor.execute(
            "SELECT a::text, b::text, kind, label FROM topology_links WHERE org_id = %s",
            (org,),
        ).fetchall()
        engagements = cursor.execute(
            """SELECT id::text, seq, title, state, lead, starts_at, ends_at FROM pentest_engagements
               WHERE org_id = %s AND state IN ('planned', 'active', 'reporting')
               ORDER BY (state = 'active') DESC, starts_at DESC LIMIT 5""",
            (org,),
        ).fetchall()
        ids = [e["id"] for e in engagements]
        scope = (
            cursor.execute(
                """SELECT engagement_id::text, asset_id::text FROM pentest_engagement_assets
               WHERE org_id = %s AND engagement_id = ANY(%s::uuid[])""",
                (org, ids),
            ).fetchall()
            if ids
            else []
        )
        findings = (
            cursor.execute(
                """SELECT engagement_id::text, id::text, asset_id::text, title, severity, status, created_at
               FROM pentest_findings WHERE org_id = %s AND engagement_id = ANY(%s::uuid[])
                 AND status <> 'false_positive' ORDER BY created_at""",
                (org, ids),
            ).fetchall()
            if ids
            else []
        )
        events = (
            cursor.execute(
                """SELECT engagement_id::text, action, detail, at FROM pentest_events
               WHERE org_id = %s AND engagement_id = ANY(%s::uuid[]) ORDER BY at, id""",
                (org, ids),
            ).fetchall()
            if ids
            else []
        )

    # The map shows that something is wrong with a device to everyone who may see the map. What exactly it is belongs
    # to the workspace that owns the record: without its right only the number and the severity remain.
    if not member.can("incidents", "view"):
        for row in incidents:
            row["title"] = incident_ref(row["seq"])
    if not member.can("vulnerabilities", "view"):
        for row in vulns:
            row["title"] = f"VULN-{row['seq']:04d}"
    if not member.can("siem", "view"):
        for row in attacks:
            row["last_name"] = row["last_source"] = None
    if not member.can("redteam", "view"):
        engagements, scope, findings, events = [], [], [], []

    by_id = {n["id"]: n for n in nodes}
    by_address = {n["address"]: n for n in nodes}
    for node in nodes:
        node.update(
            alerts=0,
            alert_ids=[],
            incidents=0,
            incident_severity=None,
            vulns=0,
            vuln_severity=None,
            overdue=0,
            attacks=0,
            attackers=0,
            problems=[],
            pentest=[],
        )
    for row in alerts:
        node = by_id.get(row["asset_id"])
        if node:
            node["alerts"] += 1
            node["problems"].append(
                {
                    "kind": "alert",
                    "id": row["id"],
                    "severity": "high",
                    "title": None,
                    "at": row["opened_at"],
                    "acknowledged": row["acknowledged_at"] is not None,
                }
            )
    for row in incidents:
        node = by_id.get(row["asset_id"])
        if node:
            node["incidents"] += 1
            node["incident_severity"] = worst(
                node["incident_severity"], row["severity"]
            )
            node["problems"].append(
                {
                    "kind": "incident",
                    "id": row["id"],
                    "ref": incident_ref(row["seq"]),
                    "severity": row["severity"],
                    "title": row["title"],
                    "status": row["status"],
                    "at": row["created_at"],
                }
            )
    for row in vulns:
        node = by_id.get(row["asset_id"])
        if node:
            node["vulns"] += 1
            node["overdue"] += int(bool(row["overdue"]))
            node["vuln_severity"] = worst(node["vuln_severity"], row["severity"])
            node["problems"].append(
                {
                    "kind": "vulnerability",
                    "id": row["id"],
                    "ref": f"VULN-{row['seq']:04d}",
                    "severity": row["severity"],
                    "title": row["title"],
                    "overdue": bool(row["overdue"]),
                    "at": row["due_at"],
                }
            )
    for row in attacks:
        node = by_address.get(row["address"])
        if node:
            node["attacks"], node["attackers"] = row["events"], row["sources"]
            node["problems"].append(
                {
                    "kind": "attack",
                    "severity": "critical" if row["events"] >= 10 else "high",
                    "title": row["last_name"],
                    "source": row["last_source"],
                    "count": row["events"],
                    "at": row["last_at"],
                }
            )
    for row in scope:
        node = by_id.get(row["asset_id"])
        if node:
            node["pentest"].append(row["engagement_id"])
    for node in nodes:
        node["health"] = health(node)
        node["problems"].sort(key=lambda p: -SEVERITY_RANK.get(p["severity"], 0))
        node["problems"] = node["problems"][:12]

    removed = {(r["a"], r["b"]) for r in stored if r["kind"] == "hidden"}
    manual = [
        r
        for r in stored
        if r["kind"] == "manual" and r["a"] in by_id and r["b"] in by_id
    ]
    links = [
        {"source": r["a"], "target": r["b"], "kind": "manual", "label": r["label"]}
        for r in manual
    ]
    taken = {(r["a"], r["b"]) for r in manual}
    devices = [Device(n["id"], n["address"], n["kind"]) for n in nodes]
    for a, b in infer_links(devices):
        key = pair(a, b)
        if key not in removed and key not in taken:
            links.append({"source": a, "target": b, "kind": "inferred", "label": ""})

    return {
        "nodes": nodes,
        "links": links,
        "simulated": bool(nodes) and all(n["simulated"] for n in nodes),
        "truncated": len(nodes) >= MAX_NODES,
        "pentest": [
            {
                **e,
                "ref": engagement_ref(e["seq"]),
                "assets": [
                    s["asset_id"] for s in scope if s["engagement_id"] == e["id"]
                ],
                "findings": [f for f in findings if f["engagement_id"] == e["id"]],
                "events": [v for v in events if v["engagement_id"] == e["id"]],
            }
            for e in engagements
        ],
        "role": member.role,
    }


class Position(BaseModel):
    model_config = ConfigDict(extra="forbid")
    asset_id: UUID
    x: float = Field(ge=-100000, le=100000)
    y: float = Field(ge=-100000, le=100000)


class LayoutInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    positions: list[Position] = Field(max_length=MAX_NODES)


@router.put("/layout")
def save_layout(payload: LayoutInput, member: Admin):
    with connect_postgres() as connection:
        for p in payload.positions:
            connection.execute(
                """INSERT INTO topology_positions (org_id, asset_id, x, y, updated_by)
                   SELECT %s, id, %s, %s, %s FROM assets WHERE org_id = %s AND id = %s
                   ON CONFLICT (org_id, asset_id) DO UPDATE
                   SET x = excluded.x, y = excluded.y, updated_by = excluded.updated_by, updated_at = clock_timestamp()""",
                (member.org_id, p.x, p.y, member.actor_id, member.org_id, p.asset_id),
            )
    return {"saved": len(payload.positions)}


@router.delete("/layout")
def reset_layout(member: Admin):
    with connect_postgres() as connection:
        connection.execute(
            "DELETE FROM topology_positions WHERE org_id = %s", (member.org_id,)
        )
    write_event(
        member.org_id,
        "inventory",
        "topology_layout_reset",
        "Topology layout reset to automatic",
        actor=member.username,
    )
    return {"reset": True}


class LinkInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    source: UUID
    target: UUID
    label: str = Field(default="", max_length=60)


def ordered(payload: LinkInput) -> tuple[UUID, UUID]:
    if payload.source == payload.target:
        raise HTTPException(422, {"code": "same_device"})
    return (
        (payload.source, payload.target)
        if str(payload.source) < str(payload.target)
        else (payload.target, payload.source)
    )


def known(connection, org, *ids) -> bool:
    count = connection.execute(
        "SELECT count(*) FROM assets WHERE org_id = %s AND id = ANY(%s)",
        (org, list(ids)),
    ).fetchone()[0]
    return count == len(set(ids))


@router.post("/links", status_code=201)
def add_link(payload: LinkInput, member: Admin):
    a, b = ordered(payload)
    with connect_postgres() as connection:
        if not known(connection, member.org_id, a, b):
            raise HTTPException(404, {"code": "asset_not_found"})
        connection.execute(
            """INSERT INTO topology_links (org_id, a, b, kind, label, created_by) VALUES (%s, %s, %s, 'manual', %s, %s)
               ON CONFLICT (org_id, a, b) DO UPDATE SET kind = 'manual', label = excluded.label,
               created_by = excluded.created_by, created_at = clock_timestamp()""",
            (member.org_id, a, b, payload.label, member.actor_id),
        )
    write_event(
        member.org_id,
        "inventory",
        "topology_link_added",
        "Topology link added",
        actor=member.username,
        details={"a": str(a), "b": str(b)},
    )
    return {"source": str(a), "target": str(b), "kind": "manual"}


@router.post("/links/remove")
def remove_link(payload: LinkInput, member: Admin):
    """A manual link is deleted; an inferred one is remembered as removed so it is not drawn again."""
    a, b = ordered(payload)
    with connect_postgres() as connection:
        if not known(connection, member.org_id, a, b):
            raise HTTPException(404, {"code": "asset_not_found"})
        connection.execute(
            """INSERT INTO topology_links (org_id, a, b, kind, created_by) VALUES (%s, %s, %s, 'hidden', %s)
               ON CONFLICT (org_id, a, b) DO UPDATE SET kind = 'hidden', label = '',
               created_by = excluded.created_by, created_at = clock_timestamp()""",
            (member.org_id, a, b, member.actor_id),
        )
    write_event(
        member.org_id,
        "inventory",
        "topology_link_removed",
        "Topology link removed",
        actor=member.username,
        details={"a": str(a), "b": str(b)},
    )
    return {"removed": True}


@router.post("/links/restore")
def restore_links(member: Admin):
    """Forget every link a person added or removed: back to the inferred map."""
    with connect_postgres() as connection:
        connection.execute(
            "DELETE FROM topology_links WHERE org_id = %s", (member.org_id,)
        )
    write_event(
        member.org_id,
        "inventory",
        "topology_links_reset",
        "Topology links reset to inferred",
        actor=member.username,
    )
    return {"reset": True}
