"""Security Digital Twin and knowledge graph (`/twin`).

A model on paper: nodes, what each one needs, and what would stop if some of them failed. Nothing here talks to a
device. Links a person confirmed are certain; links inferred from addresses and device kinds are marked and can be
left out. Every answer lists what the model does not know.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query
from pydantic import Field, model_validator

from .auth import BoundedBodyRoute, no_cache
from .cache import cached
from .common import Strict, Text, database, fail, log, now, one, person
from .inventory import Member
from .topology import Device, infer_links

router = APIRouter(
    prefix="/twin",
    tags=["twin"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
Kind = Literal["service", "application", "database", "storage", "container", "vlan", "vpn", "internet", "ups", "power", "datacenter"]  # fmt: skip
BUSINESS = ("service", "application")
SCENARIOS = {
    "wan": ("internet", "down"), "provider": ("internet", "down"), "vpn": ("vpn", "down"), "switch": ("switch", "down"),
    "server": ("server", "down"), "database": ("database", "down"), "storage": ("storage", "down"), "ups": ("ups", "down"),
    "power": ("power", "down"), "cooling": ("precision_ac", "down"), "generator": ("generator", "down"), "pdu": ("pdu", "down"), "rack": ("rack", "down"), "cpu": (None, "degraded"), "memory": (None, "degraded"), "disk": (None, "degraded"),
    "maintenance": (None, "down"), "change": (None, "degraded"),
}  # fmt: skip
INFERRED = 40
DRAWN = 600


def model(c, org_id, inferred: bool = True, at: datetime | None = None) -> dict:
    assets = c.execute(
        """SELECT a.id, a.name, a.kind, host(a.address) AS address, a.unit_id, u.name AS unit, d.criticality, o.username AS owner,
                  l.reachable, l.observed_at, d.duplicate_of FROM assets a
           LEFT JOIN org_units u ON u.org_id = a.org_id AND u.id = a.unit_id
           LEFT JOIN asset_details d ON d.org_id = a.org_id AND d.asset_id = a.id LEFT JOIN local_accounts o ON o.id = d.owner_id
           LEFT JOIN LATERAL (SELECT reachable, observed_at FROM monitoring_samples WHERE org_id = a.org_id AND asset_id = a.id
                 AND (%(at)s::timestamptz IS NULL OR observed_at <= %(at)s) ORDER BY observed_at DESC LIMIT 1) l ON true
           WHERE a.org_id = %(o)s ORDER BY a.name LIMIT 5000""",
        {"o": org_id, "at": at},
    ).fetchall()
    parts = c.execute(
        """SELECT n.id, n.name, n.kind, n.unit_id, u.name AS unit, n.criticality, n.recovery_minutes, n.owner_id, o.username AS owner, n.notes, n.updated_at
           FROM twin_nodes n LEFT JOIN org_units u ON u.org_id = n.org_id AND u.id = n.unit_id LEFT JOIN local_accounts o ON o.id = n.owner_id
           WHERE n.org_id = %s ORDER BY n.name""",
        (org_id,),
    ).fetchall()
    links = c.execute(
        """SELECT id, source_id AS source, target_id AS target, alternative, evidence, confidence, valid_from, valid_to FROM twin_links
           WHERE org_id = %(o)s AND CASE WHEN %(at)s::timestamptz IS NULL THEN valid_to IS NULL ELSE valid_from <= %(at)s AND (valid_to IS NULL OR valid_to > %(at)s) END""",
        {"o": org_id, "at": at},
    ).fetchall()
    nodes = {
        a["id"]: {
            **a,
            "type": "asset",
            "recovery_minutes": None,
            "status": "unknown"
            if a["reachable"] is None
            else "up"
            if a["reachable"]
            else "down",
        }
        for a in assets
        if not a["duplicate_of"]
    }
    nodes |= {
        n["id"]: {**n, "type": "part", "status": "unknown", "address": None}
        for n in parts
    }
    out = [
        {**x, "origin": "manual"}
        for x in links
        if x["source"] in nodes and x["target"] in nodes
    ]
    room(c, org_id, nodes, out)
    if inferred:
        hidden = {
            (r["a"], r["b"])
            for r in c.execute(
                "SELECT a, b FROM topology_links WHERE org_id = %s AND kind = 'hidden'",
                (org_id,),
            )
        }
        stated = {(x["source"], x["target"]) for x in out}
        devices = [Device(str(a["id"]), a["address"], a["kind"]) for a in assets if a["id"] in nodes]  # fmt: skip
        for up, down in infer_links(devices):
            a, b = UUID(up), UUID(down)
            if tuple(sorted((a, b))) not in hidden and not stated & {(a, b), (b, a)}:
                # The device further from the core needs the one nearer to it.
                out.append({"id": None, "source": b, "target": a, "alternative": None, "evidence": "same subnet, device kind", "confidence": INFERRED, "origin": "inferred", "valid_from": None})  # fmt: skip
    return {"nodes": nodes, "links": out}


def room(c, org_id, nodes: dict, links: list[dict]) -> None:
    """Racks and their power and cooling, from the data centre module. A device needs its rack, a rack its PDUs; without
    cooling a rack is at risk, not down: how long it lasts depends on the room."""
    p = (org_id,)
    racks = c.execute("SELECT r.id, r.name, r.room_id, m.name AS room FROM dc_racks r JOIN dc_rooms m ON m.org_id = r.org_id AND m.id = r.room_id WHERE r.org_id = %s", p).fetchall()  # fmt: skip
    things = c.execute("SELECT id, name, kind, room_id, rack_id FROM dc_equipment WHERE org_id = %s AND kind NOT IN ('climate_sensor', 'leak_sensor', 'smoke_sensor', 'fire_panel', 'door_sensor')", p).fetchall()  # fmt: skip
    base = {"type": "room", "status": "unknown", "address": None, "unit": None, "unit_id": None, "criticality": None, "recovery_minutes": None, "owner": None}  # fmt: skip
    for x in racks:
        nodes[x["id"]] = {**base, "id": x["id"], "name": f"{x['room']} / {x['name']}", "kind": "rack"}  # fmt: skip
    for x in things:
        nodes[x["id"]] = {**base, "id": x["id"], "name": x["name"], "kind": x["kind"]}

    def need(source, target, group, effect=None):
        links.append({"id": None, "source": source, "target": target, "alternative": group, "evidence": "data centre", "confidence": 90, "origin": "datacenter", "valid_from": None, "effect": effect})  # fmt: skip

    for x in c.execute("SELECT rack_id, asset_id FROM dc_rack_items WHERE org_id = %s", p):  # fmt: skip
        if x["asset_id"] in nodes:
            need(x["asset_id"], x["rack_id"], None)
    for r in racks:
        for x in things:
            if x["kind"] == "pdu" and x["rack_id"] == r["id"]:
                need(r["id"], x["id"], "pdu")
            if x["kind"] in ("precision_ac", "crac", "crah") and x["room_id"] == r["room_id"]:  # fmt: skip
                need(r["id"], x["id"], "cooling", "risk")
    # Links people drew between equipment (power feeds) were read before these nodes were known.
    for x in c.execute("SELECT id, source_id AS source, target_id AS target, alternative, evidence, confidence, valid_from FROM twin_links WHERE org_id = %s AND valid_to IS NULL", p):  # fmt: skip
        mine = {r["id"] for r in racks} | {t["id"] for t in things}
        if x["source"] in nodes and x["target"] in nodes and {x["source"], x["target"]} & mine:  # fmt: skip
            links.append({**x, "origin": "manual"})


def needs(links: list[dict]) -> dict:
    """node -> list of groups; a group is the interchangeable targets of which one must work."""
    groups: dict = {}
    for link in links:
        key = link["alternative"] or f"#{link['target']}"
        groups.setdefault(link["source"], {}).setdefault(key, []).append(link)
    return {k: list(v.values()) for k, v in groups.items()}


def spread(need: dict, users: dict, failed: dict[UUID, str]) -> dict[UUID, dict]:
    """State of every node reached from the failed ones: down when nothing of a needed group is left, degraded when less is."""
    state = {n: {"state": s, "because": []} for n, s in failed.items()}
    queue = list(failed)
    while queue:
        at = queue.pop(0)
        for user in users.get(at, ()):
            if user in failed:
                continue
            new, why = None, []
            for group in need[user]:
                states = [state.get(x["target"], {}).get("state") for x in group]
                # Lost cooling is a danger that grows, not an outage of this minute.
                risk = group[0].get("effect") == "risk"
                if all(s == "down" for s in states) and not risk:
                    new = "down"
                elif any(states) and new != "down":
                    new = "degraded"
                why += [x["target"] for x, s in zip(group, states, strict=True) if s]
            old = state.get(user, {}).get("state")
            if new and new != old and old != "down":
                state[user] = {"state": new, "because": why}
                queue.append(user)
    return state


def reverse(links: list[dict]) -> dict:
    users: dict = {}
    for link in links:
        users.setdefault(link["target"], []).append(link["source"])
    return users


def single_points(m: dict) -> list[dict]:
    """Every node whose failure alone stops a business service."""
    need, users = needs(m["links"]), reverse(m["links"])
    out = []
    for node in users:
        hit = [
            n
            for n, s in spread(need, users, {node: "down"}).items()
            if n != node and s["state"] == "down" and m["nodes"][n]["kind"] in BUSINESS
        ]
        if hit:
            out.append({"id": node, "name": m["nodes"][node]["name"], "kind": m["nodes"][node]["kind"],
                "services": sorted(m["nodes"][n]["name"] for n in hit), "worst": max(m["nodes"][n]["criticality"] or 0 for n in hit)})  # fmt: skip
    return sorted(out, key=lambda x: (-x["worst"], -len(x["services"]), x["name"]))


def gaps(m: dict) -> list[dict]:
    """What the model does not know, so nobody reads silence as safety."""
    need = needs(m["links"])
    nodes = m["nodes"].values()
    checks = {
        "no_services": [] if any(n["kind"] in BUSINESS for n in nodes) else [None],
        "services_without_links": [n["name"] for n in nodes if n["kind"] in BUSINESS and n["id"] not in need],
        "no_criticality": [n["name"] for n in nodes if n["kind"] in BUSINESS and not n["criticality"]],
        "no_recovery_time": [n["name"] for n in nodes if n["type"] == "part" and not n["recovery_minutes"]],
        "inferred_links": [x for x in m["links"] if x["origin"] == "inferred"],
    }  # fmt: skip
    return [{"key": k, "count": len(v), "names": [x for x in v[:5] if isinstance(x, str)]} for k, v in checks.items() if v]  # fmt: skip


@router.get("")
def read(member: Member, inferred: bool = True, at: datetime | None = None) -> dict:
    def work(c):
        m = model(c, member.org_id, inferred, at)
        people = c.execute(
            "SELECT m.account_id AS id, u.username AS name FROM memberships m JOIN local_accounts u ON u.id = m.account_id WHERE m.org_id = %s AND NOT u.disabled ORDER BY 2 LIMIT 500",
            (member.org_id,),
        ).fetchall()
        units = c.execute(
            "SELECT id, name FROM org_units WHERE org_id = %s ORDER BY name",
            (member.org_id,),
        ).fetchall()
        # A page cannot draw ten thousand devices: everything a person described stays, then the rest up to the limit.
        stated = {n for x in m["links"] if x["origin"] == "manual" for n in (x["source"], x["target"])}  # fmt: skip
        every = sorted(m["nodes"].values(), key=lambda n: (n["type"] == "asset", n["id"] not in stated, n["name"]))  # fmt: skip
        shown = every[:DRAWN]
        ids = {n["id"] for n in shown}
        return {
            "nodes": shown,
            "total": len(every),
            "links": [
                x for x in m["links"] if x["source"] in ids and x["target"] in ids
            ],
            "single_points": single_points(m),
            "gaps": gaps(m),
            "people": people,
            "units": units,
            "can_edit": member.can("topology", "edit"),
        }

    return cached(member, "twin", lambda: database(work), inferred, at)


class NodeInput(Strict):
    kind: Kind
    name: Text(120, 1)
    criticality: Annotated[int, Field(ge=1, le=4)] | None = None
    recovery_minutes: Annotated[int, Field(ge=1, le=43200)] | None = None
    owner_id: UUID | None = None
    unit_id: UUID | None = None
    notes: Text(1000) = ""


def save_node(member, node_id: UUID, payload: NodeInput, create: bool) -> None:
    def work(c):
        if not create:
            one(c, "twin_nodes", member.org_id, node_id, lock=True)
        person(c, member.org_id, payload.owner_id)
        if payload.unit_id and not c.execute("SELECT 1 FROM org_units WHERE org_id = %s AND id = %s", (member.org_id, payload.unit_id)).fetchone():  # fmt: skip
            raise fail(422, "unit_not_found")
        if c.execute(
            "SELECT 1 FROM twin_nodes WHERE org_id = %s AND kind = %s AND lower(name) = lower(%s) AND id <> %s",
            (member.org_id, payload.kind, payload.name, node_id),
        ).fetchone():
            raise fail(409, "name_taken")
        values = payload.model_dump()
        c.execute(
            f"""INSERT INTO twin_nodes (org_id, id, {", ".join(values)}) VALUES (%(o)s, %(id)s, {", ".join(f"%({k})s" for k in values)})
                ON CONFLICT (org_id, id) DO UPDATE SET updated_at = now(), {", ".join(f"{k} = EXCLUDED.{k}" for k in values)}""",
            {"o": member.org_id, "id": node_id, **values},
        )

    database(work)
    log(member, "inventory", "twin.node", payload.name, kind=payload.kind)


@router.post("/nodes", status_code=201)
def add_node(payload: NodeInput, member: Member) -> dict:
    new = uuid4()
    save_node(member, new, payload, True)
    return {"id": new}


@router.put("/nodes/{node_id}", status_code=204)
def change_node(node_id: UUID, payload: NodeInput, member: Member) -> None:
    save_node(member, node_id, payload, False)


@router.delete("/nodes/{node_id}", status_code=204)
def remove_node(node_id: UUID, member: Member) -> None:
    def work(c):
        node = one(c, "twin_nodes", member.org_id, node_id, lock=True)
        c.execute(
            "UPDATE twin_links SET valid_to = now() WHERE org_id = %s AND valid_to IS NULL AND %s IN (source_id, target_id)",
            (member.org_id, node_id),
        )
        c.execute(
            "DELETE FROM twin_nodes WHERE org_id = %s AND id = %s",
            (member.org_id, node_id),
        )
        return node["name"]

    log(member, "inventory", "twin.node_removed", database(work))


class LinkInput(Strict):
    source: UUID
    target: UUID
    alternative: Text(40, 1) | None = None
    evidence: Text(300) = ""

    @model_validator(mode="after")
    def different(self):
        if self.source == self.target:
            raise ValueError("same node")
        return self


def exists(c, org_id, node_id) -> bool:
    return bool(
        c.execute(
            "SELECT 1 FROM assets WHERE org_id = %(o)s AND id = %(i)s UNION ALL SELECT 1 FROM twin_nodes WHERE org_id = %(o)s AND id = %(i)s UNION ALL SELECT 1 FROM dc_equipment WHERE org_id = %(o)s AND id = %(i)s UNION ALL SELECT 1 FROM dc_racks WHERE org_id = %(o)s AND id = %(i)s",
            {"o": org_id, "i": node_id},
        ).fetchone()
    )


@router.post("/links", status_code=201)
def add_link(payload: LinkInput, member: Member) -> dict:
    new = uuid4()

    def work(c):
        if not exists(c, member.org_id, payload.source) or not exists(c, member.org_id, payload.target):  # fmt: skip
            raise fail(404, "not_found")
        c.execute(
            "UPDATE twin_links SET valid_to = now() WHERE org_id = %s AND source_id = %s AND target_id = %s AND valid_to IS NULL",
            (member.org_id, payload.source, payload.target),
        )
        c.execute(
            "INSERT INTO twin_links (org_id, id, source_id, target_id, alternative, evidence, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (member.org_id, new, payload.source, payload.target, payload.alternative, payload.evidence, member.actor_id),
        )  # fmt: skip

    database(work)
    log(member, "inventory", "twin.link", "Dependency recorded")
    return {"id": new}


@router.delete("/links/{link_id}", status_code=204)
def remove_link(link_id: UUID, member: Member) -> None:
    """The link ends now; the history before this moment keeps it."""

    def work(c):
        one(c, "twin_links", member.org_id, link_id, lock=True)
        c.execute(
            "UPDATE twin_links SET valid_to = now() WHERE org_id = %s AND id = %s AND valid_to IS NULL",
            (member.org_id, link_id),
        )

    database(work)
    log(member, "inventory", "twin.link_removed", "Dependency ended")


class Simulation(Strict):
    scenario: Literal["wan", "provider", "vpn", "switch", "server", "database", "storage", "ups", "power", "cooling", "generator", "pdu", "rack", "cpu", "memory", "disk", "maintenance", "change"]  # fmt: skip
    nodes: Annotated[list[UUID], Field(min_length=1, max_length=20)]
    inferred: bool = True


@router.post("/simulate")
def simulate(payload: Simulation, member: Member) -> dict:
    m = database(lambda c: model(c, member.org_id, payload.inferred))
    if any(n not in m["nodes"] for n in payload.nodes):
        raise fail(404, "not_found")
    how = SCENARIOS[payload.scenario][1]
    need, users = needs(m["links"]), reverse(m["links"])
    state = spread(need, users, {n: how for n in payload.nodes})
    failed = [m["nodes"][n] for n in payload.nodes]
    hit = [
        {
            **{k: m["nodes"][n][k] for k in ("id", "name", "kind", "unit", "criticality", "owner", "type")},
            "state": s["state"],
            "because": [m["nodes"][b]["name"] for b in s["because"]],
        }
        for n, s in state.items()
        if n not in payload.nodes
    ]  # fmt: skip
    hit.sort(key=lambda x: (x["state"] != "down", -(x["criticality"] or 0), x["name"]))
    services = [h for h in hit if h["kind"] in BUSINESS]
    times = [n["recovery_minutes"] for n in failed]
    relied = {
        (u, x["alternative"])
        for t in payload.nodes
        for u in users.get(t, ())
        for x in m["links"]
        if x["source"] == u and x["target"] == t and x["alternative"]
    }
    spare = [
        {"for": m["nodes"][u]["name"], "alternative": name, "left": [m["nodes"][x["target"]]["name"] for x in m["links"] if x["source"] == u and x["alternative"] == name and state.get(x["target"], {}).get("state") != "down"]}
        for u, name in relied
    ]  # fmt: skip
    used = [
        x
        for x in m["links"]
        if x["source"] in state and x["target"] in state
    ]  # fmt: skip
    guessed = sum(x["origin"] == "inferred" for x in used)
    actions = ["confirm_with_owner"]
    if any(s["left"] for s in spare):
        actions.append("switch_to_spare")
    if any(s["state"] == "down" for s in services):
        actions.append("tell_service_owners")
    if any(h["state"] == "down" and h["kind"] in BUSINESS for h in hit) and not spare:
        actions.append("add_redundancy")
    if any(t is None for t in times):
        actions.append("record_recovery_time")
    return {
        "scenario": payload.scenario,
        "effect": how,
        "failed": [{k: n[k] for k in ("id", "name", "kind")} for n in failed],
        "affected": hit,
        "devices": sum(h["type"] == "asset" for h in hit),
        "services": services,
        "units": sorted({h["unit"] for h in hit if h["unit"]}),
        "minutes": max(times) if times and None not in times else None,
        "spare": spare,
        "impact": None
        if not any(n["kind"] in BUSINESS for n in m["nodes"].values())
        else max((s["criticality"] or 0 for s in services if s["state"] == "down"), default=0),
        "actions": actions,
        "links_used": len(used),
        "links_inferred": guessed,
        "confidence": "low"
        if not used or guessed > len(used) / 2
        else "medium"
        if guessed
        else "high",
        "gaps": gaps(m),
        "at": now(),
    }  # fmt: skip


# ---------- knowledge graph ----------

GRAPH_LIMIT = 40
Entity = Literal["asset", "ip", "user", "incident", "finding", "service", "unit"]


@router.get("/graph")
def graph(
    member: Member,
    kind: Entity,
    value: Annotated[str, Query(min_length=1, max_length=200)],
    hours: Annotated[int, Query(ge=1, le=2160)] = 168,
) -> dict:
    """One entity and its direct neighbours, each edge with its source, time and confidence. The page expands further."""

    def work(c):
        return neighbours(c, member, kind, value, hours)

    return database(work)


def neighbours(c, member, kind: str, value: str, hours: int) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    may, org = member.can, member.org_id
    p = {"o": org, "v": value, "h": hours, "l": GRAPH_LIMIT}
    many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731

    def add(k, v, name, **more):
        key = f"{k}:{v}"
        nodes.setdefault(key, {"key": key, "kind": k, "value": str(v), "name": name, **more})  # fmt: skip
        return key

    def link(a, b, relation, source, at=None, confidence=100, evidence=""):
        edges.append({"from": a, "to": b, "relation": relation, "source": source, "at": at, "confidence": confidence, "evidence": evidence})  # fmt: skip

    if kind in ("asset", "service", "incident", "finding", "unit"):
        try:
            p["v"] = UUID(value)
        except ValueError as error:
            raise fail(422, "invalid") from error
    if kind == "asset":
        rows = many("""SELECT a.id, a.name, host(a.address) AS address, a.kind, a.unit_id, u.name AS unit, d.owner_id, o.username AS owner, d.updated_at
            FROM assets a LEFT JOIN org_units u ON u.org_id = a.org_id AND u.id = a.unit_id LEFT JOIN asset_details d ON d.org_id = a.org_id AND d.asset_id = a.id
            LEFT JOIN local_accounts o ON o.id = d.owner_id WHERE a.org_id = %(o)s AND a.id = %(v)s""")
        if not rows:
            raise fail(404, "not_found")
        a = rows[0]
        me = add("asset", a["id"], a["name"], sub=a["kind"])
        link(me, add("ip", a["address"], a["address"]), "has_address", "inventory")
        if a["unit_id"]:
            link(me, add("unit", a["unit_id"], a["unit"]), "belongs_to", "inventory")
        if a["owner_id"]:
            link(me, add("user", a["owner"], a["owner"]), "managed_by", "passport", a["updated_at"])  # fmt: skip
        if may("incidents", "view"):
            for r in many(
                "SELECT id, seq, title, severity, status, created_at FROM incidents WHERE org_id = %(o)s AND asset_id = %(v)s ORDER BY created_at DESC LIMIT %(l)s"
            ):
                link(
                    add(
                        "incident",
                        r["id"],
                        f"#{r['seq']} {r['title']}",
                        severity=r["severity"],
                        sub=r["status"],
                    ),
                    me,
                    "affected_by",
                    "incidents",
                    r["created_at"],
                )
        if may("vulnerabilities", "view"):
            for r in many(
                "SELECT id, title, severity, status, first_seen FROM vulnerabilities WHERE org_id = %(o)s AND asset_id = %(v)s ORDER BY first_seen DESC LIMIT %(l)s"
            ):
                link(
                    add(
                        "finding",
                        r["id"],
                        r["title"],
                        severity=r["severity"],
                        sub=r["status"],
                    ),
                    me,
                    "observed_on",
                    "vulnerabilities",
                    r["first_seen"],
                )
        if may("siem", "view"):
            p["n"] = a["name"]
            for r in many("""SELECT host(src_ip) AS ip, count(*) AS n, max(occurred_at) AS last, max(name) AS name FROM security_events
                WHERE org_id = %(o)s AND src_ip IS NOT NULL AND occurred_at > now() - make_interval(hours => %(h)s) AND lower(device) = lower(%(n)s) GROUP BY 1 ORDER BY 2 DESC LIMIT 15"""):
                link(
                    add("ip", r["ip"], r["ip"]),
                    me,
                    "observed_on",
                    "security events",
                    r["last"],
                    90,
                    f"{r['n']} × {r['name']}",
                )
    if kind in ("asset", "service"):
        for r in many("""SELECT l.source_id = %(v)s AS mine, l.confidence, l.evidence, l.valid_from, n.id AS part, n.name AS part_name, n.kind AS part_kind, a.id AS asset, a.name AS asset_name, a.kind AS asset_kind
            FROM twin_links l LEFT JOIN twin_nodes n ON n.org_id = l.org_id AND n.id = CASE WHEN l.source_id = %(v)s THEN l.target_id ELSE l.source_id END
            LEFT JOIN assets a ON a.org_id = l.org_id AND a.id = CASE WHEN l.source_id = %(v)s THEN l.target_id ELSE l.source_id END
            WHERE l.org_id = %(o)s AND l.valid_to IS NULL AND %(v)s IN (l.source_id, l.target_id) LIMIT %(l)s"""):
            if not (r["part"] or r["asset"]):
                continue
            them = add("service", r["part"], r["part_name"], sub=r["part_kind"]) if r["part"] else add("asset", r["asset"], r["asset_name"], sub=r["asset_kind"])  # fmt: skip
            here = f"{kind}:{p['v']}"
            link(*((here, them) if r["mine"] else (them, here)), "depends_on", "digital twin", r["valid_from"], r["confidence"], r["evidence"])  # fmt: skip
    if kind == "service":
        rows = many(
            "SELECT n.id, n.name, n.kind, o.username AS owner, n.updated_at FROM twin_nodes n LEFT JOIN local_accounts o ON o.id = n.owner_id WHERE n.org_id = %(o)s AND n.id = %(v)s"
        )
        if not rows:
            raise fail(404, "not_found")
        me = add("service", rows[0]["id"], rows[0]["name"], sub=rows[0]["kind"])
        if rows[0]["owner"]:
            link(me, add("user", rows[0]["owner"], rows[0]["owner"]), "managed_by", "digital twin", rows[0]["updated_at"])  # fmt: skip
    if kind == "ip":
        me = add("ip", value, value)
        try:
            for r in many(
                "SELECT id, name, kind FROM assets WHERE org_id = %(o)s AND address = %(v)s::inet"
            ):
                link(
                    add("asset", r["id"], r["name"], sub=r["kind"]),
                    me,
                    "has_address",
                    "inventory",
                )
        except Exception as error:  # a text that is not an address
            raise fail(422, "invalid") from error
        for r in many(
            "SELECT kind, label, confidence, last_seen FROM org_indicators WHERE org_id = %(o)s AND kind = 'ip' AND value = %(v)s"
        ):
            link(
                me,
                add("indicator", value, r["label"] or value),
                "related_to",
                "threat intelligence",
                r["last_seen"],
                r["confidence"] or 50,
            )
        if may("siem", "view"):
            for r in many("""SELECT e.device, a.id, max(a.name) AS name, max(a.kind) AS kind, count(*) AS n, max(e.occurred_at) AS last, max(e.name) AS what FROM security_events e
                LEFT JOIN assets a ON a.org_id = e.org_id AND lower(a.name) = lower(e.device)
                WHERE e.org_id = %(o)s AND e.src_ip = %(v)s::inet AND e.occurred_at > now() - make_interval(hours => %(h)s) AND e.device IS NOT NULL GROUP BY 1, 2 ORDER BY 5 DESC LIMIT %(l)s"""):
                if r["id"]:
                    link(
                        me,
                        add("asset", r["id"], r["name"], sub=r["kind"]),
                        "observed_on",
                        "security events",
                        r["last"],
                        90,
                        f"{r['n']} × {r['what']}",
                    )
            for r in many("""SELECT host(dst_ip) AS ip, count(*) AS n, max(occurred_at) AS last FROM security_events WHERE org_id = %(o)s AND src_ip = %(v)s::inet AND dst_ip IS NOT NULL
                AND occurred_at > now() - make_interval(hours => %(h)s) GROUP BY 1 ORDER BY 2 DESC LIMIT 15"""):
                link(
                    me,
                    add("ip", r["ip"], r["ip"]),
                    "connected_to",
                    "security events",
                    r["last"],
                    90,
                    str(r["n"]),
                )
    if kind == "incident":
        if not may("incidents", "view"):
            raise fail(403, "permission_denied")
        rows = many("""SELECT i.id, i.seq, i.title, i.severity, i.status, i.techniques, i.created_at, a.id AS asset, a.name AS asset_name, a.kind AS asset_kind, u.username AS who
            FROM incidents i LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id LEFT JOIN local_accounts u ON u.id = i.assignee_id WHERE i.org_id = %(o)s AND i.id = %(v)s""")
        if not rows:
            raise fail(404, "not_found")
        r = rows[0]
        me = add(
            "incident",
            r["id"],
            f"#{r['seq']} {r['title']}",
            severity=r["severity"],
            sub=r["status"],
        )
        if r["asset"]:
            link(
                me,
                add("asset", r["asset"], r["asset_name"], sub=r["asset_kind"]),
                "affected_by",
                "incidents",
                r["created_at"],
            )
        if r["who"]:
            link(
                me,
                add("user", r["who"], r["who"]),
                "assigned_to",
                "incidents",
                r["created_at"],
            )
        for t in r["techniques"]:
            link(me, add("technique", t, t), "related_to", "analyst", r["created_at"])
    if kind == "finding":
        if not may("vulnerabilities", "view"):
            raise fail(403, "permission_denied")
        rows = many("""SELECT v.id, v.title, v.severity, v.status, v.first_seen, a.id AS asset, a.name AS asset_name, a.kind AS asset_kind, u.username AS who FROM vulnerabilities v
            LEFT JOIN assets a ON a.org_id = v.org_id AND a.id = v.asset_id LEFT JOIN local_accounts u ON u.id = v.assignee_id WHERE v.org_id = %(o)s AND v.id = %(v)s""")
        if not rows:
            raise fail(404, "not_found")
        r = rows[0]
        me = add(
            "finding", r["id"], r["title"], severity=r["severity"], sub=r["status"]
        )
        if r["asset"]:
            link(
                me,
                add("asset", r["asset"], r["asset_name"], sub=r["asset_kind"]),
                "observed_on",
                "vulnerabilities",
                r["first_seen"],
            )
        if r["who"]:
            link(
                me,
                add("user", r["who"], r["who"]),
                "assigned_to",
                "vulnerabilities",
                r["first_seen"],
            )
    if kind == "user":
        me = add("user", value, value)
        for r in many(
            "SELECT a.id, a.name, a.kind, d.updated_at FROM asset_details d JOIN local_accounts u ON u.id = d.owner_id JOIN assets a ON a.org_id = d.org_id AND a.id = d.asset_id WHERE d.org_id = %(o)s AND u.username = %(v)s LIMIT %(l)s"
        ):
            link(
                add("asset", r["id"], r["name"], sub=r["kind"]),
                me,
                "managed_by",
                "passport",
                r["updated_at"],
            )
        if may("incidents", "view"):
            for r in many(
                "SELECT i.id, i.seq, i.title, i.severity, i.status, i.created_at FROM incidents i JOIN local_accounts u ON u.id = i.assignee_id WHERE i.org_id = %(o)s AND u.username = %(v)s ORDER BY i.created_at DESC LIMIT %(l)s"
            ):
                link(
                    add(
                        "incident",
                        r["id"],
                        f"#{r['seq']} {r['title']}",
                        severity=r["severity"],
                        sub=r["status"],
                    ),
                    me,
                    "assigned_to",
                    "incidents",
                    r["created_at"],
                )
    if kind == "unit":
        rows = many(
            "SELECT id, name FROM org_units WHERE org_id = %(o)s AND id = %(v)s"
        )
        if not rows:
            raise fail(404, "not_found")
        me = add("unit", rows[0]["id"], rows[0]["name"])
        for r in many(
            "SELECT id, name, kind FROM assets WHERE org_id = %(o)s AND unit_id = %(v)s ORDER BY name LIMIT %(l)s"
        ):
            link(
                add("asset", r["id"], r["name"], sub=r["kind"]),
                me,
                "belongs_to",
                "inventory",
            )
    return {"nodes": list(nodes.values()), "edges": edges, "limit": GRAPH_LIMIT}
