"""Asset identity and the security passport (`/passport`).

`estate` reads everything Nazar knows about every asset in one pass; the passport, the blind-spot detector, the
scores and Purple Intelligence all start from it, so they can never disagree. Unknown stays unknown: a missing
fact is None and is reported as missing, never as "no" or zero.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime, timedelta
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from psycopg.types.json import Jsonb

from . import documents
from .auth import BoundedBodyRoute, no_cache
from .cache import cached
from .common import RANK, Strict, Text, database, fail, log, now, person
from .inventory import Member

router = APIRouter(
    prefix="/passport",
    tags=["passport"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
STRONG = ("serial", "mac", "agent_id", "cloud_id")
FRESH_HOURS = 24
LOG_DAYS = 7

ESTATE_SQL = """
SELECT a.id, a.name, host(a.address) AS address, a.kind, a.simulated, a.unit_id, u.name AS unit,
       d.subtype, d.model, d.criticality, d.owner_id, o.username AS owner, d.location, d.warranty_until, d.backup_required,
       d.last_backup_at, d.last_backup_ok, d.backup_source, d.duplicate_of,
       p.device_class, nullif(p.os, '') AS os, nullif(p.os_version, '') AS os_version, nullif(p.firmware, '') AS firmware,
       p.last_update, p.open_ports, p.facts, p.updated_at AS profiled_at,
       l.reachable, l.latency_ms, l.observed_at,
       greatest(s.last_seen, m.last_seen, e.last_seen) AS last_log_at,
       coalesce(e.severe, 0) AS severe_events, coalesce(v.items, '[]') AS findings, coalesce(i.active, 0) AS incidents
FROM assets a
LEFT JOIN org_units u ON u.org_id = a.org_id AND u.id = a.unit_id
LEFT JOIN asset_details d ON d.org_id = a.org_id AND d.asset_id = a.id
LEFT JOIN local_accounts o ON o.id = d.owner_id
LEFT JOIN device_profiles p ON p.org_id = a.org_id AND p.asset_id = a.id
LEFT JOIN LATERAL (SELECT reachable, latency_ms, observed_at FROM monitoring_samples
    WHERE org_id = a.org_id AND asset_id = a.id ORDER BY observed_at DESC LIMIT 1) l ON true
LEFT JOIN (SELECT asset_id, max(last_seen) AS last_seen FROM syslog_sources WHERE org_id = %(o)s AND asset_id IS NOT NULL GROUP BY 1) s
    ON s.asset_id = a.id
LEFT JOIN LATERAL (SELECT received_at AS last_seen FROM syslog_messages WHERE org_id = a.org_id AND sender = a.address
    AND received_at > now() - make_interval(days => %(d)s) ORDER BY received_at DESC LIMIT 1) m ON true
LEFT JOIN (SELECT lower(device) AS device, max(occurred_at) AS last_seen,
        count(*) FILTER (WHERE family = 'attack' AND severity IN ('critical', 'high')) AS severe
    FROM security_events WHERE org_id = %(o)s AND occurred_at > now() - make_interval(days => %(d)s) AND device IS NOT NULL
      AND (%(one)s::uuid IS NULL OR lower(device) = (SELECT lower(name) FROM assets WHERE org_id = %(o)s AND id = %(one)s)) GROUP BY 1) e
    ON e.device = lower(a.name)
LEFT JOIN (SELECT asset_id, jsonb_agg(jsonb_build_object('id', id, 'title', title, 'severity', severity, 'status', status, 'due_at', due_at)) AS items
    FROM vulnerabilities WHERE org_id = %(o)s AND asset_id IS NOT NULL GROUP BY 1) v ON v.asset_id = a.id
LEFT JOIN (SELECT asset_id, count(*) AS active FROM incidents
    WHERE org_id = %(o)s AND asset_id IS NOT NULL AND status NOT IN ('resolved', 'closed', 'false_positive') GROUP BY 1) i ON i.asset_id = a.id
WHERE a.org_id = %(o)s AND (%(one)s::uuid IS NULL OR a.id = %(one)s) AND (%(u)s::uuid[] IS NULL OR a.unit_id = ANY(%(u)s::uuid[]))
ORDER BY a.name, a.id"""


def estate(cursor, org_id: UUID, one: UUID | None = None, units: list[UUID] | None = None) -> list[dict]:  # fmt: skip
    """`units`: only the devices of these branches. None is the whole organization."""
    at = now()
    rows = cursor.execute(
        ESTATE_SQL, {"o": org_id, "one": one, "d": LOG_DAYS, "u": units}
    ).fetchall()
    for r in rows:
        facts = r["facts"] or {}
        seen = r["observed_at"]
        r["monitoring"] = (
            "none"
            if seen is None
            else "stale"
            if at - seen > timedelta(hours=FRESH_HOURS)
            else "fresh"
        )
        r["logging"] = (
            "none"
            if r["last_log_at"] is None
            else "stale"
            if at - r["last_log_at"] > timedelta(hours=FRESH_HOURS)
            else "fresh"
        )
        # Tri-state on purpose: None means nobody has recorded it.
        r["endpoint"] = facts.get("edr")
        r["backup"] = (
            None
            if r["backup_required"] is False
            or (r["last_backup_ok"] is None and facts.get("backup") is None)
            else r["last_backup_ok"]
            if r["last_backup_ok"] is not None
            else facts.get("backup")
        )
        r["open_findings"] = [
            f for f in r["findings"] if f["status"] in ("open", "in_progress")
        ]
    return rows


def fleet(member: Member) -> list[dict]:
    """Everything known about the devices this person may see. Shared between requests: do not change the rows."""
    return cached(
        member,
        "fleet",
        lambda: database(lambda c: estate(c, member.org_id, units=member.units)),
        shared=True,
    )


def live(rows: list[dict]) -> list[dict]:
    """Confirmed duplicates are one device: they are counted once."""
    return [r for r in rows if not r["duplicate_of"]]


def actual(rows: list[dict]) -> tuple[list[dict], int, bool]:
    """(devices to count, simulated ones left out, whether only simulated ones are there).

    Demonstration devices are never added to real ones. When there is nothing else, they are shown and named as such."""
    real = [r for r in rows if not r["simulated"]]
    return (real, len(rows) - len(real), False) if real or not rows else (rows, 0, True)


# ---------- risk ----------

FINDING_POINTS = {
    "critical": 1.0,
    "high": 0.7,
    "medium": 0.35,
    "low": 0.1,
    "information": 0.0,
}
RISK = {"findings": 35, "incidents": 15, "attacks": 15, "monitoring": 15, "logging": 10, "backup": 10}  # fmt: skip
NEEDED = 60


def risk(r: dict, assessed: bool) -> dict:
    """0 (calm) to 100. Each part is 0..1 or unknown; unknown parts leave the sum and lower the confidence.

    Below 60 known points of 100 there is no score at all: a guess would look like a measurement.
    """
    worst = max((FINDING_POINTS[f["severity"]] for f in r["open_findings"]), default=0)
    extra = min(len(r["open_findings"]) * 0.03, 0.15) if worst else 0
    parts = {
        # No finding only means something when the asset has been assessed.
        "findings": min(worst + extra, 1)
        if r["open_findings"] or assessed or r["findings"]
        else None,
        "incidents": min(r["incidents"] * 0.6, 1.0),
        "attacks": min(r["severe_events"] / 50, 1.0) if r["logging"] != "none" else None,
        "monitoring": {"none": 1.0, "stale": 0.8}.get(r["monitoring"], 0.0 if r["reachable"] else 0.7),
        "logging": {"none": 1.0, "stale": 0.7, "fresh": 0.0}[r["logging"]],
        "backup": None if r["backup"] is None else 0.0 if r["backup"] else 1.0,
    }  # fmt: skip
    known = sum(RISK[k] for k, v in parts.items() if v is not None)
    points = sum(RISK[k] * v for k, v in parts.items() if v is not None)
    return {
        "score": round(100 * points / known) if known >= NEEDED else None,
        "confidence": "high" if known >= 90 else "medium" if known >= NEEDED else "low",
        "known": known,
        "parts": [
            {"key": k, "weight": RISK[k], "value": None if v is None else round(v, 2)}
            for k, v in parts.items()
        ],
    }


FIELDS = ("model", "criticality", "owner", "location", "unit", "os", "os_version", "firmware", "last_update", "device_class", "warranty_until", "serial", "mac")  # fmt: skip


def completeness(r: dict, ids: list[dict]) -> dict:
    have = {i["kind"] for i in ids}
    missing = [
        f
        for f in FIELDS
        if (f not in have if f in ("serial", "mac") else r.get(f) is None)
    ]
    return {
        "percent": round(100 * (len(FIELDS) - len(missing)) / len(FIELDS)),
        "missing": missing,
    }


def advice(r: dict, missing: list[str]) -> list[str]:
    out = []
    if r["monitoring"] == "none":
        out.append("connect_monitoring")
    if r["monitoring"] == "stale":
        out.append("check_collector")
    if r["reachable"] is False:
        out.append("check_device")
    if r["logging"] != "fresh":
        out.append("send_logs")
    if any(f["severity"] in ("critical", "high") for f in r["open_findings"]):
        out.append("fix_findings")
    if r["backup"] is False:
        out.append("fix_backup")
    if r["backup"] is None and r["backup_required"] is not False:
        out.append("record_backup")
    if "owner" in missing:
        out.append("set_owner")
    if "criticality" in missing:
        out.append("set_criticality")
    return out


# ---------- identity ----------


def clean_identifier(kind: str, value: str) -> str:
    value = value.strip()
    if kind == "mac":
        digits = re.sub(r"[^0-9a-f]", "", value.lower())
        if len(digits) != 12:
            raise ValueError("mac")
        return ":".join(digits[i : i + 2] for i in range(0, 12, 2))
    if kind in ("hostname", "cloud_id"):
        return value.lower()
    return value.upper() if kind == "serial" else value


def remember(cursor, org_id, asset_id, kind: str, value: str, source: str) -> None:
    cursor.execute(
        """INSERT INTO asset_identifiers (org_id, asset_id, kind, value, source) VALUES (%s, %s, %s, %s, %s)
           ON CONFLICT (org_id, asset_id, kind, value, source) DO UPDATE SET last_seen = now()""",
        (org_id, asset_id, kind, clean_identifier(kind, value)[:200], source[:80]),
    )


def resolve(cursor, org_id, identifiers: dict[str, str]) -> tuple[UUID | None, str]:
    """Which existing asset a report is about. Returns (asset, reason): strong ids first, then the address.

    An address whose asset carries a different serial, MAC or agent id is NOT the same device: addresses are reused.
    """
    wanted = {
        k: clean_identifier(k, v).lower() for k, v in identifiers.items() if v
    }  # fmt: skip
    found: set = set()
    for kind in STRONG:
        if kind in wanted:
            found |= {
                r["asset_id"]
                for r in cursor.execute(
                    "SELECT asset_id FROM asset_identifiers WHERE org_id = %s AND kind = %s AND lower(value) = %s",
                    (org_id, kind, wanted[kind]),
                )
            }
    if len(found) == 1:
        return found.pop(), "strong"
    if len(found) > 1:
        return None, "conflict"
    if "ip" in wanted:
        row = cursor.execute(
            "SELECT id FROM assets WHERE org_id = %s AND address = %s::inet",
            (org_id, wanted["ip"]),
        ).fetchone()
        if row:
            theirs = {
                r["kind"]
                for r in cursor.execute(
                    "SELECT kind FROM asset_identifiers WHERE org_id = %s AND asset_id = %s",
                    (org_id, row["id"]),
                )
            }
            if any(k in theirs and k in wanted for k in STRONG):
                return None, "conflict"
            return row["id"], "address"
    return None, "new"


CANDIDATES_SQL = """
WITH ids AS (SELECT DISTINCT asset_id, kind, lower(value) AS value FROM asset_identifiers WHERE org_id = %(o)s AND kind <> 'ip'),
names AS (SELECT id AS asset_id, 'name' AS kind, split_part(lower(name), '.', 1) AS value FROM assets WHERE org_id = %(o)s),
every AS (SELECT * FROM ids UNION SELECT * FROM names),
pairs AS (SELECT least(x.asset_id, y.asset_id) AS a, greatest(x.asset_id, y.asset_id) AS b, x.kind, x.value
    FROM every x JOIN every y ON x.kind = y.kind AND x.value = y.value AND x.asset_id < y.asset_id)
SELECT p.a, p.b, na.name AS a_name, host(na.address) AS a_address, nb.name AS b_name, host(nb.address) AS b_address,
       jsonb_agg(DISTINCT jsonb_build_object('kind', p.kind, 'value', p.value)) AS reasons,
       bool_or(p.kind IN ('serial', 'mac', 'agent_id', 'cloud_id')) AS strong,
       EXISTS (SELECT 1 FROM ids s JOIN ids t ON s.kind = t.kind AND s.value <> t.value
               WHERE s.asset_id = p.a AND t.asset_id = p.b AND s.kind IN ('serial', 'agent_id', 'cloud_id')) AS conflict
FROM pairs p JOIN assets na ON na.org_id = %(o)s AND na.id = p.a JOIN assets nb ON nb.org_id = %(o)s AND nb.id = p.b
WHERE NOT EXISTS (SELECT 1 FROM identity_decisions k WHERE k.org_id = %(o)s AND k.a = p.a AND k.b = p.b)
GROUP BY p.a, p.b, na.name, na.address, nb.name, nb.address
ORDER BY strong DESC, na.name LIMIT 200"""


def candidates(cursor, org_id) -> list[dict]:
    rows = cursor.execute(CANDIDATES_SQL, {"o": org_id}).fetchall()
    for r in rows:
        r["confidence"] = (
            95 if r["strong"] and not r["conflict"] else 30 if r["conflict"] else 60
        )
    return rows


@router.get("/identity/candidates")
def identity(member: Member) -> dict:
    return {
        "pairs": database(lambda c: candidates(c, member.org_id)),
        "can_decide": member.can("assets", "edit"),
    }


class Decision(Strict):
    a: UUID
    b: UUID
    same: bool
    keep: UUID | None = None


@router.post("/identity/decisions", status_code=204)
def decide(payload: Decision, member: Member) -> None:
    """Nothing is deleted: the duplicate keeps its history and points to the device it belongs to."""
    a, b = sorted((payload.a, payload.b))
    if a == b or (payload.same and payload.keep not in (a, b)):
        raise fail(422, "invalid")

    def work(c):
        found = c.execute(
            "SELECT id FROM assets WHERE org_id = %s AND id = ANY(%s)",
            (member.org_id, [a, b]),
        ).fetchall()
        if len(found) != 2:
            raise fail(404, "not_found")
        c.execute(
            """INSERT INTO identity_decisions (org_id, a, b, same, decided_by) VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (org_id, a, b) DO UPDATE SET same = EXCLUDED.same, decided_by = EXCLUDED.decided_by, decided_at = now()""",
            (member.org_id, a, b, payload.same, member.actor_id),
        )
        if payload.same:
            other = b if payload.keep == a else a
            chain = c.execute(
                "SELECT duplicate_of FROM asset_details WHERE org_id = %s AND asset_id = %s",
                (member.org_id, payload.keep),
            ).fetchone()
            if chain and chain["duplicate_of"]:
                raise fail(409, "already_duplicate")
            c.execute(
                """INSERT INTO asset_details (org_id, asset_id, duplicate_of, updated_by) VALUES (%s, %s, %s, %s)
                   ON CONFLICT (org_id, asset_id) DO UPDATE SET duplicate_of = EXCLUDED.duplicate_of, updated_by = EXCLUDED.updated_by, updated_at = now()""",
                (member.org_id, other, payload.keep, member.actor_id),
            )
        else:
            c.execute(
                "UPDATE asset_details SET duplicate_of = NULL WHERE org_id = %s AND asset_id = ANY(%s) AND duplicate_of = ANY(%s)",
                (member.org_id, [a, b], [a, b]),
            )

    database(work)
    log(
        member,
        "inventory",
        "asset.identity",
        "Confirmed as one device" if payload.same else "Marked as different devices",
        a=str(a),
        b=str(b),
    )


# ---------- passport ----------


@router.get("")
def listing(
    member: Member,
    q: str = Query("", max_length=100),
    page: int = Query(0, ge=0, le=100000),
    size: int = Query(25, ge=1, le=100),
    sort: Literal["risk", "name"] = "risk",
) -> dict:
    needle = q.strip().lower()
    out = [
        r
        for r in cached(member, "passports", lambda: scored(member), shared=True)
        if not needle
        or needle in f"{r['name']} {r['address']} {r['owner'] or ''}".lower()
    ]
    if sort == "risk":
        out.sort(key=lambda r: (r["risk"] is None, -(r["risk"] or 0), r["name"]))
    return {"total": len(out), "rows": out[page * size : (page + 1) * size]}


def scored(member: Member) -> list[dict]:
    rows = fleet(member)
    assessed = database(lambda c: assessed_assets(c, member.org_id))
    out = []
    for r in rows:
        score = risk(r, r["id"] in assessed)
        out.append({**{k: r[k] for k in ("id", "name", "address", "kind", "subtype", "unit", "owner", "criticality", "monitoring", "logging", "backup", "reachable", "duplicate_of", "simulated")},
            "findings": len(r["open_findings"]), "risk": score["score"], "confidence": score["confidence"]})  # fmt: skip
    return out


def assessed_assets(cursor, org_id) -> set:
    """Assets some check has really looked at, so that "no findings" is an answer."""
    return {
        r["asset_id"]
        for r in cursor.execute(
            """SELECT asset_id FROM control_audits WHERE org_id = %(o)s AND asset_id IS NOT NULL
               UNION SELECT a.id FROM assets a JOIN assessment_subjects s ON s.org_id = a.org_id AND s.profiled
                 AND s.subject_key IN (a.id::text, host(a.address)) WHERE a.org_id = %(o)s""",
            {"o": org_id},
        )
    }


def build(c, member, asset_id: UUID) -> dict:
    org = member.org_id
    rows = estate(c, org, asset_id, member.units)
    if not rows:
        raise fail(404, "not_found")
    r = rows[0]
    if not member.can("vulnerabilities", "view"):
        r["findings"], r["open_findings"] = [], []
    p = {"o": org, "a": asset_id, "n": r["name"], "ip": r["address"], "u": member.units}
    many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731
    ids = many(
        "SELECT kind, value, source, first_seen, last_seen FROM asset_identifiers WHERE org_id = %(o)s AND asset_id = %(a)s ORDER BY kind, last_seen DESC LIMIT 60"
    )
    links = many("""SELECT l.source_id = %(a)s AS needs, l.confidence, l.alternative, coalesce(n.name, x.name) AS name, coalesce(n.kind, x.kind) AS kind
        FROM twin_links l LEFT JOIN twin_nodes n ON n.org_id = l.org_id AND n.id = CASE WHEN l.source_id = %(a)s THEN l.target_id ELSE l.source_id END
        LEFT JOIN assets x ON x.org_id = l.org_id AND x.id = CASE WHEN l.source_id = %(a)s THEN l.target_id ELSE l.source_id END
        WHERE l.org_id = %(o)s AND l.valid_to IS NULL AND %(a)s IN (l.source_id, l.target_id)
          AND (%(u)s::uuid[] IS NULL OR x.unit_id = ANY(%(u)s::uuid[])) LIMIT 100""")
    full = completeness(r, ids)
    score = risk(r, asset_id in assessed_assets(c, org))
    may = member.can
    sections = {
        "general": {k: r[k] for k in ("name", "kind", "subtype", "device_class", "simulated", "duplicate_of")},
        "technical": {"model": r["model"], "open_ports": r["open_ports"], "warranty_until": r["warranty_until"], "facts": r["facts"]},
        "network": {"address": r["address"], "identifiers": ids},
        "ownership": {k: r[k] for k in ("owner", "owner_id", "unit", "location")},
        "criticality": r["criticality"],
        "system": {"os": r["os"], "version": r["os_version"], "last_update": r["last_update"]},
        "firmware": r["firmware"],
        "monitoring": {k: r[k] for k in ("monitoring", "reachable", "latency_ms", "observed_at")},
        "controls": {"facts": r["facts"], "audits": many("SELECT id, name, control_kind, verdict, score, created_at FROM control_audits WHERE org_id = %(o)s AND asset_id = %(a)s ORDER BY created_at DESC LIMIT 10") if may("redteam", "view") else None},
        "logging": {"state": r["logging"], "last_log_at": r["last_log_at"]},
        "backup": {"required": r["backup_required"], "state": r["backup"], "at": r["last_backup_at"], "source": r["backup_source"]},
        "changes": many("SELECT e.action, e.name, host(e.address) AS address, e.occurred_at AS at, u.username AS actor FROM asset_events e LEFT JOIN local_accounts u ON u.id = e.actor_id WHERE e.org_id = %(o)s AND e.asset_id = %(a)s ORDER BY e.id DESC LIMIT 30"),
        "findings": r["findings"] if may("vulnerabilities", "view") else None,
        "incidents": many("SELECT id, seq, title, severity, status, created_at FROM incidents WHERE org_id = %(o)s AND asset_id = %(a)s ORDER BY created_at DESC LIMIT 30") if may("incidents", "view") else None,
        "alerts": many("SELECT id, opened_at, acknowledged_at, resolved_at FROM monitoring_alerts WHERE org_id = %(o)s AND asset_id = %(a)s ORDER BY opened_at DESC LIMIT 30") if may("monitoring", "view") else None,
        "dependencies": links,
        "compliance": None,
        "maintenance": many("SELECT kind, title, due_on, done_at FROM calendar_items WHERE org_id = %(o)s AND asset_id = %(a)s ORDER BY due_on DESC LIMIT 30"),
        "risk": score,
        "actions": advice(r, full["missing"]),
    }  # fmt: skip
    audits = sections["controls"]["audits"]
    if audits:
        sections["compliance"] = {"score": audits[0]["score"], "verdict": audits[0]["verdict"], "source": audits[0]["name"], "at": audits[0]["created_at"]}  # fmt: skip
    return {
        "id": asset_id,
        "sections": sections,
        "completeness": full,
        "sources": sorted(
            {i["source"] for i in ids}  # fmt: skip
            | {"inventory"}
            | ({"monitoring"} if r["observed_at"] else set())
            | ({"logs"} if r["last_log_at"] else set())
            | ({"profile"} if r["profiled_at"] else set())
        ),
        "updated_at": max(
            t
            for t in (
                r["observed_at"],
                r["last_log_at"],
                r["profiled_at"],
                datetime.min.replace(tzinfo=now().tzinfo),
            )
            if t
        ),
        "can_edit": may("assets", "edit"),
        "can_export": may("assets", "export"),
    }


STABLE = ("general", "technical", "ownership", "criticality", "system", "firmware", "findings", "compliance")  # fmt: skip


def keep_version(c, org_id, passport: dict) -> int:
    """A new version only when a described fact changed; measurements alone do not make one."""
    body = json.loads(
        json.dumps({k: passport["sections"][k] for k in STABLE}, default=str)
    )
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    last = c.execute(
        "SELECT version, digest FROM passport_versions WHERE org_id = %s AND asset_id = %s ORDER BY version DESC LIMIT 1",
        (org_id, passport["id"]),
    ).fetchone()
    if last and last["digest"] == digest:
        return last["version"]
    version = (last["version"] if last else 0) + 1
    c.execute(
        "INSERT INTO passport_versions (org_id, asset_id, version, digest, body) VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
        (org_id, passport["id"], version, digest, Jsonb(body)),
    )
    return version


@router.get("/{asset_id}")
def passport(asset_id: UUID, member: Member) -> dict:
    def work(c):
        got = build(c, member, asset_id)
        # Someone who may not see findings must not write a version that says there are none.
        full = member.can("vulnerabilities", "view") and member.can("redteam", "view")
        version = keep_version(c, member.org_id, got) if full else None
        versions = c.execute(
            "SELECT version, created_at FROM passport_versions WHERE org_id = %s AND asset_id = %s ORDER BY version DESC LIMIT 30",
            (member.org_id, asset_id),
        ).fetchall()
        people = possible_owners(c, member)
        return {**got, "version": version, "versions": versions, "people": people if got["can_edit"] else []}  # fmt: skip

    return database(work)


def possible_owners(c, member) -> list[dict]:
    """People a device can be given to. Someone limited to branches chooses among the people of those branches."""
    return c.execute(
        """SELECT m.account_id AS id, u.username AS name FROM memberships m JOIN local_accounts u ON u.id = m.account_id
           WHERE m.org_id = %(o)s AND NOT u.disabled AND (%(u)s::uuid[] IS NULL OR EXISTS (SELECT 1 FROM member_units x
             WHERE x.account_id = m.account_id AND x.org_id = m.org_id AND x.unit_id = ANY(%(u)s::uuid[]))) ORDER BY 2 LIMIT 500""",
        {"o": member.org_id, "u": member.units},
    ).fetchall()


class Details(Strict):
    subtype: Text(40) | None = None
    model: Text(120) | None = None
    criticality: Literal[1, 2, 3, 4] | None = None
    owner_id: UUID | None = None
    location: Text(120) | None = None
    warranty_until: date | None = None
    backup_required: bool | None = None
    last_backup_at: datetime | None = None
    last_backup_ok: bool | None = None
    serial: Text(120) | None = None
    mac: Text(40) | None = None


@router.put("/{asset_id}", status_code=204)
def describe(asset_id: UUID, payload: Details, member: Member) -> None:
    def work(c):
        old = c.execute(
            """SELECT d.owner_id FROM assets a LEFT JOIN asset_details d ON d.org_id = a.org_id AND d.asset_id = a.id
               WHERE a.org_id = %(o)s AND a.id = %(a)s AND (%(u)s::uuid[] IS NULL OR a.unit_id = ANY(%(u)s::uuid[]))""",
            {"o": member.org_id, "a": asset_id, "u": member.units},
        ).fetchone()
        if not old:
            raise fail(404, "not_found")
        person(c, member.org_id, payload.owner_id)
        if member.units is not None and payload.owner_id not in (None, old["owner_id"], *(p["id"] for p in possible_owners(c, member))):  # fmt: skip
            raise fail(422, "person_not_found")
        values = payload.model_dump(exclude={"serial", "mac"})
        values = {k: v if v != "" else None for k, v in values.items()}
        names = ", ".join(values)
        c.execute(
            f"""INSERT INTO asset_details (org_id, asset_id, updated_by, backup_source, {names})
                VALUES (%(o)s, %(a)s, %(by)s, 'manual', {", ".join(f"%({k})s" for k in values)})
                ON CONFLICT (org_id, asset_id) DO UPDATE SET updated_by = EXCLUDED.updated_by, updated_at = now(), backup_source = 'manual',
                {", ".join(f"{k} = EXCLUDED.{k}" for k in values)}""",
            {"o": member.org_id, "a": asset_id, "by": member.actor_id, **values},
        )
        for kind in ("serial", "mac"):
            value = getattr(payload, kind)
            c.execute(
                "DELETE FROM asset_identifiers WHERE org_id = %s AND asset_id = %s AND kind = %s AND source = 'manual'",
                (member.org_id, asset_id, kind),
            )
            if value:
                try:
                    remember(c, member.org_id, asset_id, kind, value, "manual")
                except ValueError as error:
                    raise fail(422, "bad_identifier", field=kind) from error

    database(work)
    log(member, "inventory", "asset.described", "Passport details changed", asset=str(asset_id))  # fmt: skip


WORDS = {
    "uz": {"title": "Xavfsizlik pasporti", "made": "Tuzilgan", "yes": "Ha", "no": "Yo‘q", "field": "Ko‘rsatkich", "value": "Qiymat", "general": "Umumiy ma’lumot", "network": "Tarmoq", "ownership": "Mas’uliyat", "state": "Holat", "findings": "Audit topilmalari", "incidents": "Incidentlar", "risk": "Risk bahosi", "none": "Yozuv yo‘q", "unknown": "Ma’lumot yetarli emas"},
    "ru": {"title": "Паспорт безопасности", "made": "Составлен", "yes": "Да", "no": "Нет", "field": "Показатель", "value": "Значение", "general": "Общие сведения", "network": "Сеть", "ownership": "Ответственность", "state": "Состояние", "findings": "Находки аудита", "incidents": "Инциденты", "risk": "Оценка риска", "none": "Записей нет", "unknown": "Недостаточно данных"},
    "en": {"title": "Security passport", "made": "Created", "yes": "Yes", "no": "No", "field": "Field", "value": "Value", "general": "General information", "network": "Network", "ownership": "Ownership", "state": "State", "findings": "Audit findings", "incidents": "Incidents", "risk": "Risk score", "none": "No records", "unknown": "Not enough data"},
}  # fmt: skip


def paper(got: dict, version: int | None, language: str) -> dict:
    w, s = WORDS[language], got["sections"]

    def pairs(*groups):
        rows = []
        for group in groups:
            for key, value in group.items():
                if isinstance(value, dict | list):
                    continue
                rows.append([key.replace("_", " "), w["yes"] if value is True else w["no"] if value is False else value])  # fmt: skip
        return {"columns": [w["field"], w["value"]], "rows": rows}

    def listed(items, *keys):
        if not items:
            return {"text": [w["none"]]}
        return {"columns": list(keys), "rows": [[i.get(k) for k in keys] for i in items]}  # fmt: skip

    score = s["risk"]
    return {
        "title": f"{w['title']}: {s['general']['name']}",
        "subtitle": f"{w['made']}: {now():%Y-%m-%d %H:%M} UTC · v{version or '—'} · ID {got['id']} · {got['completeness']['percent']}%",
        "sections": [
            {"heading": w["general"], **pairs(s["general"], s["technical"], s["system"], {"firmware": s["firmware"], "criticality": s["criticality"]})},
            {"heading": w["network"], **pairs({"address": s["network"]["address"]}, {f"{i['kind']} ({i['source']})": i["value"] for i in s["network"]["identifiers"]})},
            {"heading": w["ownership"], **pairs({k: v for k, v in s["ownership"].items() if k != "owner_id"})},
            {"heading": w["state"], **pairs(s["monitoring"], {"logging": s["logging"]["state"], "last_log_at": s["logging"]["last_log_at"], "backup": s["backup"]["state"], "last_backup_at": s["backup"]["at"]})},
            {"heading": w["risk"], "text": [w["unknown"] if score["score"] is None else f"{score['score']}/100 ({score['confidence']})"], "columns": [w["field"], "max", w["value"]], "rows": [[p["key"], p["weight"], p["value"]] for p in score["parts"]]},
            {"heading": w["findings"], **listed(s["findings"], "title", "severity", "status", "due_at")},
            {"heading": w["incidents"], **listed(s["incidents"], "seq", "title", "severity", "status")},
        ],
    }  # fmt: skip


@router.get("/{asset_id}/export")
def export(
    asset_id: UUID,
    member: Member,
    format: Literal["pdf", "docx", "json"] = "pdf",
    language: Literal["uz", "ru", "en"] = "uz",
) -> Response:
    def work(c):
        got = build(c, member, asset_id)
        row = c.execute(
            "SELECT max(version) AS v FROM passport_versions WHERE org_id = %s AND asset_id = %s",
            (member.org_id, asset_id),
        ).fetchone()
        return paper(got, row["v"], language)

    doc = database(work)
    log(member, "inventory", "asset.passport_exported", doc["title"], format=format)
    return Response(
        documents.render(doc, format),
        media_type=documents.MEDIA[format],
        headers={
            "Content-Disposition": f'attachment; filename="passport-{asset_id}.{format}"',
            "Cache-Control": "no-store",
        },
    )


def severity_max(items: list[dict]) -> str | None:
    return max((i["severity"] for i in items), key=lambda s: RANK[s], default=None)
