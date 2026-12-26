"""IOC catalogue (`/ioc-catalog`): indicators the organization keeps, with source, first and last seen, confidence,
the incident they belong to, expiry, evidence ID and an expert note. STIX 2.1 bundles go in and out.

Indicators come from people, from file analyses, from lab imports and from STIX files; nothing is looked up on the
internet. An indicator from a synthetic exercise stays marked as synthetic.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4, uuid5

from fastapi import APIRouter, Depends, Query, Response
from pydantic import AwareDatetime, Field, ValidationError

from .auth import BoundedBodyRoute, no_cache
from .common import Strict, Text, database, fail, log
from .inventory import Member


class IocRoute(BoundedBodyRoute):
    limit = 1024 * 1024


router = APIRouter(
    prefix="/ioc-catalog",
    tags=["ioc-catalog"],
    route_class=IocRoute,
    dependencies=[Depends(no_cache)],
)
Type = Literal["ip", "domain", "url", "sha256", "sha1", "md5", "cert_sha256"]
NAMESPACE = UUID("5b1b0e4c-6f8e-4b9f-9a54-3d9c3f1f7a10")
HEX = {"md5": 32, "sha1": 40, "sha256": 64, "cert_sha256": 64}
DOMAIN = re.compile(
    r"(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+"
)
STIX_KEY = {"ip": None, "domain": "domain-name:value", "url": "url:value", "sha256": "file:hashes.'SHA-256'", "sha1": "file:hashes.'SHA-1'",
            "md5": "file:hashes.MD5", "cert_sha256": "x509-certificate:hashes.'SHA-256'"}  # fmt: skip
PATTERN = re.compile(r"^\[\s*(ipv4-addr|ipv6-addr|domain-name|url|file|x509-certificate):(value|hashes\.(?:'SHA-256'|'SHA-1'|MD5|SHA256|SHA1))\s*=\s*'((?:[^'\\]|\\.){1,2048})'\s*\]$")  # fmt: skip


def normalized(kind: str, value: str) -> str:
    value = value.strip()
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as error:
            raise ValueError("ip") from error
    if kind == "domain":
        low = value.lower().rstrip(".")
        if not DOMAIN.fullmatch(low):
            raise ValueError("domain")
        return low
    if kind == "url":
        if (
            not re.match(r"^(https?|ftp)://[^\s/$.?#][^\s]*$", value, re.I)
            or len(value) > 2048
        ):
            raise ValueError("url")
        return value
    low = value.lower().replace(":", "")
    if not re.fullmatch(rf"[0-9a-f]{{{HEX[kind]}}}", low):
        raise ValueError(kind)
    return low


class Ioc(Strict):
    type: Type
    value: Text(2048, 1)
    source: Text(200, 1) = "manual"
    confidence: Literal["low", "medium", "high"] = "medium"
    incident_id: UUID | None = None
    expires_at: AwareDatetime | None = None
    evidence_id: Text(40) | None = None
    note: Text(2000) = ""
    synthetic: bool = False


class Edit(Strict):
    confidence: Literal["low", "medium", "high"] | None = None
    expires_at: AwareDatetime | None = None
    note: Text(2000) | None = None
    incident_id: UUID | None = None


class Bundle(Strict):
    bundle: Annotated[dict, Field()]
    source: Text(200, 1) = "stix import"
    synthetic: bool = False


def own_incident(c, org_id, incident_id) -> None:
    """An IOC may point only at an incident of the same organization."""
    if incident_id is not None and not c.execute("SELECT 1 FROM incidents WHERE org_id = %s AND id = %s", (org_id, incident_id)).fetchone():  # fmt: skip
        raise fail(422, "incident_not_found")


def local_matches(connection, org_id, result: dict) -> list[dict]:
    """Catalogue entries the analysed file names or is. `connection` gives tuple rows (malware.analyze)."""
    f, iocs = result["file"], result.get("iocs") or {}
    wanted = [("sha256", f["sha256"]), ("sha1", f["sha1"]), ("md5", f["md5"])]
    for kind, key in (("ip", "ips"), ("domain", "domains"), ("url", "urls")):
        wanted += [(kind, str(v).lower()) for v in (iocs.get(key) or [])[:50]]
    if not wanted:
        return []
    rows = connection.execute(
        """SELECT id, type, value, confidence, incident_id, synthetic FROM ioc_catalog
           WHERE org_id = %s AND (expires_at IS NULL OR expires_at > now())
             AND (type, lower(value)) IN (SELECT * FROM unnest(%s::text[], %s::text[]))
           ORDER BY type, value LIMIT 50""",
        (org_id, [k for k, _ in wanted], [v for _, v in wanted]),
    ).fetchall()
    return [{"id": str(r[0]), "type": r[1], "value": r[2], "confidence": r[3], "incident_id": str(r[4]) if r[4] else None, "synthetic": r[5]} for r in rows]  # fmt: skip


def upsert(c, member, ioc: Ioc) -> tuple[str, bool]:
    own_incident(c, member.org_id, ioc.incident_id)
    try:
        value = normalized(ioc.type, ioc.value)
    except ValueError as error:
        raise fail(422, "ioc_invalid", type=str(error)) from error
    row = c.execute(
        """INSERT INTO ioc_catalog (org_id, id, type, value, source, confidence, incident_id, expires_at, evidence_id, note, synthetic, created_by)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
           ON CONFLICT (org_id, type, lower(value)) DO UPDATE SET last_seen = now(), updated_at = now(),
               note = CASE WHEN EXCLUDED.note <> '' THEN EXCLUDED.note ELSE ioc_catalog.note END,
               synthetic = ioc_catalog.synthetic AND EXCLUDED.synthetic
           RETURNING id, (xmax = 0) AS created""",
        (member.org_id, uuid4(), ioc.type, value, ioc.source, ioc.confidence, ioc.incident_id, ioc.expires_at, ioc.evidence_id, ioc.note, ioc.synthetic, member.actor_id),
    ).fetchone()  # fmt: skip
    return str(row["id"]), row["created"]


@router.get("")
def listing(member: Member, q: str = Query("", max_length=200), type: Type | None = None, active: bool = False,
            page: int = Query(1, ge=1, le=1000), size: int = Query(25, ge=5, le=100)) -> dict:  # fmt: skip
    def work(c):
        where = "org_id = %s AND (%s::text IS NULL OR type = %s) AND (value ILIKE %s OR note ILIKE %s OR source ILIKE %s)" + (" AND (expires_at IS NULL OR expires_at > now())" if active else "")  # fmt: skip
        args = (member.org_id, type, type, f"%{q}%", f"%{q}%", f"%{q}%")
        rows = c.execute(f"SELECT * FROM ioc_catalog WHERE {where} ORDER BY last_seen DESC, seq DESC LIMIT %s OFFSET %s", (*args, size, (page - 1) * size)).fetchall()  # fmt: skip
        total = c.execute(
            f"SELECT count(*) AS n FROM ioc_catalog WHERE {where}", args
        ).fetchone()["n"]
        now = datetime.now(UTC)
        for r in rows:
            r["expired"] = bool(r["expires_at"] and r["expires_at"] <= now)
        return {"iocs": rows, "total": total, "page": page, "size": size, "can_edit": member.can("incidents", "edit"), "can_delete": member.can("incidents", "delete"),
                "external_lookups": False}  # fmt: skip

    return database(work)


@router.post("", status_code=201)
def add(payload: Ioc, member: Member) -> dict:
    got, created = database(lambda c: upsert(c, member, payload))
    log(member, "threat_intel", "ioc.saved", f"IOC saved ({payload.type})", ioc=got)
    return {"id": got, "created": created}


@router.put("/{ioc_id}")
def edit(ioc_id: UUID, payload: Edit, member: Member) -> dict:
    fields = payload.model_dump(exclude_unset=True)
    if any(fields.get(k, "") is None for k in ("confidence", "note")):
        raise fail(
            422,
            "invalid",
            field=next(
                k for k in ("confidence", "note") if k in fields and fields[k] is None
            ),
        )
    if not fields:
        raise fail(422, "nothing_to_change")

    def work(c):
        if "incident_id" in fields:
            own_incident(c, member.org_id, fields["incident_id"])
        sets = ", ".join(f"{k} = %s" for k in fields)
        row = c.execute(f"UPDATE ioc_catalog SET {sets}, updated_at = now() WHERE org_id = %s AND id = %s RETURNING id", (*fields.values(), member.org_id, ioc_id)).fetchone()  # fmt: skip
        if not row:
            raise fail(404, "not_found")
        return {"id": str(row["id"])}

    return database(work)


@router.delete("/{ioc_id}", status_code=204)
def remove(ioc_id: UUID, member: Member) -> Response:
    def work(c):
        if not c.execute(
            "DELETE FROM ioc_catalog WHERE org_id = %s AND id = %s RETURNING id",
            (member.org_id, ioc_id),
        ).fetchone():
            raise fail(404, "not_found")

    database(work)
    log(member, "threat_intel", "ioc.deleted", "IOC deleted", ioc=str(ioc_id))
    return Response(status_code=204)


def stix_pattern(kind: str, value: str) -> str:
    if kind == "ip":
        return f"[{'ipv6-addr' if ':' in value else 'ipv4-addr'}:value = '{value}']"
    return f"[{STIX_KEY[kind]} = '{value.replace(chr(92), chr(92) * 2).replace(chr(39), chr(92) + chr(39))}']"


def to_stix(rows: list[dict], org_id) -> dict:
    stamp = lambda d: d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")  # noqa: E731
    objects = []
    for r in rows:
        obj = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid5(NAMESPACE, f'{org_id}:{r["type"]}:{r["value"]}')}",
               "created": stamp(r["created_at"]), "modified": stamp(r["updated_at"]), "pattern": stix_pattern(r["type"], r["value"]),
               "pattern_type": "stix", "valid_from": stamp(r["first_seen"]), "confidence": {"low": 15, "medium": 50, "high": 85}[r["confidence"]],
               "labels": ["synthetic"] if r["synthetic"] else [], "description": r["note"][:1000] or None,
               "x_nazar_source": r["source"], "x_nazar_evidence_id": r["evidence_id"], "x_nazar_last_seen": stamp(r["last_seen"])}  # fmt: skip
        if r["expires_at"]:
            obj["valid_until"] = stamp(r["expires_at"])
        objects.append({k: v for k, v in obj.items() if v not in (None, [])})
    return {"type": "bundle", "id": f"bundle--{uuid4()}", "objects": objects}


def from_pattern(pattern: str) -> tuple[str, str] | None:
    m = PATTERN.match(pattern.strip())
    if not m:
        return None
    obj, prop, value = m.group(1), m.group(2), re.sub(r"\\(.)", r"\1", m.group(3))
    if obj in ("ipv4-addr", "ipv6-addr"):
        return "ip", value
    if obj == "domain-name":
        return "domain", value
    if obj == "url":
        return "url", value
    algo = (
        prop.split(".", 1)[1].strip("'").upper().replace("-", "") if "." in prop else ""
    )
    kind = {"SHA256": "sha256", "SHA1": "sha1", "MD5": "md5"}.get(algo)
    if obj == "x509-certificate":
        return ("cert_sha256", value) if kind == "sha256" else None
    return (kind, value) if kind else None


def from_stix(bundle: dict) -> tuple[list[dict], list[dict]]:
    """Only simple indicator patterns (one comparison) are read; anything else is reported back, not guessed."""
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("not a STIX bundle")
    got, refused = [], []
    for n, obj in enumerate(bundle["objects"][:5000]):
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        if obj.get("pattern_type", "stix") != "stix" or not isinstance(
            obj.get("pattern"), str
        ):
            refused.append({"index": n, "reason": "pattern_type"})
            continue
        parsed = from_pattern(obj["pattern"])
        if not parsed:
            refused.append({"index": n, "reason": "complex_pattern"})
            continue
        conf = obj.get("confidence")
        level = (
            "high"
            if isinstance(conf, int) and conf >= 70
            else "low"
            if isinstance(conf, int) and conf < 30
            else "medium"
        )
        got.append({"type": parsed[0], "value": parsed[1], "confidence": level, "note": str(obj.get("description") or "")[:2000],
                    "expires_at": obj.get("valid_until"), "synthetic": "synthetic" in (obj.get("labels") or [])})  # fmt: skip
    return got, refused


@router.get("/export.stix.json")
def export(member: Member) -> Response:
    rows = database(
        lambda c: c.execute(
            "SELECT * FROM ioc_catalog WHERE org_id = %s ORDER BY seq LIMIT 50000",
            (member.org_id,),
        ).fetchall()
    )
    log(
        member,
        "threat_intel",
        "ioc.exported",
        f"IOC catalogue exported as STIX ({len(rows)})",
    )
    return Response(json.dumps(to_stix(rows, member.org_id), indent=1), media_type="application/stix+json;version=2.1",
                    headers={"Content-Disposition": 'attachment; filename="nazar-iocs.stix.json"', "Cache-Control": "no-store"})  # fmt: skip


@router.post("/import", status_code=201)
def import_stix(payload: Bundle, member: Member) -> dict:
    try:
        items, refused = from_stix(payload.bundle)
    except ValueError as error:
        raise fail(422, "stix_invalid") from error

    def work(c):
        created = updated = 0
        for n, item in enumerate(items):
            try:  # checked before the database sees it, so a bad indicator never aborts the transaction
                ioc = Ioc(
                    **{
                        **item,
                        "source": payload.source,
                        "synthetic": item["synthetic"] or payload.synthetic,
                    }
                )
                normalized(ioc.type, ioc.value)
            except (ValueError, ValidationError):
                refused.append({"index": n, "reason": "invalid_value"})
                continue
            _, new = upsert(c, member, ioc)
            created += new
            updated += not new
        return {"created": created, "updated": updated, "refused": refused[:100]}

    got = database(work)
    log(
        member,
        "threat_intel",
        "ioc.imported",
        f"STIX bundle imported ({got['created']} new)",
    )
    return got
