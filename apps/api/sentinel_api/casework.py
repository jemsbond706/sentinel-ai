"""Evidence center, lessons learned, shift hand-over and the security calendar."""

from __future__ import annotations

import base64
import binascii
import hashlib
from datetime import date, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Response
from psycopg.types.json import Jsonb

from .auth import BoundedBodyRoute, no_cache
from .common import Strict, Text, database, fail, log, now, one, person
from .inventory import Member

router = APIRouter(tags=["casework"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
MOST = 200_000


# ---------- evidence ----------


def custody(c, member, item: UUID, action: str) -> None:
    c.execute(
        "INSERT INTO evidence_log (org_id, evidence_id, actor_id, action) VALUES (%s, %s, %s, %s)",
        (member.org_id, item, member.actor_id, action),
    )


@router.get("/evidence")
def evidence(member: Member) -> dict:
    return {
        "items": database(
            lambda c: c.execute(
                """SELECT e.id, e.seq, e.name, e.source, e.description, e.media_type, e.size, e.sha256, e.collected_at, e.created_at, u.username AS author,
                          i.seq AS incident, i.id AS incident_id, e.investigation_id FROM evidence_items e LEFT JOIN local_accounts u ON u.id = e.created_by
                   LEFT JOIN incidents i ON i.org_id = e.org_id AND i.id = e.incident_id WHERE e.org_id = %s ORDER BY e.seq DESC LIMIT 500""",
                (member.org_id,),
            ).fetchall()
        ),
        "can_edit": member.can("incidents", "edit"),
        "can_download": member.can("incidents", "export"),
        "largest": MOST,
    }


class EvidenceInput(Strict):
    name: Text(200, 1)
    source: Text(200, 1)
    description: Text(2000) = ""
    media_type: Text(100, 1) = "application/octet-stream"
    content: Text(280_000, 1)
    collected_at: datetime | None = None
    incident_id: UUID | None = None
    investigation_id: UUID | None = None


@router.post("/evidence", status_code=201)
def register(payload: EvidenceInput, member: Member) -> dict:
    try:
        content = base64.b64decode(payload.content, validate=True)
    except (binascii.Error, ValueError) as error:
        raise fail(422, "invalid") from error
    if not 0 < len(content) <= MOST:
        raise fail(413, "too_large")
    new, digest = uuid4(), hashlib.sha256(content).hexdigest()

    def work(c):
        if payload.incident_id:
            one(c, "incidents", member.org_id, payload.incident_id)
        if payload.investigation_id:
            one(c, "investigations", member.org_id, payload.investigation_id)
        c.execute(
            """INSERT INTO evidence_items (org_id, id, name, source, description, media_type, size, sha256, content, incident_id, investigation_id, collected_at, created_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (member.org_id, new, payload.name, payload.source, payload.description, payload.media_type, len(content), digest, content,
             payload.incident_id, payload.investigation_id, payload.collected_at or now(), member.actor_id),
        )  # fmt: skip
        custody(c, member, new, "registered")

    database(work)
    log(member, "incidents", "evidence.registered", payload.name, level="security", sha256=digest)  # fmt: skip
    return {"id": new, "sha256": digest}


@router.get("/evidence/{item_id}")
def evidence_detail(item_id: UUID, member: Member) -> dict:
    def work(c):
        row = one(c, "evidence_items", member.org_id, item_id)
        custody(c, member, item_id, "viewed")
        lines = c.execute(
            "SELECT l.action, l.at, u.username AS actor FROM evidence_log l LEFT JOIN local_accounts u ON u.id = l.actor_id WHERE l.org_id = %s AND l.evidence_id = %s ORDER BY l.id DESC LIMIT 200",
            (member.org_id, item_id),
        ).fetchall()
        return {**{k: v for k, v in row.items() if k not in ("content", "org_id")}, "log": lines}  # fmt: skip

    return database(work)


@router.post("/evidence/{item_id}/verify")
def verify(item_id: UUID, member: Member) -> dict:
    def work(c):
        row = one(c, "evidence_items", member.org_id, item_id)
        got = hashlib.sha256(row["content"]).hexdigest()
        custody(c, member, item_id, "verified" if got == row["sha256"] else "mismatch")
        return {"intact": got == row["sha256"], "sha256": got}

    return database(work)


@router.get("/evidence/{item_id}/file")
def download(item_id: UUID, member: Member) -> Response:
    def work(c):
        row = one(c, "evidence_items", member.org_id, item_id)
        custody(c, member, item_id, "downloaded")
        return row

    row = database(work)
    log(member, "incidents", "evidence.downloaded", row["name"], level="security")
    # Always a plain download: the browser must never run or show what an attacker may have written.
    return Response(
        bytes(row["content"]),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="evidence-{row["seq"]}.bin"', "Cache-Control": "no-store"},
    )  # fmt: skip


# ---------- lessons ----------


@router.get("/lessons")
def lessons(member: Member) -> dict:
    def work(c):
        return c.execute(
            """SELECT i.id, i.seq, i.title, i.severity, i.techniques, i.created_at, i.resolved_at, l.cause, l.worked, l.improve, l.updated_at, u.username AS author
               FROM incidents i LEFT JOIN lessons l ON l.org_id = i.org_id AND l.incident_id = i.id LEFT JOIN local_accounts u ON u.id = l.author_id
               WHERE i.org_id = %s AND i.status IN ('resolved', 'closed') ORDER BY (l.cause IS NULL) DESC, i.resolved_at DESC LIMIT 300""",
            (member.org_id,),
        ).fetchall()

    return {"incidents": database(work), "can_edit": member.can("incidents", "edit")}


class Lesson(Strict):
    cause: Text(2000, 1)
    worked: Text(2000) = ""
    improve: Text(2000) = ""


@router.put("/lessons/{incident_id}", status_code=204)
def save_lesson(incident_id: UUID, payload: Lesson, member: Member) -> None:
    def work(c):
        if one(c, "incidents", member.org_id, incident_id)["status"] not in ("resolved", "closed"):  # fmt: skip
            raise fail(409, "still_open")
        c.execute(
            """INSERT INTO lessons (org_id, incident_id, cause, worked, improve, author_id) VALUES (%s, %s, %s, %s, %s, %s)
               ON CONFLICT (org_id, incident_id) DO UPDATE SET cause = EXCLUDED.cause, worked = EXCLUDED.worked, improve = EXCLUDED.improve, author_id = EXCLUDED.author_id, updated_at = now()""",
            (member.org_id, incident_id, payload.cause, payload.worked, payload.improve, member.actor_id),
        )  # fmt: skip

    database(work)
    log(member, "incidents", "lesson.saved", "Lesson recorded")


# ---------- shift hand-over ----------


def shift_facts(c, org_id, start: datetime, end: datetime) -> dict:
    p = {"o": org_id, "a": start, "z": end}
    many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731
    counts = c.execute(
        """SELECT (SELECT count(*) FROM security_events WHERE org_id = %(o)s AND family = 'attack' AND occurred_at >= %(a)s AND occurred_at < %(z)s) AS events,
                  (SELECT count(*) FROM monitoring_alerts WHERE org_id = %(o)s AND opened_at >= %(a)s AND opened_at < %(z)s) AS alerts,
                  (SELECT count(*) FROM incidents WHERE org_id = %(o)s AND created_at >= %(a)s AND created_at < %(z)s) AS incidents_opened,
                  (SELECT count(*) FROM incidents WHERE org_id = %(o)s AND resolved_at >= %(a)s AND resolved_at < %(z)s) AS incidents_resolved""",
        p,
    ).fetchone()
    return {
        "counts": counts,
        "incidents": many("SELECT i.id, i.seq, i.title, i.severity, i.status, u.username AS assignee FROM incidents i LEFT JOIN local_accounts u ON u.id = i.assignee_id WHERE i.org_id = %(o)s AND i.status NOT IN ('resolved', 'closed') ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, i.seq LIMIT 50"),
        "alerts": many("SELECT id, device_name, opened_at, acknowledged_at IS NOT NULL AS acknowledged FROM monitoring_alerts WHERE org_id = %(o)s AND resolved_at IS NULL ORDER BY opened_at LIMIT 50"),
    }  # fmt: skip


@router.get("/handovers")
def handovers(member: Member) -> dict:
    can_view_monitoring = member.can("monitoring", "view")

    def work(c):
        rows = c.execute(
            """SELECT h.id, h.seq, h.starts_at, h.ends_at, h.facts, h.note, h.created_at, h.accepted_at, f.username AS giver, t.username AS taker, h.from_id = %s AS mine
               FROM shift_handovers h LEFT JOIN local_accounts f ON f.id = h.from_id LEFT JOIN local_accounts t ON t.id = h.to_id WHERE h.org_id = %s ORDER BY h.seq DESC LIMIT 60""",
            (member.actor_id, member.org_id),
        ).fetchall()
        # One snapshot end for both the figures and the period shown to the operator.
        end = now()
        start = rows[0]["ends_at"] if rows else end - timedelta(hours=8)
        start = max(start, end - timedelta(days=2))
        current = shift_facts(c, member.org_id, start, end)
        # The number of outages stays; the devices belong to monitoring.
        if not can_view_monitoring:
            for facts in (current, *(r["facts"] for r in rows)):
                facts["alerts"] = []
        return {"handovers": rows, "current": {"starts_at": start, "ends_at": end, "facts": current}}  # fmt: skip

    result = database(work)
    result["can_edit"] = member.can("incidents", "edit")
    result["can_view_monitoring"] = can_view_monitoring
    return result


class Handover(Strict):
    starts_at: datetime
    note: Text(4000) = ""


@router.post("/handovers", status_code=201)
def hand_over(payload: Handover, member: Member) -> dict:
    end = now()
    if payload.starts_at.tzinfo is None or not timedelta(0) < end - payload.starts_at <= timedelta(days=3):  # fmt: skip
        raise fail(422, "bad_period")
    new = uuid4()

    def work(c):
        facts = shift_facts(c, member.org_id, payload.starts_at, end)
        for group in ("incidents", "alerts"):
            for r in facts[group]:
                r["id"] = str(r["id"])
                if r.get("opened_at"):
                    r["opened_at"] = r["opened_at"].isoformat()
        c.execute(
            "INSERT INTO shift_handovers (org_id, id, starts_at, ends_at, facts, note, from_id) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (member.org_id, new, payload.starts_at, end, Jsonb(facts), payload.note, member.actor_id),
        )  # fmt: skip

    database(work)
    log(member, "incidents", "shift.handed_over", "Shift report created")
    return {"id": new}


@router.post("/handovers/{item_id}/accept", status_code=204)
def accept(item_id: UUID, member: Member) -> None:
    def work(c):
        row = one(c, "shift_handovers", member.org_id, item_id, lock=True)
        if row["accepted_at"]:
            raise fail(409, "already_accepted")
        if row["from_id"] == member.actor_id:
            raise fail(403, "own_request")
        c.execute(
            "UPDATE shift_handovers SET to_id = %s, accepted_at = now() WHERE org_id = %s AND id = %s",
            (member.actor_id, member.org_id, item_id),
        )

    database(work)
    log(member, "incidents", "shift.accepted", "Shift accepted")


# ---------- calendar ----------


@router.get("/calendar")
def calendar(member: Member) -> dict:
    """Dates people entered, and the deadlines Nazar already knows (findings, accepted risks, test permissions, warranties)."""

    def work(c):
        p = {"o": member.org_id}
        many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731
        rows = many("""SELECT i.id, i.kind, i.title, i.due_on, i.done_at, i.owner_id, i.asset_id, a.name AS asset, u.username AS owner, 'manual' AS origin FROM calendar_items i
            LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id LEFT JOIN local_accounts u ON u.id = i.owner_id
            WHERE i.org_id = %(o)s AND (i.done_at IS NULL OR i.done_at > now() - interval '60 days') ORDER BY i.due_on LIMIT 1000""")  # fmt: skip
        if member.can("vulnerabilities", "view"):
            rows += many("SELECT v.id, 'remediation' AS kind, v.title, v.due_at::date AS due_on, NULL AS done_at, a.name AS asset, u.username AS owner, 'findings' AS origin FROM vulnerabilities v LEFT JOIN assets a ON a.org_id = v.org_id AND a.id = v.asset_id LEFT JOIN local_accounts u ON u.id = v.assignee_id WHERE v.org_id = %(o)s AND v.status IN ('open', 'in_progress') ORDER BY v.due_at LIMIT 500")  # fmt: skip
            rows += many("SELECT id, 'accepted_risk' AS kind, title, accepted_until::date AS due_on, NULL AS done_at, NULL AS asset, NULL AS owner, 'findings' AS origin FROM vulnerabilities WHERE org_id = %(o)s AND status = 'accepted' LIMIT 500")  # fmt: skip
        rows += many("SELECT a.id, 'warranty' AS kind, a.name AS title, d.warranty_until AS due_on, NULL AS done_at, a.name AS asset, NULL AS owner, 'passport' AS origin FROM asset_details d JOIN assets a ON a.org_id = d.org_id AND a.id = d.asset_id WHERE d.org_id = %(o)s AND d.warranty_until IS NOT NULL LIMIT 500")  # fmt: skip
        return sorted(rows, key=lambda r: r["due_on"])

    return {"items": database(work), "today": now().date(), "can_edit": member.can("assets", "edit") or member.can("incidents", "edit")}  # fmt: skip


class CalendarInput(Strict):
    kind: Literal["audit", "certificate", "license", "backup", "maintenance", "other"]
    title: Text(200, 1)
    due_on: date
    asset_id: UUID | None = None
    owner_id: UUID | None = None


@router.post("/calendar", status_code=201)
def plan(payload: CalendarInput, member: Member) -> dict:
    new = uuid4()

    def work(c):
        if payload.asset_id:
            one(c, "assets", member.org_id, payload.asset_id)
        person(c, member.org_id, payload.owner_id)
        c.execute(
            "INSERT INTO calendar_items (org_id, id, kind, title, due_on, asset_id, owner_id, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (member.org_id, new, payload.kind, payload.title, payload.due_on, payload.asset_id, payload.owner_id, member.actor_id),
        )  # fmt: skip

    database(work)
    log(member, "inventory", "calendar.added", payload.title)
    return {"id": new}


@router.post("/calendar/{item_id}/done", status_code=204)
def done(item_id: UUID, member: Member) -> None:
    def work(c):
        one(c, "calendar_items", member.org_id, item_id, lock=True)
        c.execute(
            "UPDATE calendar_items SET done_at = CASE WHEN done_at IS NULL THEN now() END WHERE org_id = %s AND id = %s",
            (member.org_id, item_id),
        )

    database(work)
