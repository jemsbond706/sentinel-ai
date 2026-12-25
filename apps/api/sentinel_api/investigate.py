"""Investigation workspace and incident replay (`/investigations`, `/replay`).

The analysis is made by fixed rules over stored records: every sentence names the records it stands on, guesses are
marked as possible causes, and what could not be checked is listed. An address is never tied to a person. The replay
only reads what was recorded; nothing is sent again.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Response
from psycopg.types.json import Jsonb

from . import autopilot, case_report, documents, passport
from .auth import BoundedBodyRoute, no_cache
from .common import RANK, Strict, Text, database, fail, log, now, one, person
from .inventory import Member

router = APIRouter(tags=["investigation"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
Kind = Literal["ip", "hostname", "username", "asset", "event", "alert", "incident", "domain", "hash", "service"]  # fmt: skip
EVENTS = 200
EVENT = """e.id, e.occurred_at AS at, e.family, e.category, e.severity, e.name, e.device, e.subject, host(e.src_ip) AS src_ip, host(e.dst_ip) AS dst_ip,
    e.src_port, e.dst_port, e.src_country, e.action, e.repeats, e.message, e.syslog_id"""


def target(c, member, kind: str, value: str) -> dict:
    """What to look for: addresses, names and free words."""
    org = member.org_id
    out = {"ips": [], "names": [], "words": [], "assets": [], "label": value}
    if kind in ("asset", "event", "alert", "incident", "service"):
        try:
            key = int(value) if kind == "event" else UUID(value)
        except ValueError as error:
            raise fail(422, "invalid") from error
        table = {"asset": "assets", "event": "security_events", "alert": "monitoring_alerts", "incident": "incidents", "service": "twin_nodes"}[kind]  # fmt: skip
        need = {"event": "siem", "alert": "monitoring", "incident": "incidents"}.get(kind, "assets")  # fmt: skip
        if not member.can(need, "view"):
            raise fail(403, "permission_denied")
        row = one(c, table, org, key)
        if kind == "event":
            out["ips"] = [str(row["src_ip"])] if row["src_ip"] else []
            out["names"] = [row["device"]] if row["device"] and not row["src_ip"] else []  # fmt: skip
            out["label"] = row["name"]
        elif kind == "service":
            out["label"] = row["name"]
            out["assets"] = [r["target_id"] for r in c.execute("SELECT target_id FROM twin_links WHERE org_id = %s AND source_id = %s AND valid_to IS NULL", (org, key))]  # fmt: skip
        else:
            out["label"] = row.get("name") or row.get("title") or row.get("device_name")
            asset = key if kind == "asset" else row["asset_id"]
            out["assets"] = [asset] if asset else []
    elif kind == "ip":
        try:
            out["ips"] = [str(ip_address(value))]
        except ValueError as error:
            raise fail(422, "invalid") from error
    elif kind == "hostname":
        out["names"] = [value]
    else:
        out["words"] = [value]
    if out["ips"] or out["names"]:
        out["assets"] += [
            r["id"]
            for r in c.execute(
                "SELECT id FROM assets WHERE org_id = %s AND (address = ANY(%s::inet[]) OR lower(name) = ANY(%s))",
                (org, out["ips"], [n.lower() for n in out["names"]]),
            )
        ]
    for r in c.execute("SELECT name, host(address) AS address FROM assets WHERE org_id = %s AND id = ANY(%s)", (org, out["assets"])):  # fmt: skip
        out["names"].append(r["name"])
        out["ips"].append(r["address"])
    out["names"] = sorted({n.lower() for n in out["names"]})
    out["ips"] = sorted(set(out["ips"]))
    return out


def like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"  # fmt: skip


def gather(c, member, kind: str, value: str, hours: int) -> dict:
    org, may = member.org_id, member.can
    t = target(c, member, kind, value)
    p = {"o": org, "h": hours, "ips": t["ips"], "names": t["names"], "w": [like(w) for w in t["words"]], "assets": t["assets"], "l": EVENTS}  # fmt: skip
    where = """org_id = %(o)s AND occurred_at > now() - make_interval(hours => %(h)s) AND (src_ip = ANY(%(ips)s::inet[]) OR dst_ip = ANY(%(ips)s::inet[])
        OR lower(device) = ANY(%(names)s) OR lower(subject) = ANY(%(names)s)"""
    # Words need every row of the period; without them each part has its own index.
    where += " OR message ILIKE ANY(%(w)s) OR subject ILIKE ANY(%(w)s) OR name ILIKE ANY(%(w)s))" if t["words"] else ")"  # fmt: skip
    many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731
    got: dict = {"target": t, "missing": []}

    def section(name, module, build):
        if may(module, "view"):
            got[name] = build()
        else:
            got[name] = None
            got["missing"].append({"code": "no_right", "what": name})

    section("events", "siem", lambda: many(f"SELECT {EVENT} FROM security_events e WHERE e.id IN (SELECT id FROM security_events WHERE {where} ORDER BY occurred_at DESC LIMIT %(l)s) AND e.org_id = %(o)s ORDER BY e.occurred_at DESC"))  # fmt: skip
    section("totals", "siem", lambda: many(f"SELECT family, category, severity, name, count(*) AS n, min(occurred_at) AS first, max(occurred_at) AS last FROM security_events WHERE {where} GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC LIMIT 50"))  # fmt: skip
    section("peers", "siem", lambda: many(f"""SELECT host(ip) AS ip, count(*) AS n, max(occurred_at) AS last, max(src_country) AS country FROM (
        SELECT CASE WHEN src_ip = ANY(%(ips)s::inet[]) THEN dst_ip ELSE src_ip END AS ip, occurred_at, src_country FROM security_events WHERE {where}) x WHERE ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15"""))  # fmt: skip
    section("users", "siem", lambda: many(f"SELECT subject AS name, count(*) AS n, max(occurred_at) AS last FROM security_events WHERE {where} AND category IN ('login', 'vpn', 'authentication') AND subject IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15"))  # fmt: skip
    section("logs", "logs", lambda: many("""SELECT id, received_at AS at, event_time, hostname, app, message FROM syslog_messages WHERE org_id = %(o)s AND received_at > now() - make_interval(hours => %(h)s)
        AND (sender = ANY(%(ips)s::inet[]) OR lower(hostname) = ANY(%(names)s) OR (cardinality(%(w)s::text[]) > 0 AND message ILIKE ANY(%(w)s))) ORDER BY id DESC LIMIT 100"""))  # fmt: skip
    section("incidents", "incidents", lambda: many("""SELECT id, seq, title, severity, status, created_at AS at, resolved_at FROM incidents WHERE org_id = %(o)s
        AND (asset_id = ANY(%(assets)s) OR correlation_key ILIKE ANY(SELECT '%%' || x || '%%' FROM unnest(%(ips)s::text[]) x)) ORDER BY created_at DESC LIMIT 30"""))  # fmt: skip
    section("findings", "vulnerabilities", lambda: many("SELECT id, seq, title, severity, status, first_seen AS at FROM vulnerabilities WHERE org_id = %(o)s AND asset_id = ANY(%(assets)s) ORDER BY first_seen DESC LIMIT 50"))  # fmt: skip
    section("changes", "assets", lambda: many("""SELECT e.id, e.occurred_at AS at, e.action, e.name, u.username AS actor FROM asset_events e LEFT JOIN local_accounts u ON u.id = e.actor_id
        WHERE e.org_id = %(o)s AND e.asset_id = ANY(%(assets)s) ORDER BY e.id DESC LIMIT 30"""))  # fmt: skip
    section("outages", "monitoring", lambda: many("SELECT id, device_name AS name, opened_at AS at, resolved_at FROM monitoring_alerts WHERE org_id = %(o)s AND asset_id = ANY(%(assets)s) ORDER BY opened_at DESC LIMIT 30"))  # fmt: skip
    got["intel"] = many("SELECT kind, value, label, confidence, last_seen AS at FROM org_indicators WHERE org_id = %(o)s AND value = ANY(%(ips)s::text[] || %(names)s::text[])") + many(
        "SELECT 'ip' AS kind, host(network) AS value, feed AS label, NULL::int AS confidence, NULL::timestamptz AS at FROM intel_indicators WHERE network >>= ANY(%(ips)s::inet[]) LIMIT 10")  # fmt: skip
    got["assets"] = [passport.estate(c, org, a)[0] for a in t["assets"][:5]]
    services = many("""WITH RECURSIVE up AS (SELECT source_id FROM twin_links WHERE org_id = %(o)s AND valid_to IS NULL AND target_id = ANY(%(assets)s)
        UNION SELECT l.source_id FROM twin_links l JOIN up ON l.target_id = up.source_id WHERE l.org_id = %(o)s AND l.valid_to IS NULL)
        SELECT n.id, n.name, n.criticality FROM up JOIN twin_nodes n ON n.org_id = %(o)s AND n.id = up.source_id WHERE n.kind IN ('service', 'application') ORDER BY n.criticality DESC NULLS LAST""")  # fmt: skip
    got["services"] = services
    got["analysis"] = analyse(got, hours)
    got["timeline"] = timeline(got)
    for a in got["assets"]:
        a["risk"] = passport.risk(a, bool(a["findings"]))["score"]
        for key in ("facts", "findings", "open_findings", "open_ports"):
            a.pop(key, None)
    return got


def analyse(got: dict, hours: int) -> dict:
    """Facts, guesses and gaps, each with a stable code; the page words them in the reader's language."""
    facts, causes, actions = [], [], []
    events, totals = got["events"] or [], got["totals"] or []
    attacks = [t for t in totals if t["family"] == "attack"]
    n = sum(t["n"] for t in attacks)
    ref = lambda items: [i["id"] for i in items[:5]]  # noqa: E731
    if attacks:
        worst = max(attacks, key=lambda t: RANK[t["severity"]])
        facts.append({"code": "attacks", "n": n, "severity": worst["severity"], "name": worst["name"], "first": min(t["first"] for t in attacks), "last": max(t["last"] for t in attacks), "kind": "events", "refs": ref([e for e in events if e["family"] == "attack"])})  # fmt: skip
        blocked = [e for e in events if e["family"] == "attack" and (e["action"] or "").lower() in ("deny", "denied", "blocked", "block", "drop", "dropped", "reset")]  # fmt: skip
        passed = [e for e in events if e["family"] == "attack" and (e["action"] or "").lower() in ("accept", "allow", "allowed", "pass", "passthrough", "detected", "monitored")]  # fmt: skip
        if blocked:
            facts.append({"code": "blocked", "n": len(blocked), "of": len([e for e in events if e["family"] == "attack"]), "kind": "events", "refs": ref(blocked)})  # fmt: skip
        if passed:
            facts.append({"code": "not_blocked", "n": len(passed), "kind": "events", "refs": ref(passed)})  # fmt: skip
            actions.append("check_passed")
    kinds = {t["category"]: sum(x["n"] for x in attacks if x["category"] == t["category"]) for t in attacks}  # fmt: skip
    if kinds.get("login", 0) >= 10:
        causes.append({"code": "password_guessing", "confidence": 70 if kinds["login"] >= 50 else 50, "n": kinds["login"]})  # fmt: skip
        actions.append("check_accounts")
    if kinds.get("scan", 0) >= 5:
        causes.append({"code": "reconnaissance", "confidence": 65, "n": kinds["scan"]})
    if kinds.get("web", 0) + kinds.get("ips", 0) >= 5:
        causes.append({"code": "exploit_attempts", "confidence": 55, "n": kinds.get("web", 0) + kinds.get("ips", 0)})  # fmt: skip
        actions.append("check_patches")
    if got["intel"]:
        facts.append({"code": "listed", "n": len(got["intel"]), "name": ", ".join(sorted({i["label"] or i["value"] for i in got["intel"]}))[:200], "kind": "intel", "refs": []})  # fmt: skip
        actions.append("consider_block")
    down = [o for o in got["outages"] or [] if not o["resolved_at"]]
    if down:
        facts.append({"code": "offline_now", "n": len(down), "name": down[0]["name"], "kind": "outages", "refs": ref(down)})  # fmt: skip
        before = [x for x in got["changes"] or [] if timedelta(0) <= down[0]["at"] - x["at"] <= timedelta(hours=24)]  # fmt: skip
        if before:
            causes.append({"code": "after_change", "confidence": 40, "n": len(before)})
        actions.append("check_device")
    active = [i for i in got["incidents"] or [] if i["status"] not in ("resolved", "closed")]  # fmt: skip
    if active:
        facts.append({"code": "incidents", "n": len(active), "name": active[0]["title"], "kind": "incidents", "refs": ref(active)})  # fmt: skip
    severe = [f for f in got["findings"] or [] if f["status"] in ("open", "in_progress") and f["severity"] in ("critical", "high")]  # fmt: skip
    if severe:
        facts.append({"code": "findings", "n": len(severe), "name": severe[0]["title"], "kind": "findings", "refs": ref(severe)})  # fmt: skip
        actions.append("fix_findings")
    if n and not active:
        actions.append("open_incident")
    missing = list(got["missing"])
    for a in got["assets"]:
        if a["logging"] != "fresh":
            missing.append({"code": "no_logs", "what": a["name"]})
        if a["monitoring"] != "fresh":
            missing.append({"code": "not_monitored", "what": a["name"]})
        if a["endpoint"] is None and a["kind"] in ("server", "vm"):
            missing.append({"code": "no_endpoint", "what": a["name"]})
    missing += [{"code": "never_collected", "what": w} for w in ("dns", "proxy", "endpoint_processes")]  # fmt: skip
    if not got["services"] and got["assets"]:
        missing.append({"code": "no_services", "what": got["assets"][0]["name"]})
    questions = []
    if any(f["code"] == "not_blocked" for f in facts):
        questions.append("did_it_succeed")
    if kinds.get("login"):
        questions.append("any_successful_login")
    if got["target"]["ips"] and not got["assets"]:
        questions.append("who_owns_address")
    # How much of what a case like this needs was really available.
    share = sum(bool(got[k]) for k in ("events", "logs", "assets")) + (not got["missing"])  # fmt: skip
    return {
        "engine": "rules", "hours": hours, "facts": facts, "causes": causes, "missing": missing, "questions": questions,
        "actions": list(dict.fromkeys(actions)), "confidence": "high" if share == 4 else "medium" if share >= 2 else "low",
        "impact": max((s["criticality"] or 0 for s in got["services"]), default=None),
    }  # fmt: skip


def timeline(got: dict) -> list[dict]:
    out = [{"at": e["at"], "kind": "event", "id": e["id"], "severity": e["severity"], "text": e["name"], "sub": e["src_ip"] or e["device"]} for e in got["events"] or []]  # fmt: skip
    out += [{"at": i["at"], "kind": "incident", "id": i["id"], "severity": i["severity"], "text": i["title"], "sub": i["status"]} for i in got["incidents"] or []]  # fmt: skip
    out += [{"at": i["at"], "kind": "outage", "id": i["id"], "severity": "high", "text": i["name"], "sub": None} for i in got["outages"] or []]  # fmt: skip
    out += [{"at": i["at"], "kind": "change", "id": i["id"], "severity": "information", "text": i["name"], "sub": i["action"]} for i in got["changes"] or []]  # fmt: skip
    out += [{"at": i["at"], "kind": "finding", "id": i["id"], "severity": i["severity"], "text": i["title"], "sub": i["status"]} for i in got["findings"] or []]  # fmt: skip
    return sorted(out, key=lambda x: x["at"], reverse=True)[:300]


@router.get("/investigations/lookup")
def lookup(
    member: Member,
    kind: Kind,
    value: Annotated[str, Query(min_length=1, max_length=200)],
    hours: Annotated[int, Query(ge=1, le=2160)] = 168,
) -> dict:
    if kind in ("username", "domain", "hash") and len(value.strip()) < 3:
        raise fail(422, "too_short")
    got = database(lambda c: gather(c, member, kind, value.strip(), hours))
    log(member, "incidents", "investigation.lookup", f"Investigated {kind}", kind=kind)
    return got


# What the machine opened is listed only for a reader of at least one of its signals, under a name from those signals.
AUTO = """LEFT JOIN LATERAL (SELECT m.name FROM alert_members m WHERE m.org_id = i.org_id AND m.group_id = i.group_id AND m.source = ANY(%(mine)s)
    ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low', 'information'], m.severity), m.count DESC LIMIT 1) x ON true"""


@router.get("/investigations")
def listing(member: Member) -> dict:
    p = {"o": member.org_id, "mine": autopilot.sees(member)}
    return {
        "cases": database(
            lambda c: c.execute(
                f"""SELECT i.id, i.seq, i.kind, i.value, CASE WHEN i.origin = 'auto' THEN x.name ELSE i.title END AS title, i.state, i.created_at, i.closed_at, i.origin, i.version, i.updated_at, i.reopened_at, i.group_id,
                          g.score, g.severity, coalesce(i.due_at, g.due_at) AS due_at, g.state AS group_state, coalesce(g.origin, 'production') AS telemetry, i.stage, i.paused_at, coalesce(w.username, o.username) AS owner, u.username AS author, i.findings->>'confidence' AS confidence,
                          (SELECT count(*) FROM investigation_notes n WHERE n.org_id = i.org_id AND n.investigation_id = i.id) AS notes
                   FROM investigations i LEFT JOIN local_accounts u ON u.id = i.created_by LEFT JOIN alert_groups g ON g.org_id = i.org_id AND g.id = i.group_id LEFT JOIN local_accounts o ON o.id = g.owner_id LEFT JOIN local_accounts w ON w.id = i.owner_id {AUTO}
                   WHERE i.org_id = %(o)s AND (i.origin <> 'auto' OR x.name IS NOT NULL) ORDER BY i.state = 'closed', coalesce(i.updated_at, i.created_at) DESC LIMIT 300""",
                p,
            ).fetchall()
        ),
        "can_edit": member.can("incidents", "edit"),
    }


class CaseInput(Strict):
    kind: Kind
    value: Text(200, 1)
    title: Text(200, 1)


@router.post("/investigations", status_code=201)
def open_case(payload: CaseInput, member: Member) -> dict:
    new = uuid4()
    database(
        lambda c: c.execute(
            "INSERT INTO investigations (org_id, id, kind, value, title, created_by) VALUES (%s, %s, %s, %s, %s, %s)",
            (member.org_id, new, payload.kind, payload.value, payload.title, member.actor_id),
        )
    )  # fmt: skip
    log(member, "incidents", "investigation.opened", payload.title)
    return {"id": new}


def readable(c, member, case_id: UUID) -> dict:
    case = one(c, "investigations", member.org_id, case_id)
    if case["origin"] == "auto":
        row = c.execute(f"SELECT x.name FROM investigations i {AUTO} WHERE i.org_id = %(o)s AND i.id = %(i)s", {"o": member.org_id, "i": case_id, "mine": autopilot.sees(member)}).fetchone()  # fmt: skip
        if not row or not row["name"]:
            raise fail(404, "not_found")
        case["title"] = row["name"]
    case["findings"] = autopilot.visible(member, case["findings"])
    return case


@router.get("/investigations/{case_id}")
def read_case(case_id: UUID, member: Member) -> dict:
    def work(c):
        case = readable(c, member, case_id)
        versions = c.execute("SELECT version, at, why, findings FROM investigation_versions WHERE org_id = %s AND investigation_id = %s ORDER BY version DESC LIMIT 100", (member.org_id, case_id)).fetchall()  # fmt: skip
        for v in versions:
            v["findings"] = autopilot.visible(member, v["findings"])
        notes = c.execute(
            "SELECT n.id, n.text, n.reference, n.at, u.username AS author FROM investigation_notes n LEFT JOIN local_accounts u ON u.id = n.author_id WHERE n.org_id = %s AND n.investigation_id = %s ORDER BY n.id",
            (member.org_id, case_id),
        ).fetchall()
        items = c.execute(
            "SELECT id, seq, name, sha256, created_at FROM evidence_items WHERE org_id = %s AND investigation_id = %s ORDER BY seq",
            (member.org_id, case_id),
        ).fetchall()
        case.pop("org_id")
        history = c.execute("SELECT l.at, l.action, l.detail, u.username AS actor FROM investigation_log l LEFT JOIN local_accounts u ON u.id = l.actor_id WHERE l.org_id = %s AND l.investigation_id = %s ORDER BY l.id", (member.org_id, case_id)).fetchall()  # fmt: skip
        group = c.execute("SELECT seq, score, severity, parts, state, due_at, origin FROM alert_groups WHERE org_id = %s AND id = %s", (member.org_id, case["group_id"])).fetchone() if case["group_id"] else None  # fmt: skip
        people = c.execute("SELECT m.account_id AS id, u.username AS name FROM memberships m JOIN local_accounts u ON u.id = m.account_id WHERE m.org_id = %s AND NOT u.disabled ORDER BY 2 LIMIT 500", (member.org_id,)).fetchall()  # fmt: skip
        return {**case, "history": history, "group": group, "people": people, "notes": notes, "evidence": items, "versions": versions, "can_export": member.can("incidents", "export"), "can_edit": member.can("incidents", "edit")}  # fmt: skip

    return database(work)


class NoteInput(Strict):
    text: Text(4000, 1)
    # The record the note is about, so a reader can open the original.
    reference: dict[Literal["kind", "id", "text"], Text(200)] | None = None


@router.post("/investigations/{case_id}/notes", status_code=201)
def add_note(case_id: UUID, payload: NoteInput, member: Member) -> dict:
    def work(c):
        if readable(c, member, case_id)["state"] != "open":
            raise fail(409, "closed")
        c.execute(
            "INSERT INTO investigation_notes (org_id, investigation_id, author_id, text, reference) VALUES (%s, %s, %s, %s, %s)",
            (member.org_id, case_id, member.actor_id, payload.text, Jsonb(payload.reference) if payload.reference else None),
        )  # fmt: skip

    database(work)
    return {"ok": True}


class Conclusion(Strict):
    conclusion: Text(4000, 1)


@router.post("/investigations/{case_id}/close", status_code=204)
def close_case(case_id: UUID, payload: Conclusion, member: Member) -> None:
    def work(c):
        readable(c, member, case_id)
        c.execute(
            "UPDATE investigations SET state = 'closed', stage = 'closed', conclusion = %s, closed_at = now() WHERE org_id = %s AND id = %s",
            (payload.conclusion, member.org_id, case_id),
        )
        noted(c, member, case_id, "closed")

    database(work)
    log(member, "incidents", "investigation.closed", "Investigation closed")


@router.post("/investigations/{case_id}/reopen", status_code=204)
def reopen_case(case_id: UUID, member: Member) -> None:
    def work(c):
        if readable(c, member, case_id)["state"] != "closed":
            raise fail(409, "not_closed")
        c.execute("UPDATE investigations SET state = 'open', stage = 'investigating', closed_at = NULL, reopened_at = now() WHERE org_id = %s AND id = %s", (member.org_id, case_id))  # fmt: skip
        noted(c, member, case_id, "reopened")

    database(work)
    log(member, "incidents", "investigation.reopened", "Investigation reopened")


@router.get("/investigations/{case_id}/report")
def report(case_id: UUID, member: Member, format: Literal["docx", "pdf", "xlsx", "csv", "html", "json"] = "pdf", language: Literal["uz", "uz-cyrl", "ru", "en"] = "uz") -> Response:  # fmt: skip
    """A draft in the reader's own rights: it says nothing the reader could not open on the page."""
    doc = database(lambda c: case_report.write(c, member, readable(c, member, case_id), language))  # fmt: skip
    log(member, "incidents", "investigation.exported", doc["title"], format=format, level="security")  # fmt: skip
    return Response(documents.render(doc, format), media_type=documents.MEDIA[format],
        headers={"Content-Disposition": f'attachment; filename="nazar-investigation-{case_id}.{format}"', "Cache-Control": "no-store"})  # fmt: skip


Stage = Literal["new", "triaged", "investigating", "waiting_evidence", "waiting_fix", "retest"]  # fmt: skip


def noted(c, member, case_id: UUID, action: str, detail: str = "") -> None:
    c.execute("INSERT INTO investigation_log (org_id, investigation_id, actor_id, action, detail) VALUES (%s, %s, %s, %s, %s)", (member.org_id, case_id, member.actor_id, action, detail[:1000]))  # fmt: skip


class Plan(Strict):
    stage: Stage
    owner_id: UUID | None = None
    due_at: datetime | None = None
    note: Text(1000) = ""


@router.put("/investigations/{case_id}/plan", status_code=204)
def set_plan(case_id: UUID, payload: Plan, member: Member) -> None:
    """Where the work stands, who does it and until when. Closing is another step: it needs a conclusion."""
    if payload.due_at and payload.due_at.tzinfo is None:
        raise fail(422, "bad_time")

    def work(c):
        case = readable(c, member, case_id)
        if case["state"] != "open":
            raise fail(409, "closed")
        person(c, member.org_id, payload.owner_id)
        c.execute("UPDATE investigations SET stage = %s, owner_id = %s, due_at = %s WHERE org_id = %s AND id = %s", (payload.stage, payload.owner_id, payload.due_at, member.org_id, case_id))  # fmt: skip
        noted(c, member, case_id, f"stage:{payload.stage}", payload.note)

    database(work)
    log(member, "incidents", "investigation.planned", payload.stage)


@router.post("/investigations/{case_id}/pause", status_code=204)
def pause(case_id: UUID, member: Member) -> None:
    """The machine stops rewriting the conclusion. New signals are still kept with the case."""
    switch(case_id, member, True)


@router.post("/investigations/{case_id}/resume", status_code=204)
def resume(case_id: UUID, member: Member) -> None:
    switch(case_id, member, False)
    autopilot.refresh(member.org_id)


def switch(case_id: UUID, member, stop: bool) -> None:
    def work(c):
        case = readable(c, member, case_id)
        if case["origin"] != "auto" or case["state"] != "open":
            raise fail(409, "not_automatic" if case["origin"] != "auto" else "closed")
        if bool(case["paused_at"]) == stop:
            raise fail(409, "already")
        c.execute("UPDATE investigations SET paused_at = CASE WHEN %s THEN now() END WHERE org_id = %s AND id = %s", (stop, member.org_id, case_id))  # fmt: skip
        noted(c, member, case_id, "paused" if stop else "resumed")

    database(work)
    log(member, "incidents", "investigation.paused" if stop else "investigation.resumed", "Automatic investigation")  # fmt: skip


# ---------- replay ----------

REPLAY = 3000
LATE = 300


@router.get("/replay")
def replay(
    member: Member,
    start: datetime,
    end: datetime,
    severity: Literal[
        "critical", "high", "medium", "low", "information"
    ] = "information",  # fmt: skip
) -> dict:
    """Recorded history of a period, oldest first, with the state every device had when the period began."""
    if start.tzinfo is None or end.tzinfo is None or not timedelta(0) < end - start <= timedelta(days=31):  # fmt: skip
        raise fail(422, "bad_period")
    allowed = [s for s in RANK if RANK[s] >= RANK[severity]]

    def work(c):
        p = {"o": member.org_id, "a": start, "z": end, "s": allowed, "l": REPLAY}
        many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731
        total = c.execute("SELECT count(*) AS n FROM security_events WHERE org_id = %(o)s AND occurred_at >= %(a)s AND occurred_at < %(z)s AND severity = ANY(%(s)s)", p).fetchone()["n"]  # fmt: skip
        # When there is more than the player can hold, the most severe stay and the page says how many were left out.
        events = many(f"""SELECT {EVENT}, coalesce(e.received_at, m.received_at) AS received_at FROM security_events e LEFT JOIN syslog_messages m ON m.org_id = e.org_id AND m.id = e.syslog_id
            WHERE e.org_id = %(o)s AND e.occurred_at >= %(a)s AND e.occurred_at < %(z)s AND e.severity = ANY(%(s)s)
            ORDER BY CASE e.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, e.occurred_at LIMIT %(l)s""")  # fmt: skip
        out = []
        for e in events:
            seen = e.pop("received_at")
            gap = (seen - e["at"]).total_seconds() if seen else None
            out.append({**e, "kind": "event", "clock": None if gap is None or abs(gap) <= LATE else "late" if gap > 0 else "ahead"})  # fmt: skip
        if member.can("monitoring", "view"):
            out += many("""SELECT x.asset_id AS id, a.name AS device, x.observed_at AS at, 'state' AS kind, CASE WHEN x.reachable THEN 'up' ELSE 'down' END AS name, CASE WHEN x.reachable THEN 'information' ELSE 'high' END AS severity
                FROM (SELECT asset_id, observed_at, reachable, lag(reachable) OVER (PARTITION BY asset_id ORDER BY observed_at) AS before FROM monitoring_samples
                      WHERE org_id = %(o)s AND observed_at >= %(a)s AND observed_at < %(z)s) x JOIN assets a ON a.org_id = %(o)s AND a.id = x.asset_id
                WHERE x.before IS DISTINCT FROM x.reachable AND x.before IS NOT NULL ORDER BY x.observed_at LIMIT 2000""")  # fmt: skip
        if member.can("incidents", "view"):
            out += many("SELECT i.id, i.title AS name, i.severity, i.created_at AS at, 'incident' AS kind, a.name AS device FROM incidents i LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id WHERE i.org_id = %(o)s AND i.created_at >= %(a)s AND i.created_at < %(z)s")  # fmt: skip
        out += many("SELECT e.id, e.name AS device, e.action AS name, 'information' AS severity, e.occurred_at AS at, 'change' AS kind, u.username AS subject FROM asset_events e LEFT JOIN local_accounts u ON u.id = e.actor_id WHERE e.org_id = %(o)s AND e.occurred_at >= %(a)s AND e.occurred_at < %(z)s LIMIT 1000")  # fmt: skip
        nodes = many("""SELECT a.id, a.name, a.kind, host(a.address) AS address, p.x, p.y, l.reachable FROM assets a LEFT JOIN topology_positions p ON p.org_id = a.org_id AND p.asset_id = a.id
            LEFT JOIN LATERAL (SELECT reachable FROM monitoring_samples WHERE org_id = a.org_id AND asset_id = a.id AND observed_at <= %(a)s ORDER BY observed_at DESC LIMIT 1) l ON true
            WHERE a.org_id = %(o)s ORDER BY a.kind, a.name LIMIT 300""")  # fmt: skip
        out.sort(key=lambda x: (x["at"], x["kind"], str(x["id"])))
        return {"items": out, "nodes": nodes, "total_events": total, "left_out": max(total - len(events), 0), "start": start, "end": end, "made_at": now()}  # fmt: skip

    return database(work)
