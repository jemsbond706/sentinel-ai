"""Detection Engineering Center (`/rule-center`): Sigma, YARA, Wazuh, Suricata and Nazar correlation rules with
versions, checks, offline regression, approval by a second person, rollback, comparison, import and export.

The life of a rule: every save is a new version in `draft`. A draft is published only when a person other than the
author of that version approves it, and only after the regression on the lab scenarios passed for that very version.
Any later edit puts it back into draft. Rules drafted by the assistant follow the same path; nothing it writes is
active on its own. Publishing does not install anything on Wazuh or Suricata: an administrator downloads the file and
installs it by hand (see `docs/PURPLE_TEAM_LABS.md`).

Every change is written to `rule_library_events` as a hash chain, so a deleted or edited audit row is detected.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Response
from psycopg.types.json import Jsonb
from pydantic import Field

from . import purple_engine, rule_formats
from .auth import BoundedBodyRoute, no_cache
from .common import Strict, Text, database, fail, log
from .inventory import Member


class RuleRoute(BoundedBodyRoute):
    limit = 160 * 1024  # a rule of up to 64 KiB, JSON-escaped, plus notes


router = APIRouter(
    prefix="/rule-center",
    tags=["rule-center"],
    route_class=RuleRoute,
    dependencies=[Depends(no_cache)],
)
Format = Literal["sigma", "yara", "wazuh", "suricata", "correlation"]
GENESIS = "0" * 64
FILE_NAME = {"sigma": "rule.yml", "yara": "rule.yar", "wazuh": "local_rules.xml", "suricata": "local.rules", "correlation": "correlation.json"}  # fmt: skip


class Draft(Strict):
    format: Format
    body: Text(65536, 1)
    fp_notes: Text(2000) = ""
    origin: Literal["human", "ai"] = "human"


class Change(Strict):
    body: Text(65536, 1)
    fp_notes: Text(2000) = ""
    version: int = Field(ge=1)
    note: Text(1000) = ""


class Note(Strict):
    note: Text(1000) = ""


class Back(Strict):
    version: int = Field(ge=1)
    note: Text(1000) = ""


class Check(Strict):
    format: Format
    body: Text(65536, 1)


class Bundle(Strict):
    nazar_rules: Literal[1]
    rules: Annotated[list[Draft], Field(max_length=200)]


# ---------- audit chain ----------


def chain_hash(prev: str, row: dict) -> str:
    body = json.dumps(
        {
            k: str(row[k])
            for k in ("rule_id", "version", "action", "actor_id", "detail")
        },
        sort_keys=True,
    )
    return hashlib.sha256(f"{prev}|{body}".encode()).hexdigest()


def audit(c, member, rule_id: UUID, version: int, action: str, **detail) -> None:
    c.execute(
        "SELECT pg_advisory_xact_lock(hashtext('rule_library_events:' || %s::text))",
        (member.org_id,),
    )
    last = c.execute("SELECT hash FROM rule_library_events WHERE org_id = %s ORDER BY seq DESC LIMIT 1", (member.org_id,)).fetchone()  # fmt: skip
    prev = last["hash"] if last else GENESIS
    row = {"rule_id": rule_id, "version": version, "action": action, "actor_id": member.actor_id, "detail": json.dumps(detail, sort_keys=True)}  # fmt: skip
    c.execute(
        "INSERT INTO rule_library_events (org_id, rule_id, version, action, actor_id, detail, prev_hash, hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        (
            member.org_id,
            rule_id,
            version,
            action,
            member.actor_id,
            Jsonb(detail),
            prev,
            chain_hash(prev, row),
        ),
    )


def verify_chain(rows: list[dict]) -> dict:
    prev = GENESIS
    for r in rows:
        row = {**r, "detail": json.dumps(r["detail"], sort_keys=True)}
        if r["prev_hash"] != prev or chain_hash(prev, row) != r["hash"]:
            return {"intact": False, "broken_at": r["seq"], "events": len(rows)}
        prev = r["hash"]
    return {"intact": True, "broken_at": None, "events": len(rows)}


# ---------- reading ----------


def checked(kind: str, body: str) -> tuple[rule_formats.Checked, dict]:
    got = rule_formats.check(kind, body)
    out = got.public()
    if kind == "sigma" and got.ok:
        out["backends"] = rule_formats.sigma_backends(
            FILE_NAME["sigma"], got.parsed.source.get("product")
        )
    out["offline_commands"] = rule_formats.offline_commands(kind, FILE_NAME[kind])
    return got, out


def shaped(r: dict) -> dict:
    out = {k: r[k] for k in ("id", "seq", "format", "name", "state", "version", "techniques", "level", "origin", "fp_notes", "validation",
                             "regression", "approved_at", "approved_version", "created_at", "updated_at") if k in r}  # fmt: skip
    out["author"], out["approver"] = r.get("author"), r.get("approver")
    out["approval_current"] = (
        r.get("approved_version") == r["version"] and r["state"] == "published"
    )
    out["regression_current"] = bool(r.get("regression") and r["regression"].get("version") == r["version"] and r["regression"].get("passed"))  # fmt: skip
    return out


LIST = """SELECT r.*, a.username AS author, p.username AS approver FROM rule_library r
    LEFT JOIN local_accounts a ON a.id = r.created_by LEFT JOIN local_accounts p ON p.id = r.approved_by WHERE r.org_id = %s"""


def owned(c, org_id, rule_id: UUID, lock: bool = False) -> dict:
    """The organization's own rule, or 404: a foreign id looks exactly like a missing one."""
    row = c.execute(
        LIST + " AND r.id = %s" + (" FOR UPDATE OF r" if lock else ""),
        (org_id, rule_id),
    ).fetchone()
    if not row:
        raise fail(404, "not_found")
    return row


@router.get("")
def listing(member: Member, format: Format | None = None, state: Literal["draft", "published", "disabled"] | None = None, q: str = Query("", max_length=100),
            page: int = Query(1, ge=1, le=1000), size: int = Query(25, ge=5, le=100)) -> dict:  # fmt: skip
    def work(c):
        rows = c.execute(LIST + " AND (%s::text IS NULL OR r.format = %s) AND (%s::text IS NULL OR r.state = %s) AND (r.name ILIKE %s OR %s = ANY(r.techniques)) ORDER BY r.seq DESC",
                         (member.org_id, format, format, state, state, f"%{q}%", q.upper())).fetchall()  # fmt: skip
        counts = {s: 0 for s in ("draft", "published", "disabled")}
        for r in c.execute(
            "SELECT state, count(*) AS n FROM rule_library WHERE org_id = %s GROUP BY state",
            (member.org_id,),
        ):
            counts[r["state"]] = r["n"]
        return {"rules": [shaped(r) for r in rows[(page - 1) * size : page * size]], "total": len(rows), "page": page, "size": size, "counts": counts,
                "can_edit": member.can("automation", "configure"), "can_approve": member.can("automation", "approve"), "can_test": member.can("siem", "execute"),
                "formats": rule_formats.FORMATS}  # fmt: skip

    return database(work)


@router.post("/validate")
def validate(payload: Check, member: Member) -> dict:
    return checked(payload.format, payload.body)[1]


def create(c, member, payload: Draft, origin: str | None = None) -> dict:
    got, report = checked(payload.format, payload.body)
    if not got.ok:
        raise fail(422, "rule_invalid", errors=got.errors[:10])
    new = uuid4()
    name = (got.name or got.identifier or payload.format)[:300]
    c.execute(
        """INSERT INTO rule_library (org_id, id, format, name, body, sha256, techniques, level, origin, fp_notes, validation, created_by)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (member.org_id, new, payload.format, name, payload.body, rule_formats.body_hash(payload.body), got.techniques, got.level, origin or payload.origin, payload.fp_notes, Jsonb(report), member.actor_id),
    )  # fmt: skip
    c.execute("INSERT INTO rule_library_versions (org_id, rule_id, version, body, sha256, validation, author_id) VALUES (%s, %s, 1, %s, %s, %s, %s)",
              (member.org_id, new, payload.body, rule_formats.body_hash(payload.body), Jsonb(report), member.actor_id))  # fmt: skip
    audit(
        c,
        member,
        new,
        1,
        "created",
        format=payload.format,
        origin=origin or payload.origin,
    )
    return {"id": str(new), "version": 1, "state": "draft", "validation": report}


@router.post("/rules", status_code=201)
def add(payload: Draft, member: Member) -> dict:
    got = database(lambda c: create(c, member, payload))
    log(
        member,
        "detections",
        "rule_center.created",
        f"Rule draft created ({payload.format})",
        rule=got["id"],
    )
    return got


def new_version(
    c, member, rule: dict, body: str, note: str, action: str, **detail
) -> dict:
    got, report = checked(rule["format"], body)
    if not got.ok:
        raise fail(422, "rule_invalid", errors=got.errors[:10])
    version = rule["version"] + 1
    c.execute(
        """UPDATE rule_library SET version = %s, body = %s, sha256 = %s, techniques = %s, level = %s, validation = %s, name = %s,
               state = 'draft', approved_by = NULL, approved_at = NULL, approved_version = NULL, updated_at = now()
           WHERE org_id = %s AND id = %s""",
        (version, body, rule_formats.body_hash(body), got.techniques, got.level, Jsonb(report), (got.name or rule["name"])[:300], member.org_id, rule["id"]),
    )  # fmt: skip
    c.execute("INSERT INTO rule_library_versions (org_id, rule_id, version, body, sha256, validation, author_id, note) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
              (member.org_id, rule["id"], version, body, rule_formats.body_hash(body), Jsonb(report), member.actor_id, note))  # fmt: skip
    audit(c, member, rule["id"], version, action, **detail)
    return {
        "id": str(rule["id"]),
        "version": version,
        "state": "draft",
        "validation": report,
    }


@router.put("/rules/{rule_id}")
def change(rule_id: UUID, payload: Change, member: Member) -> dict:
    def work(c):
        rule = owned(c, member.org_id, rule_id, lock=True)
        if rule["version"] != payload.version:
            raise fail(409, "version_conflict", current=rule["version"])
        c.execute(
            "UPDATE rule_library SET fp_notes = %s WHERE org_id = %s AND id = %s",
            (payload.fp_notes, member.org_id, rule_id),
        )
        if rule_formats.body_hash(payload.body) == rule["sha256"]:
            return {
                "id": str(rule_id),
                "version": rule["version"],
                "state": rule["state"],
                "validation": rule["validation"],
            }
        return new_version(c, member, rule, payload.body, payload.note, "edited")

    return database(work)


@router.get("/rules/{rule_id}")
def detail(rule_id: UUID, member: Member) -> dict:
    def work(c):
        rule = owned(c, member.org_id, rule_id)
        versions = c.execute("SELECT v.version, v.sha256, v.at, v.note, v.validation->'ok' AS ok, a.username AS author FROM rule_library_versions v LEFT JOIN local_accounts a ON a.id = v.author_id WHERE v.org_id = %s AND v.rule_id = %s ORDER BY v.version DESC", (member.org_id, rule_id)).fetchall()  # fmt: skip
        events = c.execute("SELECT e.seq, e.version, e.action, e.at, e.detail, a.username AS actor FROM rule_library_events e LEFT JOIN local_accounts a ON a.id = e.actor_id WHERE e.org_id = %s AND e.rule_id = %s ORDER BY e.seq", (member.org_id, rule_id)).fetchall()  # fmt: skip
        return {**shaped(rule), "body": rule["body"], "versions": versions, "events": events,
                "can_edit": member.can("automation", "configure"), "can_approve": member.can("automation", "approve") and rule["state"] == "draft"}  # fmt: skip

    return database(work)


@router.get("/rules/{rule_id}/diff")
def diff(
    rule_id: UUID, member: Member, a: int = Query(ge=1), b: int = Query(ge=1)
) -> dict:
    def work(c):
        owned(c, member.org_id, rule_id)
        got = {r["version"]: r["body"] for r in c.execute("SELECT version, body FROM rule_library_versions WHERE org_id = %s AND rule_id = %s AND version = ANY(%s)", (member.org_id, rule_id, [a, b]))}  # fmt: skip
        if a not in got or b not in got:
            raise fail(404, "version_not_found")
        lines = list(
            difflib.unified_diff(
                got[a].splitlines(),
                got[b].splitlines(),
                f"v{a}",
                f"v{b}",
                lineterm="",
                n=3,
            )
        )
        return {"a": a, "b": b, "diff": lines[:2000], "same": not lines}

    return database(work)


def regression(rule: dict, body: str) -> dict:
    """The rule added to every lab scenario's pack, compared with the pack without it. Passed: it matched at least one
    attacker record and no benign one. YARA goes over the inert sample corpus instead (`yara_regression`)."""
    got = rule_formats.check(rule["format"], body)
    if not got.ok:
        return {"passed": False, "reason": "invalid", "tp": 0, "fp": 0, "scenarios": []}
    if rule["format"] == "yara":
        return yara_regression(got)
    out = []
    for key, s in purple_engine.scenarios().items():
        res = purple_engine.run(
            s,
            [
                {
                    "key": "candidate",
                    "format": rule["format"],
                    "body": body,
                    "origin": "candidate",
                }
            ],
        )
        mine = [r for r in res["timeline"] if "candidate" in r["rules"]]
        out.append({"scenario": key, "tp": sum(1 for r in mine if r["outcome"] == "tp"), "fp": sum(1 for r in mine if r["outcome"] == "fp"),
                    "stages": sorted({r["stage"] for r in mine if r["stage"]})})  # fmt: skip
    tp, fp = sum(x["tp"] for x in out), sum(x["fp"] for x in out)
    return {"passed": tp > 0 and fp == 0, "tp": tp, "fp": fp, "scenarios": out, "reason": None if tp > 0 and fp == 0 else "false_positive" if fp else "no_match"}  # fmt: skip


def yara_regression(got) -> dict:
    """YARA runs over the inert sample corpus: passed when it matches an attack-labelled sample and no benign one."""
    if got.unsupported:
        return {"passed": False, "reason": "unsupported", "tp": 0, "fp": 0, "scenarios": [], "unsupported": got.unsupported}  # fmt: skip
    corpus = purple_engine.yara_corpus()
    samples = []
    for sample in corpus["samples"]:
        hit = rule_formats.yara_scan(got.parsed, sample["data"])["matched"]
        samples.append(
            {"file": sample["file"], "label": sample["label"], "matched": hit}
        )
    tp = sum(1 for x in samples if x["matched"] and x["label"] == "attack")
    fp = sum(1 for x in samples if x["matched"] and x["label"] != "attack")
    return {"passed": tp > 0 and fp == 0, "tp": tp, "fp": fp, "reason": None if tp > 0 and fp == 0 else "false_positive" if fp else "no_match",
            "scenarios": [{"scenario": corpus["id"], "tp": tp, "fp": fp, "samples": samples}], "corpus_version": corpus["version"]}  # fmt: skip


@router.post("/rules/{rule_id}/test")
def test(rule_id: UUID, member: Member) -> dict:
    def work(c):
        rule = owned(c, member.org_id, rule_id, lock=True)
        result = {**regression(rule, rule["body"]), "version": rule["version"]}
        c.execute(
            "UPDATE rule_library SET regression = %s WHERE org_id = %s AND id = %s",
            (Jsonb(result), member.org_id, rule_id),
        )
        audit(
            c,
            member,
            rule_id,
            rule["version"],
            "tested",
            passed=result["passed"],
            tp=result.get("tp"),
            fp=result.get("fp"),
        )
        return result

    return database(work)


@router.post("/rules/{rule_id}/approve")
def approve(rule_id: UUID, payload: Note, member: Member) -> dict:
    def work(c):
        rule = owned(c, member.org_id, rule_id, lock=True)
        if rule["state"] != "draft":
            raise fail(409, "not_a_draft")
        # Whoever wrote this exact text, in any version (a rollback copies an earlier one), may not approve it.
        authored = c.execute("""SELECT 1 FROM rule_library_versions v
            WHERE v.org_id = %s AND v.rule_id = %s AND v.author_id = %s
              AND v.sha256 = (SELECT sha256 FROM rule_library_versions WHERE org_id = %s AND rule_id = %s AND version = %s)
            LIMIT 1""", (member.org_id, rule_id, member.actor_id, member.org_id, rule_id, rule["version"])).fetchone()  # fmt: skip
        if authored:
            raise fail(409, "own_work")
        reg = rule["regression"] or {}
        if reg.get("version") != rule["version"] or not reg.get("passed"):
            raise fail(409, "regression_required")
        c.execute("UPDATE rule_library SET state = 'published', approved_by = %s, approved_at = now(), approved_version = version, updated_at = now() WHERE org_id = %s AND id = %s",
                  (member.actor_id, member.org_id, rule_id))  # fmt: skip
        audit(c, member, rule_id, rule["version"], "approved", note=payload.note)
        return {"id": str(rule_id), "state": "published", "version": rule["version"]}

    got = database(work)
    log(
        member,
        "detections",
        "rule_center.published",
        "Rule approved and published",
        rule=str(rule_id),
    )
    return got


@router.post("/rules/{rule_id}/disable")
def disable(rule_id: UUID, payload: Note, member: Member) -> dict:
    def work(c):
        rule = owned(c, member.org_id, rule_id, lock=True)
        c.execute(
            "UPDATE rule_library SET state = 'disabled', updated_at = now() WHERE org_id = %s AND id = %s",
            (member.org_id, rule_id),
        )
        audit(c, member, rule_id, rule["version"], "disabled", note=payload.note)
        return {"id": str(rule_id), "state": "disabled", "version": rule["version"]}

    return database(work)


@router.post("/rules/{rule_id}/rollback")
def rollback(rule_id: UUID, payload: Back, member: Member) -> dict:
    """The body of an earlier version becomes a new draft version; history is never rewritten."""

    def work(c):
        rule = owned(c, member.org_id, rule_id, lock=True)
        old = c.execute("SELECT body FROM rule_library_versions WHERE org_id = %s AND rule_id = %s AND version = %s", (member.org_id, rule_id, payload.version)).fetchone()  # fmt: skip
        if not old:
            raise fail(404, "version_not_found")
        if payload.version == rule["version"]:
            raise fail(409, "already_current")
        return new_version(
            c,
            member,
            rule,
            old["body"],
            payload.note or f"rollback to v{payload.version}",
            "rolled_back",
            to=payload.version,
        )

    return database(work)


@router.get("/rules/{rule_id}/download")
def download(rule_id: UUID, member: Member) -> Response:
    """The published version as the file an administrator installs by hand. Drafts are not downloadable."""
    rule = database(lambda c: owned(c, member.org_id, rule_id))
    if rule["state"] != "published":
        raise fail(409, "not_published")
    kind = {
        "sigma": "application/yaml",
        "wazuh": "application/xml",
        "correlation": "application/json",
    }.get(rule["format"], "text/plain")
    log(
        member,
        "detections",
        "rule_center.downloaded",
        "Published rule downloaded",
        rule=str(rule_id),
    )
    return Response(rule["body"], media_type=kind, headers={"Content-Disposition": f'attachment; filename="{FILE_NAME[rule["format"]]}"', "Cache-Control": "no-store"})  # fmt: skip


@router.get("/export")
def export(member: Member) -> Response:
    rows = database(lambda c: c.execute("SELECT format, body, fp_notes, state, version, name FROM rule_library WHERE org_id = %s ORDER BY seq", (member.org_id,)).fetchall())  # fmt: skip
    bundle = {"nazar_rules": 1, "rules": [{"format": r["format"], "body": r["body"], "fp_notes": r["fp_notes"]} for r in rows],
              "info": [{"name": r["name"], "state": r["state"], "version": r["version"]} for r in rows]}  # fmt: skip
    log(
        member,
        "detections",
        "rule_center.exported",
        f"Rule bundle exported ({len(rows)})",
    )
    return Response(json.dumps(bundle, ensure_ascii=False, indent=1), media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="nazar-rules.json"', "Cache-Control": "no-store"})  # fmt: skip


@router.post("/import", status_code=201)
def import_bundle(payload: Bundle, member: Member) -> dict:
    """Every imported rule arrives as a draft; nothing imported is published."""

    def work(c):
        made, refused = [], []
        known = {
            r["sha256"]
            for r in c.execute(
                "SELECT sha256 FROM rule_library WHERE org_id = %s", (member.org_id,)
            )
        }
        for n, rule in enumerate(payload.rules):
            if rule_formats.body_hash(rule.body) in known:
                refused.append({"index": n, "reason": "duplicate"})
                continue
            got = rule_formats.check(rule.format, rule.body)
            if not got.ok:
                refused.append(
                    {"index": n, "reason": "invalid", "errors": got.errors[:3]}
                )
                continue
            made.append(create(c, member, rule, origin="import")["id"])
            known.add(rule_formats.body_hash(rule.body))
        return {"created": made, "refused": refused}

    return database(work)


@router.get("/audit")
def audit_trail(member: Member) -> dict:
    def work(c):
        rows = c.execute("SELECT seq, rule_id, version, action, actor_id, detail, prev_hash, hash FROM rule_library_events WHERE org_id = %s ORDER BY seq", (member.org_id,)).fetchall()  # fmt: skip
        return {
            **verify_chain(rows),
            "last": [
                {k: r[k] for k in ("seq", "rule_id", "version", "action")}
                for r in rows[-20:]
            ],
        }

    return database(work)


@router.get("/assistant")
def assistant(member: Member) -> dict:
    """Duplicates and conflicts across the organization's rules, and ATT&CK techniques of the lab not covered by any
    published rule. Rules-based and local; no text leaves Nazar."""

    def work(c):
        rows = c.execute("SELECT id, format, name, body, state, techniques FROM rule_library WHERE org_id = %s AND state <> 'disabled'", (member.org_id,)).fetchall()  # fmt: skip
        dupes = purple_engine.duplicates(
            [
                {
                    "key": f"{r['name']} ({r['format']})",
                    "format": r["format"],
                    "body": r["body"],
                }
                for r in rows
            ]
        )
        lab = sorted(
            {
                t
                for s in purple_engine.scenarios().values()
                for st in s["stages"]
                for t in [st["technique"], *st.get("also", [])]
            }
        )
        published = {
            t for r in rows if r["state"] == "published" for t in r["techniques"]
        }
        return {"duplicates": dupes, "uncovered_lab_techniques": [t for t in lab if t not in published],
                "drafts_waiting": sum(1 for r in rows if r["state"] == "draft"), "by": "rules"}  # fmt: skip

    return database(work)


def published(c, org_id) -> list[dict]:
    rows = c.execute("SELECT id, format, body, version, name FROM rule_library WHERE org_id = %s AND state = 'published' AND format <> 'yara' ORDER BY seq", (org_id,)).fetchall()  # fmt: skip
    return [{"key": f"library:{r['id']}", "format": r["format"], "body": r["body"], "version": r["version"], "origin": "library", "file": r["name"]} for r in rows]  # fmt: skip
