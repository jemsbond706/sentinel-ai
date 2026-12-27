"""A case in another tool's format, made for handing over by hand (`/investigations/{id}/exchange`).

Addresses, devices and people are replaced with stable names (host-1, address-1) before anything is written, so the file
says what happened and not where. Nazar sends it nowhere. The shapes follow the published schemas (OCSF 1.x Detection
Finding, DFIR-IRIS alert); they have not been loaded into a running IRIS: REAL SYSTEM VERIFICATION REQUIRED.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from ipaddress import ip_address
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Response

from . import case_report, investigate
from .auth import BoundedBodyRoute, no_cache
from .common import database, fail, log
from .inventory import Member

router = APIRouter(tags=["investigation"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
ADDRESS = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")  # fmt: skip
MAC = re.compile(r"(?<![\w:-])(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}(?![\w:-])")
MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
SEVERITY = {"information": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
IRIS = {"information": 2, "low": 4, "medium": 1, "high": 5, "critical": 6}


def real(text: str) -> bool:
    """A time such as 12:30:45 only looks like an address."""
    try:
        return bool(ip_address(text))
    except ValueError:
        return False


class Mask:
    def __init__(self, names: dict[str, str]):
        self.seen: dict[str, str] = {}
        self.names = sorted(((k, v) for k, v in names.items() if len(k) > 1), key=lambda x: -len(x[0]))  # fmt: skip

    def alias(self, kind: str, value: str) -> str:
        key = f"{kind}|{value.lower()}"
        if key not in self.seen:
            self.seen[key] = f"{kind}-{sum(k.startswith(kind + '|') for k in self.seen) + 1}"  # fmt: skip
        return self.seen[key]

    def __call__(self, text) -> str:
        text = str(text or "")
        for name, kind in self.names:
            text = re.sub(rf"(?<!\w){re.escape(name)}(?!\w)", lambda _, n=name, k=kind: self.alias(k, n), text, flags=re.I)  # fmt: skip
        text = MAIL.sub(lambda m: self.alias("person", m[0]), text)
        text = MAC.sub(lambda m: self.alias("address", m[0]), text)
        return ADDRESS.sub(lambda m: self.alias("address", m[0]) if real(m[0]) else m[0], text)  # fmt: skip


def names_of(c, org_id) -> dict[str, str]:
    """Everything that could say whose network this is."""
    out: dict = {}
    for kind, sql in (
        ("host", "SELECT name FROM assets WHERE org_id = %s"), ("host", "SELECT DISTINCT device AS name FROM alert_members WHERE org_id = %s AND device IS NOT NULL"),
        ("equipment", "SELECT name FROM dc_equipment WHERE org_id = %s"), ("site", "SELECT name FROM org_units WHERE org_id = %s"), ("room", "SELECT name FROM dc_rooms WHERE org_id = %s"),
        ("service", "SELECT name FROM twin_nodes WHERE org_id = %s"), ("person", "SELECT u.username AS name FROM memberships m JOIN local_accounts u ON u.id = m.account_id WHERE m.org_id = %s"),
        ("organization", "SELECT slug AS name FROM organizations WHERE id = %s"), ("organization", "SELECT display_name AS name FROM organizations WHERE id = %s AND display_name <> ''"),
    ):  # fmt: skip
        for r in c.execute(sql, (org_id,)):
            out.setdefault(r["name"], kind)
    return out


def write(case: dict, severity: str, mask: Mask, kind: str):
    f = case["findings"]
    say = lambda x: mask(case_report.W["say"][x["code"]][2].replace("{name}", str(x.get("name") or "—")).replace("{n}", str(x.get("n") or "")).replace("{metric}", str(x.get("metric") or "")))  # noqa: E731  # fmt: skip
    title, facts = mask(case["title"]), [say(x) for x in f["facts"]]
    first = min((x["at"] for x in f["timeline"]), default=str(f["at"]))
    acts = [case_report.W["act"][a][2] for a in f["actions"]]
    real = f.get("origin", "production") == "production"
    if not real:  # the receiver must see it without opening a field
        title = f"[SYNTHETIC TEST] {title}"
    if kind == "iris":
        return {
            "alert_title": title, "alert_description": "\n".join([*facts, "", "Probable causes (assumption):", *(f"{say(x)} ({x['confidence']}%)" for x in f["causes"])]), "alert_source": "NAZAR", "alert_source_ref": str(case["id"]),
            "alert_severity_id": IRIS[severity], "alert_status_id": 2, "alert_source_event_time": first, "alert_note": "\n".join(acts), "alert_tags": "nazar,anonymized" + ("" if real else ",synthetic-test"), "alert_customer_id": 1,
            "alert_assets": [{"asset_name": mask(a["name"]), "asset_description": "", "asset_type_id": 1} for a in f["assets"]], "alert_iocs": [],
        }  # fmt: skip
    ms = lambda v: int(datetime.fromisoformat(str(v)).timestamp() * 1000)  # noqa: E731
    return {
        "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "category_name": "Findings", "activity_id": 1, "type_uid": 200401, "severity_id": SEVERITY[severity], "time": ms(f["at"]), "message": title,
        "status_id": 2 if case["state"] == "open" else 4, "is_alert": True, "metadata": {"version": "1.4.0", "product": {"name": "NAZAR", "vendor_name": "NAZAR"}, "profiles": []},
        "finding_info": {"uid": str(case["id"]), "title": title, "desc": "\n".join(facts), "first_seen_time": ms(first), "types": sorted({x["source"] for x in f["timeline"]})},
        "resources": [{"name": mask(a["name"])} for a in f["assets"]], "remediation": {"desc": "\n".join(acts)}, "unmapped": {"anonymized": True, "engine": f["engine"], "confidence": f["confidence"], "fallback_reason": f["fallback_reason"], "data_origin": f.get("origin", "production")},
    }  # fmt: skip


@router.get("/investigations/{case_id}/exchange")
def export(case_id: UUID, member: Member, format: Literal["iris", "ocsf"] = "ocsf") -> Response:  # fmt: skip
    def work(c):
        case = investigate.readable(c, member, case_id)
        if not case["findings"]:
            raise fail(409, "not_automatic")
        g = c.execute("SELECT severity FROM alert_groups WHERE org_id = %s AND id = %s", (member.org_id, case["group_id"])).fetchone()  # fmt: skip
        return write(case, g["severity"] if g else "medium", Mask(names_of(c, member.org_id)), format)  # fmt: skip

    body = database(work)
    log(member, "incidents", "investigation.exported", format, format=format, level="security")  # fmt: skip
    return Response(json.dumps(body, ensure_ascii=False, indent=1), media_type="application/json", headers={"Content-Disposition": f'attachment; filename="nazar-{format}-{case_id}.json"', "Cache-Control": "no-store"})  # fmt: skip
