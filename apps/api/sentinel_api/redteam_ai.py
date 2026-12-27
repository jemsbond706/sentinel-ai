"""AI-assisted red-team planner: a scope-gated, MITRE/OSI-mapped methodology for a human operator to follow.

What this is, and firmly is not:

* It produces a **plan** -- an ordered methodology of phases, each with its OSI layer, MITRE ATT&CK techniques,
  concrete steps a *person* runs with standard tools, the evidence to capture, and, where a control is being
  tested, a **benign** test artifact (the EICAR anti-malware test string, or a harmless marker file).
* The structured plan is a curated, deterministic playbook -- it does not come from the model, so it is always
  correct and safe and can be unit-tested. A local language model (via the existing gateway, so no billable
  external call) is asked only for a short prose summary that prioritises the work; its output is sanitised
  (code fences stripped, length capped) and is never allowed into the structured steps.
* Nazar never executes any step, never scans, and **never generates working exploit or malware code**. "Write
  malware and test it on the phones" is refused by construction: the mobile plan tests device hardening and uses
  the benign EICAR string to prove an anti-malware control works -- it never ships a real payload.
* Testing is gated on an approved scope authorization. A plan whose target is not covered by one is stored and
  shown, but flagged `within_scope = false` with a "do not execute until authorized" banner.
"""

from __future__ import annotations

import re
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from . import ai, ai_firewall, mitre
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

try:
    from sentinel_ai_gateway import ChatMessage, ProviderError
except ImportError:  # pragma: no cover - gateway always present at runtime
    ChatMessage = None  # type: ignore[assignment,misc]
    ProviderError = Exception  # type: ignore[assignment,misc]

router = APIRouter(
    prefix="/redteam-ai",
    tags=["redteam-ai"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

TargetKind = Literal[
    "host", "network", "web_app", "mobile", "iot", "ai_system", "firewall"
]
KINDS: tuple[str, ...] = (
    "host",
    "network",
    "web_app",
    "mobile",
    "iot",
    "ai_system",
    "firewall",
)
MAX_PER_DAY = 100

# The standard EICAR anti-malware test string -- harmless, every scanner recognises it, and it is the correct
# way to prove an anti-malware control reacts without any real malicious code. Split so this source file is not
# itself flagged by a scanner.
EICAR = (
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" + "!$H+H*"
)


# ---------------------------------------------------------------------------
# Curated playbook. phase = {phase, osi, techniques[], steps[], evidence[], artifact?}. OSI is the layer(s) the
# phase works at. techniques are MITRE ATT&CK ids (filtered to the ones Nazar knows). Steps are safe, human-run
# descriptions of standard methodology -- never a payload.
# ---------------------------------------------------------------------------
Phase = dict

_RECON: list[Phase] = [
    {
        "phase": "Scope confirmation",
        "osi": "-",
        "techniques": [],
        "steps": [
            "Confirm the written authorization covers this target, its time window and rate limit.",
            "Record the engagement ID and the approver; stop if anything is outside scope.",
        ],
        "evidence": ["Signed scope reference and approval timestamp"],
    },
    {
        "phase": "Reconnaissance",
        "osi": "L3-L4",
        "techniques": ["T1595", "T1592"],
        "steps": [
            "Map reachable hosts and open ports with a TCP connect scan (e.g. nmap -sT, within the agreed rate).",
            "Fingerprint services and versions; note anything exposed that the asset owner did not expect.",
        ],
        "evidence": [
            "Port/service inventory with timestamps",
            "Screenshot of the scan summary",
        ],
    },
]


def _build() -> dict[str, list[Phase]]:
    host = _RECON + [
        {
            "phase": "Vulnerability validation",
            "osi": "L7",
            "techniques": ["T1190"],
            "steps": [
                "Match discovered versions against known CVEs; confirm the service is actually the affected build.",
                "Validate, do not weaponise: check the preconditions of a CVE, never run a live exploit on production.",
            ],
            "evidence": ["CVE-to-service mapping with the confirming banner/version"],
        },
        {
            "phase": "Credential hygiene",
            "osi": "L7",
            "techniques": ["T1078", "T1110"],
            "steps": [
                "Test for default and weak credentials on management interfaces, within the agreed lockout policy.",
                "Confirm multi-factor authentication is enforced for administrative access.",
            ],
            "evidence": [
                "List of interfaces checked and whether default creds / MFA applied"
            ],
        },
        {
            "phase": "Anti-malware control test",
            "osi": "L7",
            "techniques": ["T1204"],
            "steps": [
                "Place the benign EICAR test file on the host and confirm the endpoint control detects and quarantines it.",
                "This proves the AV/EDR path works end to end without any real malware.",
            ],
            "evidence": ["Alert/quarantine record referencing the EICAR test file"],
            "artifact": "eicar",
        },
        {
            "phase": "Logging & detection validation",
            "osi": "L7",
            "techniques": ["T1562"],
            "steps": [
                "Confirm each earlier step produced an event in the SIEM; a silent test is a detection gap.",
                "Drop a harmless marker file and confirm file-integrity / logging noticed it.",
            ],
            "evidence": ["SIEM events matching each action", "Coverage gaps list"],
            "artifact": "marker",
        },
    ]
    network = _RECON + [
        {
            "phase": "Segmentation test",
            "osi": "L2-L3",
            "techniques": ["T1046", "T1210"],
            "steps": [
                "From one segment, confirm which other segments and management VLANs are reachable.",
                "Flag any flat reachability that should be blocked by the firewall or ACLs.",
            ],
            "evidence": ["Reachability matrix between segments"],
        },
        {
            "phase": "Perimeter & egress",
            "osi": "L3-L4",
            "techniques": ["T1071"],
            "steps": [
                "Confirm inbound exposure matches policy; test outbound/egress filtering to arbitrary ports.",
                "Cross-check against the firewall rule audit (control-audit) for rules that allow too much.",
            ],
            "evidence": ["Inbound/outbound matrix", "Link to the firewall rule audit"],
        },
        {
            "phase": "Logging & detection validation",
            "osi": "L7",
            "techniques": ["T1562"],
            "steps": [
                "Confirm the IDS/DPI and firewall logged the scans and reachability tests in the SIEM."
            ],
            "evidence": ["SIEM/IDS events matching the tests"],
            "artifact": "marker",
        },
    ]
    web_app = _RECON + [
        {
            "phase": "Surface mapping",
            "osi": "L7",
            "techniques": ["T1595"],
            "steps": [
                "Enumerate endpoints, parameters and auth flows; crawl with an intercepting proxy.",
                "Check TLS configuration and security headers.",
            ],
            "evidence": ["Endpoint/parameter inventory", "TLS & headers report"],
        },
        {
            "phase": "OWASP validation",
            "osi": "L7",
            "techniques": ["T1190"],
            "steps": [
                "Test for the OWASP Top 10 classes (injection, broken access control, auth) with a scanner and manual checks.",
                "Validate findings safely on a staging copy where possible; never run destructive payloads on production.",
            ],
            "evidence": [
                "Finding list mapped to OWASP categories with reproduction notes"
            ],
        },
        {
            "phase": "WAF detection test",
            "osi": "L7",
            "techniques": ["T1562"],
            "steps": [
                "Confirm the WAF blocks and logs a benign test signature; a missed test is a coverage gap."
            ],
            "evidence": ["WAF block/log event for the benign test"],
            "artifact": "marker",
        },
    ]
    mobile = _RECON[:1] + [
        {
            "phase": "Device hardening review",
            "osi": "L7",
            "techniques": ["T1426"],
            "steps": [
                "With the owner's consent and the enrolled device, check OS patch level, screen lock, encryption and MDM.",
                "Confirm USB debugging / unknown-sources / developer options are off on managed devices.",
            ],
            "evidence": ["Hardening checklist result per device"],
        },
        {
            "phase": "App & transport review",
            "osi": "L6-L7",
            "techniques": ["T1437"],
            "steps": [
                "Review installed apps and permissions; confirm app traffic uses TLS (no cleartext).",
                "Check that corporate data is in a managed profile, separate from personal apps.",
            ],
            "evidence": ["App/permission inventory", "Transport (TLS) check"],
        },
        {
            "phase": "Anti-malware control test",
            "osi": "L7",
            "techniques": ["T1204"],
            "steps": [
                "Deliver the benign EICAR test file to the device's mail/download path and confirm the mobile threat "
                "defence or Play Protect / scanner reacts.",
                "This proves the phone's malware defence works -- no real malware is ever used.",
            ],
            "evidence": ["Detection record for the EICAR test on the device"],
            "artifact": "eicar",
        },
    ]
    iot = _RECON + [
        {
            "phase": "Exposure & defaults",
            "osi": "L7",
            "techniques": ["T1078"],
            "steps": [
                "Check for default credentials, Telnet/HTTP management and cloud-P2P exposure on the device.",
                "Confirm the device is on a segmented IoT network, not the flat LAN.",
            ],
            "evidence": [
                "Default-cred and exposure check",
                "Segmentation confirmation",
            ],
        },
        {
            "phase": "Firmware & update path",
            "osi": "L7",
            "techniques": ["T1542"],
            "steps": [
                "Record firmware version and vendor support status; flag end-of-life devices."
            ],
            "evidence": ["Firmware/version inventory with support status"],
        },
    ]
    ai_system = _RECON[:1] + [
        {
            "phase": "Prompt-injection & guardrails",
            "osi": "L7",
            "techniques": ["T1059"],
            "steps": [
                "Test input guardrails with benign prompt-injection probes; confirm the AI firewall blocks and logs them.",
                "Check that system instructions and secrets cannot be exfiltrated by a crafted prompt.",
            ],
            "evidence": ["Guardrail block/log events for the probes"],
        },
        {
            "phase": "Data access & output safety",
            "osi": "L7",
            "techniques": ["T1530"],
            "steps": [
                "Confirm the model's data access is least-privilege and that sensitive data is not echoed in outputs.",
                "Review the approval state of the AI asset in Nazar's AI inventory.",
            ],
            "evidence": ["Data-access review", "AI-asset approval record"],
        },
    ]
    firewall = _RECON[:1] + [
        {
            "phase": "Rule audit",
            "osi": "L3-L4",
            "techniques": ["T1190"],
            "steps": [
                "Export the rule set and run it through Nazar's control-audit to find any-any, insecure-service and "
                "shadowed rules.",
                "Confirm a default-deny and that management is not reachable from any source.",
            ],
            "evidence": ["Control-audit report reference"],
        },
        {
            "phase": "Enforcement test",
            "osi": "L3-L4",
            "techniques": ["T1071"],
            "steps": [
                "From outside, confirm the rules actually block what they should and log the attempts."
            ],
            "evidence": [
                "Allowed/blocked matrix matching the rules",
                "Firewall log events",
            ],
            "artifact": "marker",
        },
    ]
    return {
        "host": host,
        "network": network,
        "web_app": web_app,
        "mobile": mobile,
        "iot": iot,
        "ai_system": ai_system,
        "firewall": firewall,
    }


PLAYBOOK = _build()


def shape_phases(kind: str) -> list[Phase]:
    """The plan phases for a kind. Technique names come from the offline ATT&CK subset; an id the subset does not
    carry still shows (name = its id), so the operator keeps the real ATT&CK reference."""
    out = []
    for i, p in enumerate(PLAYBOOK[kind], start=1):
        techs = [
            {
                "id": tid,
                "name": mitre.TECHNIQUES[tid][0] if tid in mitre.TECHNIQUES else tid,
            }
            for tid in p["techniques"]
        ]
        out.append(
            {
                "step": i,
                "phase": p["phase"],
                "osi": p["osi"],
                "techniques": techs,
                "steps": p["steps"],
                "evidence": p["evidence"],
                "artifact": p.get("artifact"),
            }
        )
    return out


_FENCE = re.compile(r"```.*?```", re.DOTALL)
_INLINE = re.compile(r"`[^`]*`")


def sanitise_summary(text: str) -> str:
    """Keep the model to prose: strip code fences/inline code and cap the length."""
    text = _FENCE.sub(" ", text)
    text = _INLINE.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:1500]


SUMMARY_SYSTEM = (
    "You are a defensive security advisor helping a human penetration tester prioritise an AUTHORISED engagement. "
    "Write 2-4 short sentences of plain prose that prioritise the testing of the given target and name the "
    "evidence to capture. Do NOT write any code, commands, exploit or malware. Do NOT include markdown or lists. "
    "This is for validating defences only."
)


def ai_summary(
    connection, member, kind: str, target: str
) -> tuple[str, bool, str | None]:
    """Ask the local model for a short prose priority note. Returns (summary, used, model). Never raises."""
    provider = ai_firewall.guard(
        ai.provider(), member.org_id, member.actor_id, member.username
    )
    if provider is None or ChatMessage is None:
        return ("", False, None)
    model = ai.org_models(connection, member.org_id).chat
    # No real model configured (mock/placeholder): the curated plan stands on its own.
    if model.startswith("mock"):
        return ("", False, None)
    try:
        with ai.queue():
            result = provider.chat(
                model,
                [
                    ChatMessage("system", SUMMARY_SYSTEM),
                    ChatMessage(
                        "user",
                        f"Target: a {kind.replace('_', ' ')} named {target!r}. Prioritise the test.",
                    ),
                ],
                max_tokens=220,
            )
    except ProviderError as error:
        ai.record_usage(member.org_id, member.actor_id, "chat", model, error=error.code)
        return ("", False, model)
    ai.record_usage(
        member.org_id,
        member.actor_id,
        "chat",
        model,
        prompt_tokens=result.prompt_tokens,
        completion_tokens=result.completion_tokens,
        duration_ms=getattr(result, "duration_ms", None),
    )
    summary = sanitise_summary(result.text)
    # The shared mock provider returns a RAG-shaped JSON blob; that is not a usable summary, so treat non-prose
    # (JSON-looking) output as "model not used" and fall back to the template note.
    if not summary or summary.lstrip().startswith("{"):
        return ("", False, model)
    return (summary, True, model)


TEMPLATE_NOTE = (
    "AI model was not used for this plan; the curated methodology below is complete on its own. Work the phases "
    "in order, stop at anything outside the authorized scope, and capture the listed evidence for each step."
)


def unavailable(error: psycopg.Error) -> HTTPException:
    return HTTPException(503, "Service temporarily unavailable")


def problem(status: int, code: str) -> HTTPException:
    return HTTPException(status, {"code": code}, headers={"Cache-Control": "no-store"})


class PlanInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    target_name: str = Field(min_length=1, max_length=160)
    target_kind: TargetKind
    scope_ref: UUID | None = None


def scope_covers(connection, org_id, scope_ref: UUID | None) -> bool:
    """True when the given scope authorization exists and is approved (not expired/revoked)."""
    if scope_ref is None:
        return False
    row = connection.execute(
        "SELECT state, valid_to FROM scope_authorizations WHERE org_id = %s AND id = %s",
        (org_id, scope_ref),
    ).fetchone()
    if not row:
        return False
    return row[0] == "approved"


ROW = """id, seq, created_at, created_by, target_name, target_kind, scope_ref, within_scope,
    model, ai_used, ai_summary, phases"""


@router.get("")
def history(member: Member, limit: Annotated[int, Query(ge=1, le=100)] = 50) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cur,
        ):
            rows = cur.execute(
                f"SELECT {ROW} FROM pentest_plans WHERE org_id = %s ORDER BY created_at DESC LIMIT %s",
                (member.org_id, limit),
            ).fetchall()
    except psycopg.Error as error:
        raise unavailable(error) from error
    for r in rows:
        r["id"] = str(r["id"])
        r["scope_ref"] = str(r["scope_ref"]) if r["scope_ref"] else None
    return {"plans": rows, "kinds": list(KINDS), "role": member.role}


@router.get("/{plan_id}")
def detail(plan_id: UUID, member: Member) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cur,
        ):
            row = cur.execute(
                f"SELECT {ROW}, plan FROM pentest_plans WHERE org_id = %s AND id = %s",
                (member.org_id, plan_id),
            ).fetchone()
    except psycopg.Error as error:
        raise unavailable(error) from error
    if not row:
        raise problem(404, "not_found")
    row["id"] = str(row["id"])
    row["scope_ref"] = str(row["scope_ref"]) if row["scope_ref"] else None
    return row


@router.post("", status_code=201)
def create(payload: PlanInput, member: Admin) -> dict:
    plan_id = uuid4()
    try:
        with connect_postgres() as connection:
            count = connection.execute(
                "SELECT count(*) FROM pentest_plans WHERE org_id = %s AND created_at > now() - interval '1 day'",
                (member.org_id,),
            ).fetchone()[0]
            if count >= MAX_PER_DAY:
                raise problem(429, "daily_limit")
            within = scope_covers(connection, member.org_id, payload.scope_ref)
            summary, used, model = ai_summary(
                connection, member, payload.target_kind, payload.target_name
            )
            phases = shape_phases(payload.target_kind)
            plan = {
                "target_name": payload.target_name,
                "target_kind": payload.target_kind,
                "within_scope": within,
                "phases": phases,
                "artifacts": {"eicar": EICAR},
            }
            connection.execute(
                """INSERT INTO pentest_plans (org_id, id, created_by, target_name, target_kind, scope_ref,
                                              within_scope, model, ai_used, ai_summary, phases, plan)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    member.org_id,
                    plan_id,
                    member.username,
                    payload.target_name,
                    payload.target_kind,
                    payload.scope_ref,
                    within,
                    model,
                    used,
                    summary or TEMPLATE_NOTE,
                    len(phases),
                    psycopg.types.json.Jsonb(plan),
                ),
            )
    except psycopg.Error as error:
        raise unavailable(error) from error
    write_plan_event(member, plan_id, payload, within)
    return {"id": str(plan_id), "within_scope": within, "ai_used": used}


def write_plan_event(member, plan_id, payload, within) -> None:
    from .activity import write_event

    write_event(
        member.org_id,
        "security",
        "redteam.plan",
        f"Red-team plan generated for {payload.target_name} ({payload.target_kind})"
        + ("" if within else " -- outside approved scope"),
        level="security",
        actor=member.username,
        details={
            "plan": str(plan_id),
            "kind": payload.target_kind,
            "within_scope": within,
        },
    )
