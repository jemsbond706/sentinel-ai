"""The rules of continuous control assessment and of the registry of attached SOCs. No I/O here.

A verdict is never a guess: PASS and FAIL need evidence that is still fresh, everything else is said as what it is
(UNKNOWN, STALE, NOT_ASSESSED, MANUAL_REVIEW_REQUIRED, ERROR). An accepted risk is a disposition of a finding and never
turns its FAIL into a PASS. Percentages are published only next to their counts, and "N/A" when there is nothing to
divide by. Nothing here is a certificate or a legal opinion.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta

VERDICTS = ("PASS", "FAIL", "PARTIAL", "UNKNOWN", "STALE", "NOT_ASSESSED", "NOT_APPLICABLE", "ERROR", "MANUAL_REVIEW_REQUIRED")  # fmt: skip
DECISIVE = ("PASS", "FAIL")
METHODS = ("AUTOMATED", "MANUAL", "HYBRID")
SEVERITIES = ("low", "medium", "high", "critical")
DISPOSITIONS = ("NONE", "ACCEPTED_UNTIL", "COMPENSATING_CONTROL", "CLOSED_VERIFIED")
FINDING_STATES = ("OPEN", "IN_PROGRESS", "READY_FOR_RETEST", "CLOSED_VERIFIED")
# What a person may set by hand. CLOSED_VERIFIED is reached only by a fresh PASS of the same control.
FINDING_MOVES = {"OPEN": ("IN_PROGRESS", "READY_FOR_RETEST"), "IN_PROGRESS": ("OPEN", "READY_FOR_RETEST"), "READY_FOR_RETEST": ("OPEN", "IN_PROGRESS")}  # fmt: skip
# Days to put a deviation right, by severity. A default the organization's own policy replaces later.
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}
EXCEPTION_MAX = timedelta(days=365)

UNIT_KINDS = ("soc", "site", "zone")
UNIT_STATES = ("onboarding", "active", "suspended", "offboarded")
UNIT_MOVES = {"onboarding": ("active", "offboarded"), "active": ("suspended", "offboarded"), "suspended": ("active", "offboarded"), "offboarded": ()}  # fmt: skip
PROFILE_STATES = ("draft", "reviewed", "approved", "active", "suspended", "retired")
PROFILE_MOVES = {"draft": ("reviewed", "retired"), "reviewed": ("approved", "draft", "retired"), "approved": ("active", "retired"), "active": ("suspended", "retired"), "suspended": ("active", "retired"), "retired": ()}  # fmt: skip
ASSIGNABLE = ("approved", "active")
DOMAINS = 26
CONTROL_ID = re.compile(r"^[A-Z0-9][A-Z0-9.-]{1,23}$")
UNIT_CODE = re.compile(r"^[A-Z0-9][A-Z0-9-]{1,31}$")
FORMAT = "nazar-grc-summary/1"
PACKAGE_FIELDS = {
    "format",
    "unit",
    "sequence",
    "produced_at",
    "profile",
    "counts",
    "results",
    "digest",
    "signature",
}
RESULT_FIELDS = {"control", "verdict", "checked_at", "expires_at"}


class Refused(ValueError):
    """`code` is what the caller is told; nothing else leaves."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# ---------- profiles ----------


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest(controls: list[dict]) -> str:
    return hashlib.sha256(canonical(controls).encode()).hexdigest()


def seal(key: bytes, value: str) -> str:
    """The approver's mark on one exact content: a profile changed afterwards no longer carries it."""
    return hmac.new(key, f"grc-profile|{value}".encode(), hashlib.sha256).hexdigest()


def sealed(
    key: bytes, controls: list[dict], stored_digest: str, stored_seal: str | None
) -> bool:
    return bool(stored_seal) and digest(controls) == stored_digest and hmac.compare_digest(seal(key, stored_digest), stored_seal)  # fmt: skip


def _words(value, most: int) -> dict:
    if not isinstance(value, dict) or set(value) != {"uz", "ru", "en"}:
        raise Refused("bad_title")
    if not all(
        isinstance(v, str) and 1 <= len(v.strip()) <= most for v in value.values()
    ):
        raise Refused("bad_title")
    return {k: value[k].strip() for k in ("uz", "ru", "en")}


def clean_controls(controls, checks: dict[str, dict]) -> list[dict]:
    """A profile's controls as they are stored. `checks`: key -> {"params": {name: (default, least, most)}, "levels"}.

    Only a check of the built-in list may be named and only its own numbers may be set, so a profile can never carry
    a command, a query or a script.
    """
    if not isinstance(controls, list) or not 1 <= len(controls) <= 400:
        raise Refused("bad_controls")
    out, seen = [], set()
    for control in controls:
        if not isinstance(control, dict) or set(control) - {"id", "domain", "title", "method", "check", "params", "freshness_hours", "severity", "weight", "level", "owner", "references"}:  # fmt: skip
            raise Refused("unknown_field")
        key = control.get("id")
        if not isinstance(key, str) or not CONTROL_ID.match(key) or key in seen:
            raise Refused("bad_control_id")
        seen.add(key)
        domain, method, check = (
            control.get("domain"),
            control.get("method"),
            control.get("check"),
        )
        if (
            not isinstance(domain, int)
            or isinstance(domain, bool)
            or not 1 <= domain <= DOMAINS
        ):
            raise Refused("bad_domain")
        if method not in METHODS:
            raise Refused("bad_method")
        level = control.get("level", "unit")
        if level not in ("root", "unit"):
            raise Refused("bad_level")
        params = control.get("params") or {}
        if not isinstance(params, dict):
            raise Refused("bad_params")
        if method == "MANUAL":
            if check is not None or params:
                raise Refused("manual_has_check")
        else:
            spec = checks.get(check) if isinstance(check, str) else None
            if spec is None:
                raise Refused("unknown_check")
            if level not in spec["levels"]:
                raise Refused("bad_level")
            if set(params) - set(spec["params"]):
                raise Refused("bad_params")
            for name, (default, least, most) in spec["params"].items():
                value = params.get(name, default)
                if (
                    not isinstance(value, int)
                    or isinstance(value, bool)
                    or not least <= value <= most
                ):
                    raise Refused("bad_params")
            params = {
                name: params.get(name, default)
                for name, (default, _, _) in spec["params"].items()
            }
        fresh, weight, severity = control.get("freshness_hours", 24), control.get("weight", 1), control.get("severity", "medium")  # fmt: skip
        if (
            not isinstance(fresh, int)
            or isinstance(fresh, bool)
            or not 1 <= fresh <= 8760
        ):
            raise Refused("bad_freshness")
        if (
            not isinstance(weight, int)
            or isinstance(weight, bool)
            or not 1 <= weight <= 10
        ):
            raise Refused("bad_weight")
        if severity not in SEVERITIES:
            raise Refused("bad_severity")
        owner, references = control.get("owner", ""), control.get("references", [])
        if not isinstance(owner, str) or len(owner) > 120:
            raise Refused("bad_owner")
        if not isinstance(references, list) or len(references) > 10 or not all(isinstance(r, str) and 1 <= len(r) <= 80 for r in references):  # fmt: skip
            raise Refused("bad_references")
        out.append({"id": key, "domain": domain, "title": _words(control.get("title"), 200), "method": method, "check": check if method != "MANUAL" else None,
                    "params": params, "freshness_hours": fresh, "severity": severity, "weight": weight, "level": level, "owner": owner.strip(), "references": references})  # fmt: skip
    return out


def diff(old: list[dict], new: list[dict]) -> dict:
    before, after = {c["id"]: c for c in old}, {c["id"]: c for c in new}
    return {
        "added": sorted(set(after) - set(before)),
        "removed": sorted(set(before) - set(after)),
        "changed": sorted(
            k
            for k in set(before) & set(after)
            if canonical(before[k]) != canonical(after[k])
        ),
    }


def may_move(moves: dict, before: str, after: str) -> bool:
    return after in moves.get(before, ())


# ---------- verdicts ----------


def result(verdict: str, reason: str, *, expected=None, observed=None, evidence=(), population: int | None = None, sample: int | None = None) -> dict:  # fmt: skip
    assert verdict in VERDICTS, verdict
    return {"verdict": verdict, "reason": reason, "expected": expected or {}, "observed": observed or {}, "evidence": list(evidence)[:12], "population": population, "sample": sample}  # fmt: skip


def current(found: dict | None, at: datetime) -> str:
    """What a stored result says now. A result past its time is STALE however good it was."""
    if found is None:
        return "NOT_ASSESSED"
    if found["verdict"] != "NOT_APPLICABLE" and found["expires_at"] <= at:
        return "STALE"
    return found["verdict"]


def manual_verdict(attestations: list[dict], at: datetime) -> dict:
    """A manual control stands on a person's statement that another person verified, and only while it is valid.

    `attestations`: newest first, each {id, state, valid_until, submitter, reviewer}. A document alone, or a statement
    nobody reviewed, never passes.
    """
    if not attestations:
        return result("MANUAL_REVIEW_REQUIRED", "no_attestation")
    newest = attestations[0]
    ref = [
        {
            "kind": "attestation",
            "id": str(newest["id"]),
            "label": newest.get("submitter") or "",
        }
    ]
    if newest["state"] == "submitted":
        return result("MANUAL_REVIEW_REQUIRED", "awaiting_review", evidence=ref)
    if newest["state"] == "rejected":
        return result("MANUAL_REVIEW_REQUIRED", "attestation_rejected", evidence=ref)
    if newest["valid_until"] <= at:
        return result("STALE", "attestation_expired", evidence=ref, observed={"valid_until": newest["valid_until"].isoformat()})  # fmt: skip
    return result("PASS", "attested", evidence=ref, observed={"valid_until": newest["valid_until"].isoformat(), "reviewer": newest.get("reviewer") or ""})  # fmt: skip


def ratio(part: int, whole: int) -> float | None:
    """A percentage with one decimal, or None ("N/A") when there is nothing to divide by."""
    return round(part * 100 / whole, 1) if whole > 0 else None


def score(verdicts) -> dict:
    """A = applicable instances (verified N/A excluded), F = fresh PASS or FAIL, U = everything else.

    coverage = F/A, pass among decisive = PASS/F, verified pass over the applicable scope = PASS/A. An accepted risk is
    not counted anywhere here: the control it belongs to is still a FAIL.
    """
    counts = dict.fromkeys(VERDICTS, 0)
    for verdict in verdicts:
        counts[verdict] += 1
    applicable = sum(counts.values()) - counts["NOT_APPLICABLE"]
    decisive = counts["PASS"] + counts["FAIL"]
    return {
        "counts": counts,
        "applicable": applicable,
        "decisive": decisive,
        "undecided": applicable - decisive,
        "coverage": ratio(decisive, applicable),
        "pass_of_decisive": ratio(counts["PASS"], decisive),
        "verified_pass": ratio(counts["PASS"], applicable),
    }


# ---------- findings and exceptions ----------


def finding_after(
    existing: dict | None, verdict: str, severity: str, at: datetime
) -> dict | None:
    """What one new result does to the control's single finding. None: nothing to write.

    A FAIL opens (or reopens) a deviation; UNKNOWN, STALE and ERROR open a request for evidence; only a fresh PASS
    closes (a "not applicable" decision does not), and a control that fails again after closing is counted as a recurrence.
    """
    kind = (
        "deviation"
        if verdict == "FAIL"
        else "evidence"
        if verdict in ("UNKNOWN", "STALE", "ERROR")
        else None
    )
    if verdict == "PASS":
        if existing and existing["state"] != "CLOSED_VERIFIED":
            return {"state": "CLOSED_VERIFIED", "kind": existing["kind"], "verdict": verdict, "severity": existing["severity"], "due_at": existing["due_at"],
                    "closed_at": at, "recurrence": existing["recurrence"], "disposition": "CLOSED_VERIFIED"}  # fmt: skip
        return None
    if kind is None:
        # PARTIAL, MANUAL_REVIEW_REQUIRED, NOT_ASSESSED: shown in the review queue, not ticketed. NOT_APPLICABLE is a
        # decision, not a verification: it closes nothing, and what was open stays open until a PASS.
        return None
    due = at + timedelta(days=SLA_DAYS[severity])
    if existing is None:
        return {"state": "OPEN", "kind": kind, "verdict": verdict, "severity": severity, "due_at": due, "closed_at": None, "recurrence": 0, "disposition": "NONE"}  # fmt: skip
    if existing["state"] == "CLOSED_VERIFIED":
        return {"state": "OPEN", "kind": kind, "verdict": verdict, "severity": severity, "due_at": due, "closed_at": None, "recurrence": existing["recurrence"] + 1, "disposition": "NONE"}  # fmt: skip
    if existing["verdict"] == verdict and existing["kind"] == kind:
        return None  # the same deficiency seen again: one ticket, not one per poll
    # Evidence was missing and now the deviation is proven (or the other way round): same ticket, deadline kept.
    return {"state": existing["state"], "kind": kind, "verdict": verdict, "severity": severity, "due_at": existing["due_at"] if kind == existing["kind"] else due,
            "closed_at": None, "recurrence": existing["recurrence"], "disposition": existing["disposition"] if kind == "deviation" else "NONE"}  # fmt: skip


def exception_request(finding: dict, expires_at: datetime, at: datetime) -> None:
    if finding["state"] == "CLOSED_VERIFIED":
        raise Refused("finding_closed")
    if finding["kind"] != "deviation":
        raise Refused(
            "nothing_to_accept"
        )  # missing evidence is asked for, not accepted
    if not at < expires_at <= at + EXCEPTION_MAX:
        raise Refused("bad_expiry")


def exception_decision(exception: dict, decider, at: datetime) -> None:
    if exception["state"] != "requested":
        raise Refused("already_decided")
    if exception["requested_by"] == decider:
        raise Refused("own_request")
    if exception["expires_at"] <= at:
        raise Refused("expired")


def disposition(exceptions: list[dict], at: datetime) -> str:
    """The standing of an open deviation, from its approved exceptions that are still valid."""
    valid = [e for e in exceptions if e["state"] == "approved" and e["expires_at"] > at]
    if not valid:
        return "NONE"
    return (
        "COMPENSATING_CONTROL"
        if any((e.get("compensating") or "").strip() for e in valid)
        else "ACCEPTED_UNTIL"
    )


# ---------- attached SOCs ----------


def link(newest: datetime | None, freshness_minutes: int, at: datetime) -> str:
    """Whether the unit's data still arrives. A unit that fell silent is STALE; it is never shown as healthy."""
    if newest is None:
        return "NOT_CONNECTED"
    return (
        "CONNECTED" if at - newest <= timedelta(minutes=freshness_minutes) else "STALE"
    )


def onboarding_gaps(unit: dict, profiles: int) -> list[str]:
    """What still stands between a registered unit and an active one."""
    gaps = []
    if not (unit.get("owner") or "").strip():
        gaps.append("owner_missing")
    if not (unit.get("authorization") or "").strip():
        gaps.append("authorization_missing")
    if not (unit.get("lead") or "").strip():
        gaps.append("lead_missing")
    if profiles == 0:
        gaps.append("no_profile_assigned")
    return gaps


# ---------- summaries that travel between separate deployments ----------


def package(
    unit_code: str,
    sequence: int,
    produced_at: datetime,
    profile: dict,
    rows: list[dict],
) -> dict:
    """What a SOC hands to the centre: verdicts and times only. No evidence, no names, no addresses, no configuration."""
    results = [{"control": r["control"], "verdict": r["verdict"], "checked_at": r["checked_at"], "expires_at": r["expires_at"]} for r in rows]  # fmt: skip
    return {
        "format": FORMAT,
        "unit": unit_code,
        "sequence": sequence,
        "produced_at": produced_at.isoformat(),
        "profile": {
            "key": profile["key"],
            "version": profile["version"],
            "digest": profile["digest"],
        },
        "counts": score(r["verdict"] for r in rows)["counts"],
        "results": results,
    }


def _signature(key: bytes, body: dict) -> tuple[str, str]:
    content = hashlib.sha256(canonical({k: v for k, v in body.items() if k not in ("digest", "signature")}).encode()).hexdigest()  # fmt: skip
    return content, hmac.new(
        key, f"{FORMAT}|{content}".encode(), hashlib.sha256
    ).hexdigest()


def sign(key: bytes, body: dict) -> dict:
    content, signature = _signature(key, body)
    return {**body, "digest": content, "signature": signature}


def accept(
    key: bytes, found, unit_code: str, last: tuple[int, str] | None, at: datetime
) -> str:
    """ "accepted" or "duplicate"; anything else is refused with a code. `last`: (sequence, digest) already held."""
    if not isinstance(found, dict) or found.get("format") != FORMAT:
        raise Refused("bad_format")
    # Anything beyond the agreed fields would be data crossing the boundary unseen.
    if (
        set(found) != PACKAGE_FIELDS
        or not isinstance(found["results"], list)
        or len(found["results"]) > 2000
    ):
        raise Refused("unknown_field")
    for row in found["results"]:
        if (
            not isinstance(row, dict)
            or set(row) != RESULT_FIELDS
            or row["verdict"] not in VERDICTS
        ):
            raise Refused("unknown_field")
        if not isinstance(row["control"], str) or not CONTROL_ID.match(row["control"]):
            raise Refused("unknown_field")
    profile = found["profile"]
    if not isinstance(profile, dict) or set(profile) != {"key", "version", "digest"}:
        raise Refused("unknown_field")
    if not isinstance(found["counts"], dict) or set(found["counts"]) != set(VERDICTS):
        raise Refused("unknown_field")
    content, signature = _signature(key, found)
    if not isinstance(found["signature"], str) or found["digest"] != content or not hmac.compare_digest(signature, found["signature"]):  # fmt: skip
        raise Refused("bad_signature")
    if found["unit"] != unit_code:
        raise Refused("wrong_scope")
    sequence = found["sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise Refused("bad_format")
    try:
        produced = datetime.fromisoformat(found["produced_at"])
    except (TypeError, ValueError) as error:
        raise Refused("bad_format") from error
    if produced.tzinfo is None or produced > at + timedelta(minutes=5):
        raise Refused("from_future")
    if last:
        if sequence == last[0] and content == last[1]:
            return "duplicate"
        if sequence <= last[0]:
            raise Refused("stale_sequence")
    return "accepted"
