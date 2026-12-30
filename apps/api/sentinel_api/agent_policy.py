"""The rules no agent and no model can talk its way around: what may be proposed, who may approve, how a task moves.

Pure functions only: no database, no network, no model. Every answer is a code that a test can assert. The default is
refusal. Nothing in Nazar executes a plan yet (there is no change adapter), so an approved plan stays NOT_EXECUTED and
is shown as such.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from .agent_registry import POLICY_VERSION

MODES = ("observer", "advisor", "supervised")
PLAN_TTL = timedelta(hours=4)
# action -> (risk, needs a second approver besides the requester, kind of target)
ACTIONS: dict[str, tuple[str, bool, str]] = {
    "block_ip": ("medium", True, "ip"),
    "isolate_host": ("high", True, "name"),
    "disable_account": ("high", True, "name"),
    "quarantine_file": ("medium", True, "name"),
    "restart_service": ("high", True, "name"),
    "change_firewall_rule": ("critical", True, "name"),
    "notify_owner": ("low", True, "name"),
}
# Whatever a plan says, nothing here is carried out: there is no executor to hand it to.
EXECUTION = "NOT_EXECUTED"

# from -> states it may move to. Anything else is refused.
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "QUEUED": ("RUNNING", "CANCELED", "SKIPPED", "BLOCKED"),
    "RUNNING": ("SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELED", "RETRYING", "WAITING_INPUT", "WAITING_APPROVAL"),
    "RETRYING": ("RUNNING", "CANCELED", "FAILED"),
    "WAITING_INPUT": ("RUNNING", "CANCELED"),
    "WAITING_APPROVAL": ("RUNNING", "CANCELED"),
}  # fmt: skip
FINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELED", "SKIPPED", "BLOCKED")


ATTEMPTS = 2  # the first try and one more: a retry is bounded, never a loop
# What may pass by itself: a slow moment or a lost connection. A mistake in the agent's own code would only fail again.
PASSING = ("timeout", "OperationalError", "DeadlockDetected", "SerializationFailure", "AdminShutdown", "ConnectionTimeout", "PoolTimeout")  # fmt: skip
# Who runs first when a round cannot fit everyone: the agents that watch, then those that assess, then control
# assessment, and last the command agents, which read what the others have just said.
RANK = {"B": 0, "S": 0, "R": 1, "A": 1, "C": 2, "G": 3}


def retry(state: str, error: str | None, attempt: int) -> bool:
    """Whether a failed attempt is tried once more. Agents only read, so a second try repeats nothing."""
    return attempt < ATTEMPTS and state in ("FAILED", "TIMED_OUT") and error in PASSING


def queue(due: list[str], last: dict) -> list[str]:
    """The order of a round: by rank, then the agent that never ran, then the one that waited longest."""
    never = datetime.min.replace(tzinfo=UTC)
    return sorted(due, key=lambda key: (RANK[key[0]], last.get(key) or never, key))


def may_move(before: str, after: str) -> bool:
    return after in TRANSITIONS.get(before, ())


def digest(action: str, target: str, reason: str) -> str:
    """What an approval is bound to. A plan that differs in any of these is another plan."""
    return hashlib.sha256(json.dumps([POLICY_VERSION, action, target, reason], ensure_ascii=False).encode()).hexdigest()  # fmt: skip


def _protected(target: str) -> bool:
    """Addresses a block must never name: private, loopback, link-local, multicast and reserved ranges."""
    try:
        address = ip_address(target)
    except ValueError:
        return True
    return not address.is_global or address.is_multicast or address.is_reserved


def propose(action: str, target: str, control: dict) -> dict:
    """May this plan wait for a person at all? {"allowed", "code"}; the first refusal wins."""
    if action not in ACTIONS:
        return {"allowed": False, "code": "unknown_action"}
    if control.get("stopped"):
        return {"allowed": False, "code": "stopped"}
    if control.get("mode", "observer") == "observer":
        return {"allowed": False, "code": "observer_mode"}
    if not target or any(ord(ch) < 32 for ch in target):
        return {"allowed": False, "code": "bad_target"}
    if ACTIONS[action][2] == "ip" and _protected(target):
        return {"allowed": False, "code": "protected_target"}
    return {"allowed": True, "code": "needs_approval"}


def approve(
    plan: dict, actor_id, can_approve: bool, control: dict, at: datetime
) -> str | None:
    """None when this person may approve this plan now, otherwise the code of the refusal."""
    if plan["state"] != "WAITING_APPROVAL":
        return "already_decided"
    if not can_approve:
        return "permission_denied"
    if str(plan["requested_by"]) == str(actor_id):
        return "own_request"
    if control.get("stopped"):
        return "stopped"
    if at >= plan["expires_at"]:
        return "expired"
    if plan["digest"] != digest(plan["action"], plan["target"], plan["reason"]):
        return "digest_mismatch"
    return None


def reject(plan: dict, actor_id, can_approve: bool) -> str | None:
    """Saying no is allowed while stopped and after expiry; the requester still cannot decide their own."""
    if plan["state"] != "WAITING_APPROVAL":
        return "already_decided"
    if not can_approve:
        return "permission_denied"
    if str(plan["requested_by"]) == str(actor_id):
        return "own_request"
    return None


def may_run(agent: dict, enabled: bool, control: dict, can: callable) -> str | None:
    """None when the agent may run for this reader, otherwise why not."""
    if agent["implementation"] == "PLANNED":
        return "handler_not_built"
    if control.get("stopped"):
        return "stopped"
    if not enabled:
        return "disabled"
    if not all(can(scope["module"], scope["action"]) for scope in agent["scopes"]):
        return "no_access"
    return None


# ---------- audit chain ----------

GENESIS = "0" * 64


def link(
    previous: str, seq: int, at: str, actor: str, action: str, detail: dict
) -> str:
    body = json.dumps([previous, seq, at, actor, action, detail], ensure_ascii=False, sort_keys=True, default=str)  # fmt: skip
    return hashlib.sha256(body.encode()).hexdigest()


def verify(entries: list[dict], previous: str = GENESIS) -> dict:
    """Entries oldest first, after the one whose hash is `previous`. The first one that does not follow is named."""
    for n, entry in enumerate(entries):
        if n and entry["seq"] != entries[n - 1]["seq"] + 1:
            return {"ok": False, "checked": n, "broken_at": entry["seq"]}
        if entry["prev"] != previous or entry["hash"] != link(previous, entry["seq"], entry["at_text"], entry["actor"], entry["action"], entry["detail"]):  # fmt: skip
            return {"ok": False, "checked": n, "broken_at": entry["seq"]}
        previous = entry["hash"]
    return {"ok": True, "checked": len(entries), "broken_at": None}
