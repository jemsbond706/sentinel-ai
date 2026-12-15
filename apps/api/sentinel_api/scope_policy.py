"""Pure scope rules: which targets may be written into an authorization, and whether a target is
covered right now. No I/O, so every rule is unit-tested directly.

Only private, shared and documentation address space and reserved internal DNS suffixes are
accepted. Public addresses and public domains need proof of ownership (DNS TXT or HTTP token),
which is not implemented yet, so they are refused rather than trusted.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, time
from ipaddress import IPv4Network, IPv6Network, ip_network

ALLOWED_NETWORKS = [
    ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",  # shared address space (carrier-grade NAT)
        "192.0.2.0/24",  # documentation ranges (RFC 5737), used by the lab fixtures
        "198.51.100.0/24",
        "203.0.113.0/24",
        "fc00::/7",  # unique local IPv6
        "2001:db8::/32",  # IPv6 documentation
    )
]
MIN_PREFIX = {4: 16, 6: 64}
INTERNAL_SUFFIXES = (".internal", ".lan", ".local", ".home.arpa", ".test", ".example")
LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class TargetError(ValueError):
    """``code`` is stable and shown to users in their language."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


Network = IPv4Network | IPv6Network


@dataclass(frozen=True)
class Target:
    kind: str  # "network" or "hostname"
    value: str
    network: Network | None = None


def parse_target(text: str) -> Target:
    raw = text.strip().lower().rstrip(".")
    if not raw or len(raw) > 253 or any(c.isspace() for c in raw):
        raise TargetError("invalid")
    if any(c in raw for c in "/:") or raw.replace(".", "").isdigit():
        try:
            network = ip_network(raw, strict=False)
        except ValueError as error:
            raise TargetError("invalid") from error
        if network.version == 6 and network.network_address.ipv4_mapped is not None:
            raise TargetError("invalid")
        if not any(
            network.subnet_of(allowed)
            for allowed in ALLOWED_NETWORKS
            if allowed.version == network.version
        ):
            raise TargetError("public_address")
        if network.prefixlen < MIN_PREFIX[network.version]:
            raise TargetError("too_broad")
        return Target("network", str(network), network)
    labels = raw.split(".")
    if len(labels) < 2 or not all(LABEL.match(label) for label in labels):
        raise TargetError("invalid")
    if not raw.endswith(INTERNAL_SUFFIXES):
        raise TargetError("public_hostname")
    return Target("hostname", raw)


@dataclass
class Authorization:
    id: str
    state: str
    valid_from: datetime
    valid_to: datetime
    window_start: time | None = None
    window_end: time | None = None
    include: list[Target] = field(default_factory=list)
    exclude: list[Target] = field(default_factory=list)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    authorization_id: str | None = None


def covers(scope: Target, target: Target) -> bool:
    if scope.kind != target.kind:
        return False
    if scope.kind == "network":
        return (
            scope.network.version == target.network.version
            and target.network.subnet_of(scope.network)
        )
    return target.value == scope.value or target.value.endswith("." + scope.value)


def touches(excluded: Target, target: Target) -> bool:
    """An exclusion blocks the target if they overlap at all."""
    if excluded.kind != target.kind:
        return False
    if excluded.kind == "network":
        return (
            excluded.network.version == target.network.version
            and excluded.network.overlaps(target.network)
        )
    return covers(excluded, target) or covers(target, excluded)


def in_window(auth: Authorization, now: datetime) -> bool:
    if auth.window_start is None or auth.window_end is None:
        return True
    current = now.time().replace(tzinfo=None)
    if auth.window_start <= auth.window_end:
        return auth.window_start <= current < auth.window_end
    return current >= auth.window_start or current < auth.window_end


def decide(
    target_text: str, authorizations: list[Authorization], now: datetime
) -> Decision:
    try:
        target = parse_target(target_text)
    except TargetError as error:
        return Decision(False, error.code)
    matched = [a for a in authorizations if any(covers(s, target) for s in a.include)]
    if not matched:
        return Decision(False, "not_in_scope")
    reasons = []
    for auth in matched:
        if auth.state != "approved":
            reasons.append("revoked" if auth.state == "revoked" else "not_approved")
        elif now < auth.valid_from:
            reasons.append("not_yet_valid")
        elif now >= auth.valid_to:
            reasons.append("expired")
        elif not in_window(auth, now):
            reasons.append("outside_window")
        elif any(touches(e, target) for e in auth.exclude):
            reasons.append("excluded")
        else:
            return Decision(True, "authorized", auth.id)
    # Report the most specific blocker: exclusions win over timing, timing over approval.
    for reason in (
        "excluded",
        "outside_window",
        "expired",
        "not_yet_valid",
        "revoked",
        "not_approved",
    ):
        if reason in reasons:
            return Decision(False, reason)
    return Decision(False, "not_in_scope")
