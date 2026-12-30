"""Packages (Community, Starter, Business, Enterprise) and the offline licence that names one.

A licence is a small JSON manifest signed with Ed25519. Nazar checks it with public keys given in its own
configuration and never calls anywhere: no licence server, no telemetry, no billing, no prices. Without a licence, or
with one that cannot be trusted, the installation is Community and says why.

Nothing is enforced here yet. This module answers "which package is this, and what does it include"; switching modules
off by package is a separate, later decision of the owner (see docs/NAZAR_EDITIONS_AND_LICENSING.md).
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Depends

from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin

router = APIRouter(prefix="/license", tags=["license"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
CATALOG = Path(__file__).parent / "editions" / "editions.json"
FEATURES = ("core", "blue", "system", "red", "ai", "command_center", "grc", "mssp")
MAX_BYTES = 16_384
FALLBACK = "community"


def catalog(path: Path | None = None) -> dict:
    """The packages as configured. A file given by the installation replaces the built-in draft as a whole."""
    found = json.loads((path or Path(os.environ.get("NAZAR_EDITIONS_FILE") or CATALOG)).read_text(encoding="utf-8"))  # fmt: skip
    editions, limits = found["editions"], tuple(found["limits"])
    if FALLBACK not in editions:
        raise ValueError("editions: community is missing")
    for name, edition in editions.items():
        if unknown := set(edition["features"]) - set(FEATURES):
            raise ValueError(
                f"editions: {name} names unknown features {sorted(unknown)}"
            )
        if set(edition["limits"]) != set(limits):
            raise ValueError(
                f"editions: {name} must give exactly the limits {sorted(limits)}"
            )
        for key, value in edition["limits"].items():
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError(
                    f"editions: {name}.{key} must be a whole number or null"
                )
    return {"editions": editions, "limits": limits}


def canonical(body: dict) -> bytes:
    """The exact bytes that are signed: the manifest without its signature, keys sorted, no spaces."""
    return json.dumps({k: v for k, v in body.items() if k != "signature"}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()  # fmt: skip


def _keys(text: str) -> list[Ed25519PublicKey]:
    out = []
    for part in text.replace(",", " ").split():
        try:
            out.append(
                Ed25519PublicKey.from_public_bytes(
                    base64.b64decode(part, validate=True)
                )
            )
        except (ValueError, binascii.Error):
            continue  # a mistyped key trusts nothing; it does not stop the others
    return out


def _moment(value) -> datetime | None:
    try:
        found = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return found if found.tzinfo else None


def verify(raw: bytes | None, keys: str, at: datetime, packages: dict) -> dict:
    """What this installation is licensed as. Pure: bytes of the manifest, the trusted keys, the moment."""

    def answer(state: str, edition: str = FALLBACK, body: dict | None = None) -> dict:
        base = packages["editions"][edition]
        chosen = body or {}
        return {
            "state": state,
            "edition": edition,
            "features": sorted(set(base["features"]) | set(chosen.get("features") or [])) if state == "VALID" else sorted(packages["editions"][FALLBACK]["features"]),
            "limits": {**base["limits"], **(chosen.get("limits") or {})} if state == "VALID" else dict(packages["editions"][FALLBACK]["limits"]),
            "licence_id": chosen.get("licence_id") if state in ("VALID", "EXPIRED", "NOT_YET_VALID") else None,
            "customer": chosen.get("customer") if state in ("VALID", "EXPIRED", "NOT_YET_VALID") else None,
            "expires_at": chosen.get("expires_at") if state in ("VALID", "EXPIRED", "NOT_YET_VALID") else None,
        }  # fmt: skip

    if not raw:
        return answer("NO_LICENCE")
    trusted = _keys(keys or "")
    if not trusted:
        return answer("NO_TRUSTED_KEY")
    if len(raw) > MAX_BYTES:
        return answer("INVALID")
    try:
        body = json.loads(raw)
        signature = base64.b64decode(body["signature"], validate=True)
    except (ValueError, KeyError, TypeError, binascii.Error):
        return answer("INVALID")
    if not isinstance(body, dict):
        return answer("INVALID")
    message = canonical(body)
    for key in trusted:
        try:
            key.verify(signature, message)
            break
        except InvalidSignature:
            continue
    else:
        return answer("BAD_SIGNATURE")
    # Only now is anything inside the manifest believed.
    edition, limits, features = (
        body.get("edition"),
        body.get("limits") or {},
        body.get("features") or [],
    )
    start, end = _moment(body.get("not_before")), _moment(body.get("expires_at"))
    sound = (
        body.get("format") == 1 and edition in packages["editions"] and start and end and start < end
        and isinstance(body.get("licence_id"), str) and isinstance(body.get("customer"), str)
        and isinstance(features, list) and set(features) <= set(FEATURES)
        and isinstance(limits, dict) and set(limits) <= set(packages["limits"])
        and all(v is None or (type(v) is int and v >= 0) for v in limits.values())
    )  # fmt: skip
    if not sound:
        return answer("INVALID")
    if at < start:
        return answer("NOT_YET_VALID", body=body)
    if at >= end:
        return answer("EXPIRED", body=body)
    return answer("VALID", edition, body)


def current(at: datetime | None = None) -> dict:
    """The licence of this installation, read from its own disk every time it is asked."""
    path, raw = os.environ.get("NAZAR_LICENSE_FILE"), None
    if path:
        try:
            with open(path, "rb") as file:
                raw = file.read(MAX_BYTES + 1)
        except OSError:
            raw = None
    try:
        packages = catalog()
    except (OSError, ValueError, KeyError, TypeError):
        packages = catalog(
            CATALOG
        )  # a broken file of the installation never widens anything
    return verify(raw, os.environ.get("NAZAR_LICENSE_PUBLIC_KEYS", ""), at or datetime.now(UTC), packages)  # fmt: skip


@router.get("")
def show(member: Admin) -> dict:
    """The package this installation runs as. Enforcement is not built: `enforced` says so."""
    return {
        **current(),
        "enforced": False,
        "editions": sorted(catalog(CATALOG)["editions"]),
    }
