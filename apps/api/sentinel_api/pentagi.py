"""Read-only status bridge to an operator-configured, isolated PentAGI instance.

The upstream agent does not implement Nazar's scope/approval gate. Never proxy
commands, task text, reports, target addresses or any write operation here.
"""

from __future__ import annotations

import asyncio
import json
import os
import ssl
from datetime import UTC, datetime
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends
from redis.exceptions import RedisError

from .auth import no_cache
from .inventory import Member
from .storage import connect_redis

router = APIRouter(
    prefix="/pentagi", tags=["pentagi"], dependencies=[Depends(no_cache)]
)
LIMIT = 25
MAX_BYTES = 256 * 1024
STATES = ("created", "running", "waiting", "finished", "failed")


def status(code: str, **fields: object) -> dict:
    return {"status": code, "flows": [], "total": None, **fields}


def timestamp(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("timestamp")
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("timezone")
    return dt.astimezone(UTC).isoformat()


def sanitized(raw: bytes) -> dict:
    body = json.loads(raw)
    if not isinstance(body, dict) or body.get("status") != "success":
        raise ValueError("envelope")
    data = body.get("data")
    if not isinstance(data, dict):
        raise ValueError("data")
    total, flows = data.get("total"), data.get("flows")
    if type(total) is not int or not 0 <= total <= 2**53 - 1:
        raise ValueError("total")
    if flows is None and total == 0:
        flows = []
    if not isinstance(flows, list) or len(flows) != min(LIMIT, total):
        raise ValueError("flows")
    clean = []
    seen = set()
    for flow in flows:
        if not isinstance(flow, dict):
            raise ValueError("flow")
        ident, state = flow.get("id"), flow.get("status")
        if (
            type(ident) is not int
            or not 1 <= ident <= 2**64 - 1
            or ident in seen
            or state not in STATES
        ):
            raise ValueError("flow metadata")
        seen.add(ident)
        clean.append(
            {
                "id": str(ident),
                "status": state,
                "created_at": timestamp(flow.get("created_at")),
                "updated_at": timestamp(flow.get("updated_at")),
            }
        )
    return status("connected", flows=clean, total=total)


def configuration() -> tuple[str, str, ssl.SSLContext]:
    origin = os.environ.get("PENTAGI_URL", "")
    token = os.environ.get("PENTAGI_TOKEN", "")
    ca = os.environ.get("PENTAGI_CA_FILE", "")
    u = urlsplit(origin)
    if (
        u.scheme != "https"
        or not u.hostname
        or u.username is not None
        or u.password is not None
        or u.path not in ("", "/")
        or u.query
        or u.fragment
        or not (1 <= (u.port if u.port is not None else 443) <= 65535)
        or any(c.isspace() or ord(c) < 32 or c in "\\" for c in origin)
        or not token
        or len(token) > 4096
        or any(not 33 <= ord(c) <= 126 for c in token)
    ):
        raise ValueError("configuration")
    context = ssl.create_default_context()
    if ca:
        context.load_verify_locations(cafile=ca)
    return origin.rstrip("/"), token, context


async def read_flows(
    origin: str,
    token: str,
    context: ssl.SSLContext,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict:
    try:
        async with asyncio.timeout(4):
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(3),
                verify=context,
                trust_env=False,
                follow_redirects=False,
                transport=transport,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                    "Accept-Encoding": "identity",
                },
            ) as client:
                async with client.stream(
                    "GET",
                    origin + "/api/v1/flows/",
                    params={"page": 1, "pageSize": LIMIT, "type": "init"},
                ) as response:
                    if response.status_code in (401, 403):
                        return status("auth_failed")
                    if response.status_code != 200:
                        return status("unavailable")
                    if (
                        response.headers.get("content-encoding", "identity").lower()
                        != "identity"
                    ):
                        return status("invalid_response")
                    raw = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=16384):
                        if len(raw) + len(chunk) > MAX_BYTES:
                            return status("invalid_response")
                        raw.extend(chunk)
                    return sanitized(raw)
    except (httpx.HTTPError, TimeoutError):
        return status("unavailable")
    except (ValueError, OverflowError, RecursionError):
        return status("invalid_response")


def allowed(org: UUID) -> bool:
    # Distributed throttle: no external call if the limiter is unavailable.
    with connect_redis() as redis:
        return bool(redis.set(f"nazar:pentagi:read:{org}", "1", nx=True, ex=3))


@router.get("")
async def overview(member: Member) -> dict:
    # One dedicated upstream account belongs to exactly one configured tenant.
    if os.environ.get("PENTAGI_ENABLED", "").lower() != "true":
        return status("not_configured")
    try:
        org = UUID(os.environ.get("PENTAGI_ORG_ID", ""))
    except ValueError:
        return status("not_configured")
    if member.org_id != org or member.units is not None:
        return status("not_configured")
    try:
        origin, token, context = configuration()
    except (ValueError, OSError):
        return status("configuration_error")
    try:
        if not await asyncio.to_thread(allowed, org):
            return status("rate_limited")
    except RedisError:
        return status("unavailable")
    return await read_flows(origin, token, context)
