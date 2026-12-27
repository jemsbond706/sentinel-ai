"""Threat intelligence for the web UI: feed status, what is known about an attacker address, manual lookups.

The API itself never calls outside services; it reads what the intel worker stored and queues lookups.
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from redis.exceptions import RedisError

from . import security_kb as kb
from . import threat_intel as intel
from .auth import BoundedBodyRoute, no_cache
from .inventory import Member
from .storage import connect_postgres, connect_redis

router = APIRouter(
    prefix="/intel",
    tags=["intel"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
WORKER_STALE_SECONDS = 120
LOOKUPS_PER_HOUR = 30
QUEUE = "nazar:intel:queue"


def asked_key(org_id) -> str:
    return f"nazar:intel:asked:{org_id}"


@router.get("/status")
def status(member: Member) -> dict:
    with connect_postgres() as connection:
        feeds = {
            feed: {"fetched_at": fetched, "entries": entries, "error": error}
            for feed, fetched, entries, error in connection.execute(
                "SELECT feed, fetched_at, entries, error FROM intel_feeds"
            ).fetchall()
        }
        worker = connection.execute(
            """SELECT providers, extract(epoch FROM now() - heartbeat_at)::int, nvd FROM intel_status WHERE id = 1"""
        ).fetchone()
        versions = dict(
            connection.execute("SELECT feed, version FROM kb_meta").fetchall()
        )
        cached = connection.execute(
            "SELECT count(*) FROM intel_ip WHERE fetched_at > now() - interval '24 hours'"
        ).fetchone()[0]
    providers = worker[0] if worker else []
    return {
        "worker": {"online": bool(worker and worker[1] <= WORKER_STALE_SECONDS)},
        "feeds": [
            {
                "feed": name,
                "label": spec["label"],
                "strong": spec["strong"],
                **feeds.get(name, {}),
            }
            for name, spec in intel.FEEDS.items()
        ]
        + [
            {
                "feed": "kev",
                "label": "CISA Known Exploited Vulnerabilities",
                "strong": False,
                **feeds.get("kev", {}),
            },
            {
                "feed": "epss",
                "label": "FIRST EPSS",
                "strong": False,
                **feeds.get("epss", {}),
            },
        ],
        "knowledge": [
            {
                "feed": name,
                "label": spec["label"],
                "hours": spec["hours"],
                "version": versions.get(name),
                **feeds.get(name, {}),
            }
            for name, spec in kb.FEEDS.items()
        ]
        + [
            {
                "feed": "nvd",
                "label": "NIST NVD (CVE details)",
                "enabled": bool(worker and worker[2]),
                "version": None,
                **feeds.get("nvd", {}),
            }
        ],
        "providers": [
            {
                "name": name,
                "label": intel.PROVIDER_LABELS[name],
                "env": env,
                "configured": name in providers,
                "daily_budget": intel.daily_budget(name),
                "keyless": name in intel.KEYLESS,
            }
            for name, (env, _fn, _daily, _pm) in intel.PROVIDERS.items()
        ],
        "cached_addresses": cached,
        "role": member.role,
    }


def seen_by(connection, org_id, ip: str) -> bool:
    try:
        with connect_redis() as client:
            if client.sismember(asked_key(org_id), ip):
                return True
    except RedisError:
        pass
    return bool(
        connection.execute(
            """SELECT 1 FROM security_events WHERE org_id = %s AND src_ip = %s::inet
               AND occurred_at > now() - interval '30 days' LIMIT 1""",
            (org_id, ip),
        ).fetchone()
    )


@router.get("/ip/{ip}")
def address(ip: str, member: Member) -> dict:
    """What is known about a public address. Service answers are shown only for addresses this
    organization saw or asked about; the downloaded blocklists are public and always shown."""
    target = intel.public_ip(ip)
    if not target:
        raise HTTPException(422, {"code": "not_public"})
    with connect_postgres() as connection:
        feeds = intel.feed_hits(connection, target)
        providers, fetched = {}, None
        if seen_by(connection, member.org_id, target) and (
            found := intel.stored(connection, target)
        ):
            providers = {k: v for k, v in found[0].items() if "error" not in v}
            fetched = found[1]
    return {
        "ip": target,
        "feeds": feeds,
        "providers": providers,
        "fetched_at": fetched,
        "verdict": intel.verdict(feeds, providers),
        "profile": intel.profile(providers),
    }


class Lookup(BaseModel):
    ip: str = Field(min_length=3, max_length=45)


@router.post("/lookup", status_code=202)
def lookup(body: Lookup, member: Member) -> dict:
    """Ask the intel worker to check one public address with the configured services."""
    target = intel.public_ip(body.ip)
    if not target:
        raise HTTPException(422, {"code": "not_public"})
    with connect_postgres() as connection:
        row = connection.execute(
            "SELECT providers FROM intel_status WHERE id = 1"
        ).fetchone()
    if not row or not row[0]:
        raise HTTPException(409, {"code": "no_providers"})
    try:
        with connect_redis() as client:
            budget = f"nazar:intel:org-lookups:{member.org_id}"
            if client.incr(budget) > LOOKUPS_PER_HOUR:
                raise HTTPException(429, {"code": "too_many"})
            client.expire(budget, 3600, nx=True)
            client.sadd(asked_key(member.org_id), target)
            client.expire(asked_key(member.org_id), 2 * 86400)
            client.lpush(QUEUE, target)
            client.ltrim(QUEUE, 0, 199)
    except RedisError as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    return {"queued": True, "ip": target}
