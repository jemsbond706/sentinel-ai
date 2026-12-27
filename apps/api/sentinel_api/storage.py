"""Connections. While the API answers a member's request, the database is told whose request it is: row security then
shows only that organization (roles.py). `tenant` is set once per request and filled in when the member is known."""

import os
from contextvars import ContextVar

import psycopg
from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry


EVERY = "*"
# A request that has not said whose it is. Row security then shows nothing (see TENANT in roles.py).
NOBODY = ""
# None outside a request: background work of this process, which serves all organizations.
tenant: ContextVar[dict | None] = ContextVar("tenant", default=None)


def narrow(org_id) -> None:
    """From here on this request sees one organization only."""
    if (holder := tenant.get()) is not None:
        holder["org"] = str(org_id)


def carried(work):
    """`work` for a thread pool: its threads must see the same single organization as the request that starts them."""
    holder = tenant.get()

    def run(*args, **kwargs):
        tenant.set(holder)
        return work(*args, **kwargs)

    return run


def connect_owner():
    """For migrations and the server's own commands. Running services do not have these credentials."""
    user = os.getenv("POSTGRES_OWNER_USER")
    if not user:
        return connect_postgres()
    return psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "postgres"),
        dbname=os.getenv("POSTGRES_DB", "sentinel"),
        user=user,
        password=os.getenv("POSTGRES_OWNER_PASSWORD"),
        connect_timeout=5,
        options="-c jit=off",
    )


def connect_postgres():
    """One organization in the request of its member, none before it is known who asks, all in background work."""
    holder = tenant.get()
    return _connect(EVERY if holder is None else holder.get("org", NOBODY))


def connect_everyone():
    """For the few questions that come before the organization is known (who is signing in, whose token is this) and for
    platform operators. tests/test_rc_security.py lists the modules that may call it."""
    return _connect(EVERY)


def _connect(org: str):
    return psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "postgres"),
        dbname=os.getenv("POSTGRES_DB", "sentinel"),
        user=os.getenv("POSTGRES_USER", "sentinel"),
        password=os.getenv("POSTGRES_PASSWORD"),
        connect_timeout=2,
        # Compiling a query costs more than running the short ones this API sends.
        options=f"-c statement_timeout=2000 -c jit=off -c nazar.org={org}",
    )


def connect_redis():
    return Redis.from_url(
        os.getenv("REDIS_URL", "redis://redis:6379/0"),
        socket_connect_timeout=1,
        socket_timeout=1,
        retry=Retry(NoBackoff(), 0),
        decode_responses=True,
    )
