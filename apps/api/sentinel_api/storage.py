"""Connections. While the API answers a member's request, the database is told whose request it is: row security then
shows only that organization (roles.py). `tenant` is set once per request and filled in when the member is known."""

import os
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock

import psycopg
from psycopg.rows import tuple_row
from psycopg_pool import ConnectionPool, PoolTimeout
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


# Opening a connection costs more than most queries of this API. The API service keeps some open (POSTGRES_POOL); every
# other service, and any request that finds none free, opens its own as before.
POOL_WAIT = 0.25
_pools: dict[tuple, ConnectionPool] = {}
_pools_lock = Lock()


def _clean(connection) -> None:
    """Nothing of one request may be left for the next: not its organization, a setting, a lock or a row format."""
    connection.row_factory = tuple_row
    connection.autocommit = True
    connection.execute("RESET ALL")  # back to the options below, so to no organization
    connection.execute("SELECT pg_advisory_unlock_all()")
    connection.autocommit = False


def _pool() -> ConnectionPool | None:
    size = os.getenv("POSTGRES_POOL", "0")
    if not size.isdigit() or size == "0":
        return None
    key = tuple(os.getenv(k) for k in ("POSTGRES_HOST", "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD"))  # fmt: skip
    with _pools_lock:
        if key not in _pools:
            _pools[key] = ConnectionPool(kwargs=_parameters(NOBODY), min_size=0, max_size=min(int(size), 80), max_idle=300, max_lifetime=1800, reconnect_timeout=5, reset=_clean, open=True)  # fmt: skip
        return _pools[key]


@contextmanager
def _leased(pool: ConnectionPool, org: str):
    connection = None
    for _ in range(
        pool.max_size
    ):  # after a restart of the database every kept connection is dead
        try:
            connection = pool.getconn(POOL_WAIT)
        except PoolTimeout:
            break
        try:
            connection.autocommit = (
                True  # so that a rollback cannot bring back another organization
            )
            connection.execute("SELECT set_config('nazar.org', %s, false)", (org,))
            connection.autocommit = False
            break
        except psycopg.OperationalError:
            pool.putconn(connection)  # broken: the pool throws it away
            connection = None
    if connection is None:
        with psycopg.connect(**_parameters(org)) as own:
            yield own
        return
    try:
        yield connection
        connection.commit()
    except BaseException:
        if not connection.closed:
            connection.rollback()
        raise
    finally:
        pool.putconn(connection)


def _connect(org: str):
    if pool := _pool():
        return _leased(pool, org)
    return psycopg.connect(**_parameters(org))


def _parameters(org: str) -> dict:
    return dict(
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
