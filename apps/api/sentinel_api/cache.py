"""Answers that are expensive to compute, kept for a few seconds.

Many people look at the same screens at once. The first request computes, the others wait for it and share the result.
An answer is stored under the organization, the branches and (unless it does not depend on them) the exact rights of the
person who asked, so nobody can receive an answer made for wider access. A successful change through the API marks the
organization's answers as old, in Redis, so that every API process sees it; what workers and collectors write appears
after `SECONDS` at the latest. While Redis is away an answer is only trusted by the process that made it.

Values are shared between requests: read them, never change them.
"""

from __future__ import annotations

import os
import threading
import time
from uuid import uuid4

from redis import Redis, RedisError
from redis.backoff import NoBackoff
from redis.retry import Retry

SECONDS = float(os.getenv("NAZAR_CACHE_SECONDS", "20"))
MOST = 400

_lock = threading.Lock()
# key -> (good until, revision it was made for, value)
_kept: dict[tuple, tuple[float, str, object]] = {}
_busy: dict[tuple, threading.Lock] = {}
_revision: dict[str, str] = {}
_redis: Redis | None = None
_away_until = 0.0


def _shared(work):
    """`work(client)` on one kept connection, or None. After a failure Redis is left alone for a few seconds."""
    global _redis, _away_until
    if time.monotonic() < _away_until:
        return None
    try:
        if _redis is None:
            _redis = Redis.from_url(os.getenv("REDIS_URL", "redis://redis:6379/0"), socket_connect_timeout=0.5, socket_timeout=0.5, retry=Retry(NoBackoff(), 0), decode_responses=True)  # fmt: skip
        return work(_redis)
    except (RedisError, ValueError):
        _away_until = time.monotonic() + 5
        return None


def revision(org: str) -> str:
    """Changes whenever something in the organization changed, in this process or another."""
    return (
        f"{_revision.get(org, '')}/{_shared(lambda r: r.get(
                    f'nazar:changed:{org}'
                )) or ''}"
    )


def key_of(member, name: str, extra: tuple, shared: bool) -> tuple:
    units = None if member.units is None else tuple(sorted(map(str, member.units)))
    rights = None if shared else tuple(sorted((m, tuple(sorted(a))) for m, a in member.matrix.items() if a))  # fmt: skip
    return (str(member.org_id), units, rights, name, extra)


def cached(member, name: str, work, *extra, shared: bool = False):
    """`work()` or its recent result. `shared`: the answer is the same for every role of the same branches."""
    if SECONDS <= 0:
        return work()
    key = key_of(member, name, extra, shared)

    def found(now: str):
        hit = _kept.get(key)
        return hit if hit and hit[0] > time.monotonic() and hit[1] == now else None

    current = revision(key[0])
    with _lock:
        if hit := found(current):
            return hit[2]
        gate = _busy.setdefault(key, threading.Lock())
    with gate:
        started = revision(key[0])
        with _lock:
            if hit := found(started):
                return hit[2]
        try:
            value = work()
        finally:
            with _lock:
                _busy.pop(key, None)
        ended = revision(key[0])
        with _lock:
            # A change made while this was being computed may be missing from it: use it once, do not keep it.
            if ended == started:
                at = time.monotonic()
                if len(_kept) >= MOST:
                    for old in [k for k, v in _kept.items() if v[0] <= at]:
                        del _kept[old]
                    while len(_kept) >= MOST:
                        del _kept[next(iter(_kept))]
                _kept[key] = (at + SECONDS, started, value)
        return value


def forget(org_id) -> None:
    if SECONDS <= 0:
        return
    org, mark = str(org_id), uuid4().hex
    # The mark only has to outlive the answers made before it.
    _shared(lambda r: r.set(f"nazar:changed:{org}", mark, ex=int(SECONDS * 10) + 60))
    with _lock:
        _revision[org] = mark
        for key in [k for k in _kept if k[0] == org]:
            del _kept[key]


def changes(module: str, action: str) -> bool:
    """Whether a request with this permission may have changed something."""
    return action not in ("view", "search", "export") and (module, action) != ("ai", "execute")  # fmt: skip
