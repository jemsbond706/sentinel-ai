"""Answers that are expensive to compute, kept for a few seconds.

Many people look at the same screens at once. The first request computes, the others wait for it and share the result.
An answer is stored under the organization, the branches and (unless it does not depend on them) the exact rights of the
person who asked, so nobody can receive an answer made for wider access. A successful change through the API drops the
organization's answers; what workers and collectors write appears after `SECONDS` at the latest.

Values are shared between requests: read them, never change them.
"""

from __future__ import annotations

import os
import threading
import time

SECONDS = float(os.getenv("NAZAR_CACHE_SECONDS", "20"))
MOST = 400

_lock = threading.Lock()
_kept: dict[tuple, tuple[float, object]] = {}
_busy: dict[tuple, threading.Lock] = {}
_revision: dict = {}


def key_of(member, name: str, extra: tuple, shared: bool) -> tuple:
    units = None if member.units is None else tuple(sorted(map(str, member.units)))
    rights = None if shared else tuple(sorted((m, tuple(sorted(a))) for m, a in member.matrix.items() if a))  # fmt: skip
    return (str(member.org_id), units, rights, name, extra)


def cached(member, name: str, work, *extra, shared: bool = False):
    """`work()` or its recent result. `shared`: the answer is the same for every role of the same branches."""
    if SECONDS <= 0:
        return work()
    key = key_of(member, name, extra, shared)
    with _lock:
        hit = _kept.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        gate = _busy.setdefault(key, threading.Lock())
    with gate:
        with _lock:
            hit = _kept.get(key)
            if hit and hit[0] > time.monotonic():
                return hit[1]
            started = _revision.get(key[0], 0)
        try:
            value = work()
        finally:
            with _lock:
                _busy.pop(key, None)
        with _lock:
            # A change made while this was being computed may be missing from it: use it once, do not keep it.
            if _revision.get(key[0], 0) == started:
                at = time.monotonic()
                if len(_kept) >= MOST:
                    for old in [k for k, v in _kept.items() if v[0] <= at]:
                        del _kept[old]
                    while len(_kept) >= MOST:
                        del _kept[next(iter(_kept))]
                _kept[key] = (at + SECONDS, value)
        return value


def forget(org_id) -> None:
    org = str(org_id)
    with _lock:
        _revision[org] = _revision.get(org, 0) + 1
        for key in [k for k in _kept if k[0] == org]:
            del _kept[key]


def changes(module: str, action: str) -> bool:
    """Whether a request with this permission may have changed something."""
    return action not in ("view", "search", "export") and (module, action) != ("ai", "execute")  # fmt: skip
