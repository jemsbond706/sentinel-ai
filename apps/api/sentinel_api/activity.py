"""Per-organization activity log: one JSON object per line in ``<ACTIVITY_LOG_DIR>/<org_id>.jsonl``.

Nobody can wipe the traces from the UI: "clear" and the size limit set the file aside as an archive
(``<org_id>.<time>.archive.jsonl``) and the next event starts a new one. The oldest archives go only when there are
more than ``ACTIVITY_LOG_ARCHIVES`` of them. Writes reopen the file each time, so a file that was set aside is never
written through a stale handle.

What is logged: who did what, to which object, and the outcome. What is never logged: passwords,
session tokens, document text, AI questions or answers, collector credentials. ``details`` accepts
only short scalar values, and keys that look sensitive are dropped.

Every entry carries the hash of the one before it (``prev``) and its own (``hash``), across archives too. ``verify`` finds
an entry that was changed, removed or put in between; the position of the chain is noted in PostgreSQL once a minute
(``anchor``), so a cut-off end is found as well.

The security audit tables in PostgreSQL (discovery, inventory, AI audit, log resets) are separate
and are not affected by deleting this file.
"""

import fcntl
import hashlib
import json
import logging
import os
import re
import secrets
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import UUID

from . import dlp

logger = logging.getLogger(__name__)

Level = Literal["debug", "info", "warning", "error", "security"]
LEVELS: tuple[str, ...] = ("debug", "info", "warning", "error", "security")
CATEGORIES = (
    "auth",
    "inventory",
    "discovery",
    "monitoring",
    "collector",
    "ai",
    "knowledge",
    "scope",
    "incidents",
    "vulns",
    "syslog",
    "lab",
    "pentest",
    "automation",
    "security",
    "detections",
    "threat_intel",
    "system",
)
SENSITIVE = re.compile(
    r"pass|secret|token|key|credential|question|answer|text|body", re.I
)
MAX_LINE = 4096
# Never readable in the log, wherever a message or a detail got it from. Names, e-mail and IP addresses stay: they are
# what the log is for.
MASKED = dlp.SECRET_KINDS | {"card", "iban", "pinfl", "passport_uz"}
START = "0" * 64
TAIL_BLOCK = 64 * 1024


def log_dir() -> Path:
    return Path(os.getenv("ACTIVITY_LOG_DIR", "/var/log/sentinel"))


def max_bytes() -> int:
    try:
        megabytes = int(os.getenv("ACTIVITY_LOG_MAX_MB", "20"))
    except ValueError:
        megabytes = 20
    return min(max(megabytes, 1), 500) * 1024 * 1024


def archives_kept() -> int:
    try:
        return min(max(int(os.getenv("ACTIVITY_LOG_ARCHIVES", "50")), 2), 1000)
    except ValueError:
        return 50


def log_path(org_id: UUID) -> Path:
    # UUID() rejects anything that is not a UUID, so the name can never contain a path separator.
    return log_dir() / f"{UUID(str(org_id))}.jsonl"


def archives(org_id: UUID) -> list[Path]:
    """Oldest first, with the single copy that older versions kept."""
    path = log_path(org_id)
    before = path.with_suffix(".jsonl.1")
    return ([before] if before.exists() else []) + sorted(path.parent.glob(f"{path.stem}.*.archive.jsonl"))  # fmt: skip


@contextmanager
def locked(path: Path, create: bool = False):
    """The file that has this name now, locked. Another process may set it aside while we wait: then the new one."""
    while True:
        flags = os.O_WRONLY | os.O_APPEND | (os.O_CREAT if create else 0)
        with os.fdopen(os.open(path, flags, 0o640), "a", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                same = os.fstat(handle.fileno()).st_ino == os.stat(path).st_ino
            except FileNotFoundError:
                same = False
            if same or not (create or path.exists()):
                yield handle
                return


def set_aside(path: Path) -> None:
    """The caller holds the lock of the file, so exactly one process does this."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
    os.replace(path, path.with_name(f"{path.stem}.{stamp}.archive.jsonl"))
    for old in archives(UUID(path.stem))[: -archives_kept()]:
        old.unlink(missing_ok=True)


def masked(text: str) -> str:
    return dlp.redact(text[:4000], MASKED)[0]


def seal(entry: dict, prev: str) -> dict:
    """The entry with its place in the chain."""
    body = {k: v for k, v in entry.items() if k not in ("prev", "hash")}
    text = json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return {
        **body,
        "prev": prev,
        "hash": hashlib.sha256(f"{prev}\n{text}".encode()).hexdigest(),
    }


def _hash_of(line: str) -> str | None:
    try:
        value = json.loads(line).get("hash")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, str) else None


def head(org_id: UUID) -> str:
    """The hash of the newest entry, in the file or, right after it was set aside, in the newest archive."""
    for path in reversed([*archives(org_id), log_path(org_id)]):
        if lines := tail_lines(path, 1):
            return _hash_of(lines[-1]) or START
    return START


def verify(org_id: UUID, anchors: set[str] = frozenset()) -> dict:
    """Read the whole log once. `anchors`: positions noted in the database that must still be on the chain."""
    prev, first, checked, before, problem, missing = (
        None,
        None,
        0,
        0,
        None,
        set(anchors),
    )
    for path in [*archives(org_id), log_path(org_id)]:
        try:
            handle = open(path, encoding="utf-8", errors="replace")
        except FileNotFoundError:
            continue
        with handle:
            fcntl.flock(handle, fcntl.LOCK_SH)  # not in the middle of a line
            for number, line in enumerate(handle, 1):
                try:
                    entry = json.loads(line)
                    known = isinstance(entry, dict) and isinstance(entry.get("hash"), str)  # fmt: skip
                except ValueError:
                    entry, known = None, False
                if not known and prev is None:
                    before += 1  # written before entries were chained
                    continue
                sound = known and seal(entry, entry.get("prev", ""))["hash"] == entry["hash"]  # fmt: skip
                if not sound or (prev is not None and entry["prev"] != prev):
                    problem = problem or {"file": path.name, "line": number, "reason": "removed" if sound else "changed"}  # fmt: skip
                if known:
                    first = first or entry["prev"]
                    prev = entry["hash"]
                    missing.discard(prev)
                    checked += 1
    if missing and not problem:
        problem = {"file": None, "line": None, "reason": "cut_off"}
    return {"ok": problem is None, "entries": checked, "before_chain": before, "anchors": len(anchors), "from_the_beginning": first in (None, START), "problem": problem}  # fmt: skip


def anchor(connection) -> int:
    """Note where each chain stands, when it has moved. Called by the analyzer; returns how many had moved."""
    moved = 0
    for (org_id,) in connection.execute("SELECT id FROM organizations").fetchall():
        now = head(org_id)
        last = connection.execute("SELECT head FROM activity_anchors WHERE org_id = %s ORDER BY id DESC LIMIT 1", (org_id,)).fetchone()  # fmt: skip
        if now != START and (not last or last[0] != now):
            connection.execute("INSERT INTO activity_anchors (org_id, head) VALUES (%s, %s)", (org_id, now))  # fmt: skip
            moved += 1
    return moved


def clean_details(details: dict | None) -> dict:
    clean: dict = {}
    for key, value in (details or {}).items():
        if not isinstance(key, str) or SENSITIVE.search(key) or len(clean) >= 16:
            continue
        if isinstance(value, bool | int | float) or value is None:
            clean[key[:40]] = value
        else:
            clean[key[:40]] = masked(str(value))[:200]
    return clean


def write_event(
    org_id: UUID | None,
    category: str,
    action: str,
    message: str,
    *,
    level: Level = "info",
    actor: str | None = None,
    details: dict | None = None,
) -> None:
    """Append one entry. Never raises: logging must not break the request that triggered it."""
    if org_id is None:
        return
    entry = {
        "id": secrets.token_hex(8),
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
        "level": level if level in LEVELS else "info",
        "category": category if category in CATEGORIES else "system",
        "action": action[:60],
        "actor": (actor or "system")[:64],
        "message": masked(message)[:500],
        "details": clean_details(details),
    }
    if len(json.dumps(entry, ensure_ascii=False).encode()) > MAX_LINE:
        entry["details"] = {}

    def line() -> (
        str
    ):  # the caller holds the lock, so nobody else continues the chain now
        return json.dumps(seal(entry, head(org_id)), ensure_ascii=False, separators=(",", ":")) + "\n"  # fmt: skip

    try:
        path = log_path(org_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with locked(path, create=True) as handle:
            if handle.tell() > max_bytes():
                # Whoever comes next waits for the lock of the file that is set aside, then finds the new one.
                set_aside(path)
                fresh = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
                with os.fdopen(fresh, "a", encoding="utf-8") as rotated:
                    fcntl.flock(rotated, fcntl.LOCK_EX)
                    rotated.write(line())
            else:
                handle.write(line())
    except (OSError, ValueError) as error:
        logger.warning("Activity log write failed: %s", type(error).__name__)


# Whose record an entry is about, by the beginning of its action and otherwise by its category. The log is one file for
# the organization; a person reads the entries of the modules they may open.
OWNER_BY_ACTION = {
    "incident": "incidents", "evidence": "incidents", "lesson": "incidents", "shift": "incidents", "investigation": "incidents", "agent": "automation", "command": "agents", "grc": "agents",
    "detection": "siem", "malware": "siem", "automation": "automation",
    "vulnerability": "vulnerabilities", "pentest": "redteam", "authorization": "redteam", "scope": "redteam", "webscan": "redteam", "redteam": "redteam", "assessment": "redteam", "control": "redteam",
    "alert": "monitoring", "schedule": "monitoring", "cycle": "monitoring", "healing": "monitoring", "collector": "collectors", "policy": "collectors",
    "datacenter": "datacenter", "maintenance": "alerts", "assurance": "redteam", "exercise": "siem",
    "rule_center": "siem", "purple": "siem", "ioc": "siem",
    "connector": "datasources", "datasource": "datasources", "dashboard": "dashboards", "feature": "overview", "briefing": "reports",
    "ai_asset": "ai_defense", "ai_event": "ai_defense", "ai_firewall": "ai_defense", "ai_defense": "ai_defense", "models": "ai", "document": "knowledge", "reindex": "knowledge",
}  # fmt: skip
OWNER_BY_CATEGORY = {
    "incidents": "incidents", "vulns": "vulnerabilities", "pentest": "redteam", "scope": "redteam", "lab": "redteam", "monitoring": "monitoring",
    "collector": "collectors", "knowledge": "knowledge", "ai": "ai", "automation": "automation", "discovery": "assets", "inventory": "assets",
    "detections": "siem", "threat_intel": "siem",
}  # fmt: skip


def owner_of(entry: dict) -> str | None:
    """The module an entry belongs to, or None for what concerns everyone who may read the log."""
    start = str(entry.get("action", "")).split(".")[0]
    return OWNER_BY_ACTION.get(start) or OWNER_BY_CATEGORY.get(entry.get("category", ""))  # fmt: skip


def tail_lines(path: Path, limit: int) -> list[str]:
    """Return up to ``limit`` last lines without reading the whole file."""
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            position = handle.tell()
            data = b""
            while position > 0 and data.count(b"\n") <= limit:
                step = min(TAIL_BLOCK, position)
                position -= step
                handle.seek(position)
                data = handle.read(step) + data
    except FileNotFoundError:
        return []
    lines = data.decode("utf-8", errors="replace").splitlines()
    if position > 0:
        lines = lines[1:]  # the first line may be cut in the middle
    return lines[-limit:]


def read_events(
    org_id: UUID,
    *,
    limit: int = 200,
    levels: set[str] | None = None,
    category: str | None = None,
    query: str = "",
    can=None,
    archived: bool = False,
) -> list[dict]:
    """Newest first. `archived`: the entries set aside by a clear or by the size limit. Filters are applied to a window of recent lines (up to 5,000)."""
    window = 5000 if (levels or category or query or can) else limit
    needle = query.casefold()
    events: list[dict] = []
    lines: list = []
    for path in reversed(archives(org_id)) if archived else [log_path(org_id)]:
        lines = [*tail_lines(path, window - len(lines)), *lines]
        if len(lines) >= window:
            break
    for raw in reversed(lines):
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        if levels and entry.get("level") not in levels:
            continue
        if category and entry.get("category") != category:
            continue
        owner = owner_of(entry) if can else None
        if owner and not can(owner, "view"):
            continue
        if needle and needle not in json.dumps(entry, ensure_ascii=False).casefold():
            continue
        entry.pop("prev", None)
        entry.pop("hash", None)
        events.append(entry)
        if len(events) >= limit:
            break
    return events


def stats(org_id: UUID) -> dict:
    path = log_path(org_id)
    older = archives(org_id)
    sizes = [p.stat().st_size for p in [path, *older] if p.exists()]
    return {
        "exists": path.exists(),
        "file": path.name,
        "bytes": sum(sizes),
        "rotated": bool(older),
        "archives": len(older),
        "max_bytes": max_bytes(),
    }


def clear(org_id: UUID) -> int:
    """Start a new log. The entries are set aside, not deleted. Returns the number of bytes set aside."""
    path = log_path(org_id)
    try:
        with locked(path) as handle:
            size = os.fstat(handle.fileno()).st_size
            set_aside(path)
            return size
    except FileNotFoundError:
        return 0
