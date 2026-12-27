"""Per-organization activity log: one JSON object per line in ``<ACTIVITY_LOG_DIR>/<org_id>.jsonl``.

Nobody can wipe the traces from the UI: "clear" and the size limit set the file aside as an archive
(``<org_id>.<time>.archive.jsonl``) and the next event starts a new one. The oldest archives go only when there are
more than ``ACTIVITY_LOG_ARCHIVES`` of them. Writes reopen the file each time, so a file that was set aside is never
written through a stale handle.

What is logged: who did what, to which object, and the outcome. What is never logged: passwords,
session tokens, document text, AI questions or answers, collector credentials. ``details`` accepts
only short scalar values, and keys that look sensitive are dropped.

The security audit tables in PostgreSQL (discovery, inventory, AI audit, log resets) are separate
and are not affected by deleting this file.
"""

import fcntl
import json
import logging
import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import UUID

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


def set_aside(path: Path) -> None:
    """The caller holds the lock of the file, so exactly one process does this."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
    os.replace(path, path.with_name(f"{path.stem}.{stamp}.archive.jsonl"))
    for old in archives(UUID(path.stem))[: -archives_kept()]:
        old.unlink(missing_ok=True)


def clean_details(details: dict | None) -> dict:
    clean: dict = {}
    for key, value in (details or {}).items():
        if not isinstance(key, str) or SENSITIVE.search(key) or len(clean) >= 16:
            continue
        if isinstance(value, bool | int | float) or value is None:
            clean[key[:40]] = value
        else:
            clean[key[:40]] = str(value)[:200]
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
        "message": message[:500],
        "details": clean_details(details),
    }
    line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
    if len(line.encode()) > MAX_LINE:
        entry["details"] = {}
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
    try:
        path = log_path(org_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                # Another process may have set this very file aside while we waited: then it only takes one line more.
                current = os.fstat(handle.fileno()).st_ino == os.stat(path).st_ino
                if handle.tell() > max_bytes() and current:
                    set_aside(path)
                    fresh = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
                    with os.fdopen(fresh, "a", encoding="utf-8") as rotated:
                        rotated.write(line + "\n")
                else:
                    handle.write(line + "\n")
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)
    except (OSError, ValueError) as error:
        logger.warning("Activity log write failed: %s", type(error).__name__)


# Whose record an entry is about, by the beginning of its action and otherwise by its category. The log is one file for
# the organization; a person reads the entries of the modules they may open.
OWNER_BY_ACTION = {
    "incident": "incidents", "evidence": "incidents", "lesson": "incidents", "shift": "incidents", "investigation": "incidents", "agent": "automation",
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
        with open(path, "rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            size = os.fstat(handle.fileno()).st_size
            set_aside(path)
            return size
    except FileNotFoundError:
        return 0
