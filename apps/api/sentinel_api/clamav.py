"""Optional local ClamAV adapter (clamd INSTREAM).

Off unless `NAZAR_CLAMAV_ADDRESS` names a clamd the administrator runs: `host:port` or a Unix socket path. The bytes
go to that daemon only; nothing is sent elsewhere. An answer is reported exactly as clamd gave it. When the daemon is
not configured, cannot be reached or answers something unexpected, the status says so and no "clean" is invented.
"""

from __future__ import annotations

import os
import re
import socket
import struct
import time

CHUNK = 64 * 1024
TIMEOUT = 15.0
ANSWER = re.compile(rb"^stream: (?:(OK)|(.{1,200}) FOUND|(.{1,200}) ERROR)\s*$")


def address() -> str:
    return os.getenv("NAZAR_CLAMAV_ADDRESS", "").strip()


def _connect(where: str) -> socket.socket:
    if where.startswith("/"):
        if not hasattr(socket, "AF_UNIX"):
            raise OSError("unix sockets are not available here")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # type: ignore[attr-defined]
        sock.settimeout(TIMEOUT)
        sock.connect(where)
        return sock
    host, _, port = where.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError("NAZAR_CLAMAV_ADDRESS must be host:port or a socket path")
    return socket.create_connection((host.strip("[]"), int(port)), timeout=TIMEOUT)


def scan(data: bytes, connect=_connect) -> dict:
    """{"status": "not_configured" | "unavailable" | "clean" | "found" | "error", "signature", "engine": "clamav"}."""
    where = address()
    base = {"engine": "clamav", "signature": None, "seconds": None}
    if not where:
        return {**base, "status": "not_configured"}
    started = time.monotonic()
    try:
        with connect(where) as sock:
            sock.sendall(b"zINSTREAM\0")
            for at in range(0, len(data), CHUNK):
                part = data[at : at + CHUNK]
                sock.sendall(struct.pack("!I", len(part)) + part)
            sock.sendall(struct.pack("!I", 0))
            reply = b""
            while not reply.endswith(b"\0") and len(reply) < 4096:
                piece = sock.recv(4096)
                if not piece:
                    break
                reply += piece
    except (OSError, ValueError) as error:
        return {**base, "status": "unavailable", "detail": type(error).__name__}
    seconds = round(time.monotonic() - started, 3)
    m = ANSWER.match(reply.rstrip(b"\0"))
    if not m:
        return {
            **base,
            "status": "error",
            "detail": "unexpected answer",
            "seconds": seconds,
        }
    if m[1]:
        return {**base, "status": "clean", "seconds": seconds}
    if m[2]:
        return {
            **base,
            "status": "found",
            "signature": m[2].decode("utf-8", "replace"),
            "seconds": seconds,
        }
    return {
        **base,
        "status": "error",
        "detail": m[3].decode("utf-8", "replace")[:200],
        "seconds": seconds,
    }
