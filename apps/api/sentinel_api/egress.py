"""The only way out for a web check: a small HTTP proxy that connects to one approved origin and nothing else.

ZAP resolves names itself, so a check of the name before the scan proves nothing about the address ZAP reaches a minute
later (DNS rebinding). Here the addresses are fixed when the check starts. Every request of the scanner passes through
this proxy, which dials those addresses only, refuses every other host and port, and drops all open connections the
moment the authorization ends.
"""

from __future__ import annotations

import base64
import hmac
import secrets
import select
import socket
import threading
import time
from urllib.parse import urlsplit

HEAD_BYTES = 64 * 1024
CONNECT_SECONDS = 10
IDLE_SECONDS = 60
MAX_CONNECTIONS = 16


def origin_of(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    return (parts.hostname or "").rstrip("."), parts.port or (443 if parts.scheme == "https" else 80)  # fmt: skip


class Gate:
    """Use as a context manager. `address` is where it listens, `password` what the scanner has to show."""

    user = "nazar"

    def __init__(self, url: str, pinned: list[str], bind: str = "0.0.0.0"):  # noqa: S104 - the scanner's own network
        self.host, self.port = origin_of(url)
        self.secure = urlsplit(url).scheme == "https"
        self.pinned = list(pinned)
        self.password = secrets.token_urlsafe(24)
        self.allowed = self.refused = 0
        self._open: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._closed = False
        self._listener = socket.create_server((bind, 0), backlog=MAX_CONNECTIONS)
        self.address = self._listener.getsockname()

    def __enter__(self) -> Gate:
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """No new connection, and the open ones end in the middle of what they were doing."""
        with self._lock:
            self._closed = True
            doomed = [self._listener, *self._open]
            self._open.clear()
        for one in doomed:
            try:
                one.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            one.close()

    def _keep(self, one: socket.socket) -> bool:
        with self._lock:
            if self._closed or len(self._open) >= MAX_CONNECTIONS * 2:
                one.close()
                return False
            self._open.add(one)
            return True

    def _drop(self, one: socket.socket | None) -> None:
        if one is not None:
            with self._lock:
                self._open.discard(one)
            one.close()

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            client.settimeout(IDLE_SECONDS)
            if self._keep(client):
                threading.Thread(target=self._serve, args=(client,), daemon=True).start()  # fmt: skip

    def _serve(self, client: socket.socket) -> None:
        upstream = None
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                piece = client.recv(4096)
                if not piece:
                    return
                data += piece
                if len(data) > HEAD_BYTES:
                    return self._answer(client, 431, "Request Header Fields Too Large")
            head, rest = data.split(b"\r\n\r\n", 1)
            first, *lines = head.decode("latin-1").split("\r\n")
            headers = [tuple(x.strip() for x in line.partition(":")[::2]) for line in lines]  # fmt: skip
            if not self._known(headers):
                return self._answer(client, 407, "Proxy Authentication Required", 'Proxy-Authenticate: Basic realm="nazar"\r\n')  # fmt: skip
            try:
                method, target, _ = first.split(" ")
                tunnel = method == "CONNECT"
                parts = urlsplit("//" + target if tunnel else target)
                port = parts.port or (443 if tunnel else 80)
                same = (parts.hostname or "").lower().rstrip(".") == self.host.lower() and port == self.port  # fmt: skip
            except ValueError:
                return self._answer(client, 400, "Bad Request")
            if not same or tunnel != self.secure or not (tunnel or parts.scheme == "http"):  # fmt: skip
                self.refused += 1
                return self._answer(client, 403, "Outside the approved scope")
            upstream = self._dial()
            if upstream is None:
                return self._answer(client, 502, "Bad Gateway")
            self.allowed += 1
            if tunnel:
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
            else:
                # One request per connection: a second one on it could name another host, so nothing after its body passes.
                path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                dropped = {"proxy-authorization", "proxy-connection", "connection", "keep-alive", "host"}  # fmt: skip
                host = f"[{self.host}]" if ":" in self.host else self.host
                kept = [f"{k}: {v}" for k, v in headers if k.lower() not in dropped]
                length = next(
                    (v for k, v in headers if k.lower() == "content-length"), "0"
                )
                if any(k.lower() == "transfer-encoding" for k, _ in headers) or not length.isdigit():  # fmt: skip
                    return self._answer(client, 400, "Bad Request")
                rest = rest[: int(length)]
                more = int(length) - len(rest)
                shown = host if self.port == 80 else f"{host}:{self.port}"
                upstream.sendall("\r\n".join([f"{method} {path} HTTP/1.1", f"Host: {shown}", *kept, "Connection: close", "", ""]).encode("latin-1") + rest)  # fmt: skip
            self._pipe(client, upstream, None if tunnel else more)
        except OSError:
            pass
        finally:
            self._drop(upstream)
            self._drop(client)

    def _known(self, headers: list[tuple[str, str]]) -> bool:
        expected = "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode()  # fmt: skip
        given = next((v for k, v in headers if k.lower() == "proxy-authorization"), "")
        return hmac.compare_digest(given.encode("latin-1"), expected.encode())

    def _dial(self) -> socket.socket | None:
        for address in self.pinned:
            try:
                upstream = socket.create_connection((address, self.port), CONNECT_SECONDS)  # fmt: skip
            except OSError:
                continue
            upstream.settimeout(IDLE_SECONDS)
            return upstream if self._keep(upstream) else None
        return None

    @staticmethod
    def _answer(client: socket.socket, status: int, reason: str, extra: str = "") -> None:  # fmt: skip
        client.sendall(f"HTTP/1.1 {status} {reason}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n".encode())  # fmt: skip

    @staticmethod
    def _pipe(client: socket.socket, upstream: socket.socket, more: int | None) -> None:
        """`more`: how many bytes of the body the scanner still owes. None: a tunnel, anything goes."""
        last = time.monotonic()
        while time.monotonic() - last < IDLE_SECONDS:
            ready, _, _ = select.select([client, upstream] if more != 0 else [upstream], [], [], 1)  # fmt: skip
            for one in ready:
                data = one.recv(65536 if more is None or one is upstream else min(more, 65536))  # fmt: skip
                if not data:
                    return
                (upstream if one is client else client).sendall(data)
                if one is client and more is not None:
                    more -= len(data)
                last = time.monotonic()
