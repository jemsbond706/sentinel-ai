"""Untrusted document parser. Runs as a separate, resource-limited Python process.

Invoked as ``python -I knowledge_parse.py <media_type>`` with the file on stdin. It imports
nothing from Nazar, writes no files, opens no sockets, and prints one JSON object.
Limits are applied before any untrusted byte is read.
"""

import io
import json
import resource
import sys

MAX_PAGES = 1000
MAX_CHARS = 2_000_000
MEMORY_BYTES = 768 * 1024 * 1024
CPU_SECONDS = 25


def limit() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def fail(code: str) -> None:
    print(json.dumps({"error": code}))
    sys.exit(0)


def parse_text(data: bytes) -> dict:
    if b"\x00" in data:
        fail("binary_content")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        fail("not_utf8")
    return {"pages": [[None, text[:MAX_CHARS]]], "meta": {}}


def parse_pdf(data: bytes) -> dict:
    import logging

    from pypdf import PdfReader
    from pypdf.errors import PdfReadError

    logging.disable(logging.CRITICAL)
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            fail("encrypted")
        if len(reader.pages) > MAX_PAGES:
            fail("too_many_pages")
        pages, total = [], 0
        for number, page in enumerate(reader.pages, 1):
            text = page.extract_text() or ""
            total += len(text)
            if total > MAX_CHARS:
                fail("too_much_text")
            pages.append([number, text])
        info = reader.metadata or {}
        meta = {
            key: str(info.get(name))[:200]
            for key, name in (("title", "/Title"), ("author", "/Author"))
            if info.get(name)
        }
    except (PdfReadError, ValueError, KeyError, TypeError, OSError):
        fail("unreadable_pdf")
    return {"pages": pages, "meta": meta}


def main() -> None:
    limit()
    media_type = sys.argv[1] if len(sys.argv) > 1 else ""
    data = sys.stdin.buffer.read()
    try:
        if media_type == "text/plain":
            result = parse_text(data)
        elif media_type == "application/pdf":
            result = parse_pdf(data)
        else:
            fail("unsupported_type")
    except MemoryError:
        fail("resource_limit")
    except RecursionError:
        fail("unreadable_pdf")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
