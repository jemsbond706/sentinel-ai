"""Deeper static reading for File Intelligence: scripts, libraries, obfuscation, encryption and nested archives.

Every reader here looks at bytes only. Nothing is executed, imported, rendered or decompressed beyond a fixed budget,
and each reader stops at its own size, count, depth and time limit, so a hostile file costs a bounded amount of work.
Results are indicators ("the file contains this"), never statements about what happened on a host.
"""

from __future__ import annotations

import io
import re
import time
import zipfile
import zlib

# ---------- limits ----------

TEXT_LIMIT = 2 * 1024 * 1024  # characters of a script that are read
ARCHIVE_DEPTH = 2  # an archive inside an archive inside the upload, no deeper
ARCHIVE_ENTRIES = 500  # entries listed per archive
ARCHIVE_TOTAL = 2000  # entries listed in the whole tree
ARCHIVE_CHILDREN = 20  # inner archives opened per archive
INNER_LIMIT = 4 * 1024 * 1024  # an inner archive larger than this is listed, not opened
BOMB_RATIO = (
    100  # declared size / compressed size above this is reported and not opened
)
GZIP_PEEK = (
    256 * 1024
)  # bytes of a gzip stream that are inflated to recognise its content
TIME_BUDGET = 5.0  # seconds for everything in this module

INDICATORS = {
    "obfuscated_script": (20, "T1027"),
    "encryption_capability": (10, "T1573"),
    "archive_nested": (10, "T1027"),
    "archive_bomb": (30, ""),
    "ioc_catalog_match": (40, ""),
    "clamav_detection": (60, ""),
}
ADVICE = {
    "obfuscated_script": "Ask the sender what the script is for; deobfuscate it in an isolated environment before trusting it.",
    "encryption_capability": "Check whether the host's files or traffic show encryption the owner did not start.",
    "archive_nested": "Open nested archives only in an isolated environment; mail gateways often miss their contents.",
    "archive_bomb": "Do not unpack the archive: it expands far beyond its size.",
    "ioc_catalog_match": "The file contains an indicator already in the organization's IOC catalogue: open the linked incident.",
    "clamav_detection": "Quarantine the file; the local ClamAV signature names it.",
}


class Budget:
    """Wall-clock budget shared by the readers of one file."""

    def __init__(self, seconds: float = TIME_BUDGET):
        self.until = time.monotonic() + seconds
        self.exceeded = False
        self.entries = ARCHIVE_TOTAL

    def take_entry(self) -> bool:
        self.entries -= 1
        return self.entries >= 0

    def left(self) -> bool:
        if time.monotonic() > self.until:
            self.exceeded = True
        return not self.exceeded


# ---------- languages and imports ----------

IMPORTS = {
    "python": [
        re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w., ]+))", re.M)
    ],
    "javascript": [
        re.compile(r"require\(\s*['\"]([\w@/.\-]+)['\"]\s*\)"),
        re.compile(
            r"^\s*import\s+(?:[\w{}*,\s]+\s+from\s+)?['\"]([\w@/.\-]+)['\"]", re.M
        ),
    ],
    "powershell": [
        re.compile(r"Import-Module\s+([\w.\-]+)", re.I),
        re.compile(r"Add-Type\s+-AssemblyName\s+([\w.]+)", re.I),
        re.compile(r"\[(System\.[\w.]+)\]", re.I),
    ],
    "bash": [re.compile(r"^\s*(?:source|\.)\s+([\w./\-]+)", re.M)],
}
GUESS = [
    ("powershell", re.compile(r"\$\w+\s*=|Get-\w+|Invoke-\w+|\[System\.", re.I)),
    ("python", re.compile(r"^\s*(?:def |import |from \w+ import )", re.M)),
    (
        "javascript",
        re.compile(r"\bfunction\s*\(|=>|\bconst\s+\w+\s*=|document\.|require\("),
    ),
    ("bash", re.compile(r"^#!.*\bsh\b|\$\{?\w+\}?|\bfi\b|\bdone\b", re.M)),
]
MARKUP = [
    ("html", re.compile(r"<\s*(?:!doctype\s+html|html|script|body)\b", re.I)),
    ("xml", re.compile(r"^\s*<\?xml\b")),
    ("json", re.compile(r"^\s*[\[{]")),
]


def language(true_type: str, text: str) -> str | None:
    if true_type.startswith("script:") and true_type != "script:unknown":
        return true_type.split(":", 1)[1]
    head = text[:4096]
    for name, pattern in MARKUP:
        if pattern.search(head):
            return name
    scores = {name: len(pattern.findall(head)) for name, pattern in GUESS}
    best = max(scores, key=scores.get)
    return best if scores[best] >= 3 else None


def imports_of(lang: str | None, text: str) -> list[str]:
    found: list[str] = []
    for pattern in IMPORTS.get(lang or "", []):
        for m in pattern.finditer(text):
            for part in (g for g in m.groups() if g):
                for name in part.split(","):
                    name = name.strip().split(" as ")[0].strip()
                    if name and name not in found:
                        found.append(name[:120])
            if len(found) >= 60:
                return found
    return found


# ---------- obfuscation and encryption ----------

OBFUSCATION = [
    ("long_base64", re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{400,}={0,2}")),
    (
        "char_codes",
        re.compile(
            r"(?:(?:fromCharCode|\[char\]|chr)\s{0,3}\(\s{0,3}\d{1,5}\s{0,3}\)[\s+,;]{0,6}(?:String\.)?){8,}",
            re.I,
        ),
    ),
    ("hex_escapes", re.compile(r"(?<!\\x[0-9a-fA-F]{2})(?:\\x[0-9a-fA-F]{2}){40,}")),
    (
        "decode_and_run",
        re.compile(
            r"(?:eval|exec|Invoke-Expression|iex)\s*\(?\s*(?:atob|base64\.b64decode|\[Convert\]::FromBase64String|unescape|decodeURIComponent|zlib\.decompress)",
            re.I,
        ),
    ),
    (
        "string_reversal",
        re.compile(r"(?:\[::-1\]|\.reverse\(\)\.join\(|-join\s*\(\s*\$\w+\[-1\.\.)"),
    ),
    ("tick_split_keywords", re.compile(r"(?:i`e`x|I`nv`oke|n`e`w-o`bject)", re.I)),
]
ENCRYPTION = [
    (
        "windows_crypto_api",
        re.compile(
            r"\b(?:CryptEncrypt|CryptGenKey|BCryptEncrypt|CryptAcquireContext)\b"
        ),
    ),
    (
        "dotnet_crypto",
        re.compile(
            r"System\.Security\.Cryptography\.(?:Aes|Rijndael|RSA)\w*|AesManaged|RijndaelManaged",
            re.I,
        ),
    ),
    (
        "python_crypto",
        re.compile(
            r"\bfrom\s+(?:Crypto|cryptography)[\w.]*\s+import|\bFernet\(|\bAES\.new\("
        ),
    ),
    (
        "openssl_cli",
        re.compile(r"\bopenssl\s+(?:enc|aes-\d+-\w+|rsautl|pkeyutl)\b", re.I),
    ),
    ("gpg_cli", re.compile(r"\bgpg\s+(?:-c|--symmetric|--encrypt|-e)\b", re.I)),
]


def hits(text: str, table) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, pattern in table:
        m = pattern.search(text)
        if m:
            out[name] = [
                text[max(0, m.start() - 10) : m.start() + 80].replace("\n", " ")[:120]
            ]
    return out


_DECODE = re.compile(r"FromBase64String", re.I)
_RUN = re.compile(r"\b(?:iex|Invoke-Expression)\b", re.I)


def decode_then_run(text: str) -> list[str]:
    """A base64 decode with iex/Invoke-Expression within 300 characters. Anchored on the rarer keyword."""
    for n, m in enumerate(_DECODE.finditer(text)):
        if n >= 50:
            break
        window = text[max(0, m.start() - 300) : m.end() + 300]
        if _RUN.search(window):
            return [
                text[max(0, m.start() - 10) : m.start() + 80].replace("\n", " ")[:120]
            ]
    return []


def line_shape(text: str) -> dict:
    lines = text.splitlines() or [""]
    longest = max(len(x) for x in lines[:20000])
    return {
        "lines": len(lines),
        "longest_line": longest,
        "minified_or_packed": longest > 5000 and len(lines) < 20,
    }


# ---------- libraries of binaries ----------

ELF_LIB = re.compile(rb"\blib[\w+\-]{1,60}\.so(?:\.\d{1,4}){0,3}\b")
PE_DLL = re.compile(
    rb"(?<![\w\-])[\w\-]{2,40}\.(?:dll|DLL|Dll)\b"
)  # anchored: linear on long runs


def libraries(kind: str, data: bytes, pe: dict | None) -> dict:
    """Libraries a binary names. For PE the import table from the PE reader; for ELF the names in its string table."""
    if kind == "pe" and pe:
        table = pe.get("imports") if isinstance(pe.get("imports"), dict) else {}
        dlls = sorted({str(k).lower() for k in table})
        if dlls:
            return {"source": "import_table", "names": dlls[:80]}
        names = sorted({m.decode("latin-1").lower() for m in PE_DLL.findall(data[:4 * 1024 * 1024])})  # fmt: skip
        return {"source": "strings", "names": names[:80]}
    if kind == "elf":
        names = sorted(
            {m.decode("latin-1") for m in ELF_LIB.findall(data[: 4 * 1024 * 1024])}
        )
        return {"source": "strings", "names": names[:80]}
    return {"source": None, "names": []}


# ---------- archives ----------


def _zip_listing(
    data: bytes, depth: int, budget: Budget, path: str, found: dict
) -> dict:
    try:
        bundle = zipfile.ZipFile(io.BytesIO(data))
        infos = bundle.infolist()
    except Exception:  # noqa: BLE001 - a hostile archive must never stop the analysis
        return {"path": path, "format": "zip", "status": "unreadable", "entries": []}
    node: dict = {
        "path": path,
        "format": "zip",
        "status": "listed",
        "count": len(infos),
        "entries": [],
        "children": [],
    }
    for info in infos[:ARCHIVE_ENTRIES]:
        if not budget.take_entry():
            node["truncated"] = True
            break
        ratio = info.file_size / max(info.compress_size, 1)
        entry = {"name": info.filename[:200], "size": info.file_size, "compressed": info.compress_size, "encrypted": bool(info.flag_bits & 1)}  # fmt: skip
        node["entries"].append(entry)
        if ratio > BOMB_RATIO and info.file_size > 10 * 1024 * 1024:
            found.setdefault("archive_bomb", []).append(
                f"{path}/{info.filename}"[:200] + f" expands {int(ratio)}x"
            )
            continue
        inner = info.filename.lower()
        if (
            inner.endswith((".zip", ".jar", ".docx", ".xlsx", ".pptx", ".apk"))
            and not entry["encrypted"]
        ):
            found.setdefault("archive_nested", []).append(
                f"{path}/{info.filename}"[:200]
            )
            if (
                len(node["children"]) >= ARCHIVE_CHILDREN
                or depth >= ARCHIVE_DEPTH
                or info.file_size > INNER_LIMIT
                or not budget.left()
            ):
                node["children"].append({"path": f"{path}/{info.filename}"[:300], "format": "zip", "status": "not_opened_limit", "entries": []})  # fmt: skip
                continue
            try:
                child = bundle.read(info)
            except Exception:  # noqa: BLE001 - lzma, bz2 and zlib each raise their own errors
                node["children"].append({"path": f"{path}/{info.filename}"[:300], "format": "zip", "status": "unreadable", "entries": []})  # fmt: skip
                continue
            node["children"].append(
                _zip_listing(
                    child, depth + 1, budget, f"{path}/{info.filename}"[:300], found
                )
            )
    if len(infos) > ARCHIVE_ENTRIES:
        node["truncated"] = True
    return node


def archive_tree(
    kind: str, data: bytes, budget: Budget
) -> tuple[dict | None, dict[str, list[str]]]:
    """Listing of an archive and the archives inside it, within the limits above."""
    found: dict[str, list[str]] = {}
    if data[:4] == b"PK\x03\x04" and kind in ("zip", "jar", "apk"):
        return _zip_listing(data, 1, budget, "", found), found
    if data[:2] == b"\x1f\x8b":
        try:
            inflated = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(
                data, GZIP_PEEK
            )
        except zlib.error:
            return {"format": "gzip", "status": "unreadable", "entries": []}, found
        inner = (
            "tar"
            if inflated[257:262] == b"ustar"
            else "zip"
            if inflated[:4] == b"PK\x03\x04"
            else "data"
        )
        return {
            "format": "gzip",
            "status": "peeked",
            "peeked_bytes": len(inflated),
            "inner": inner,
            "entries": [],
        }, found
    if data[:6] == b"Rar!\x1a\x07" or data[:6] == b"7z\xbc\xaf\x27\x1c":
        # No RAR or 7-Zip reader is bundled: the listing is not guessed.
        return {
            "format": "rar" if data[:3] == b"Rar" else "7z",
            "status": "not_supported",
            "entries": [],
        }, found
    return None, found


# ---------- the whole step ----------


def deepen(
    result: dict, data: bytes, true_type: str, indicators: dict[str, list[str]]
) -> dict:
    """The deeper reading for `result["intel"]["deep"]`; adds its indicators to `indicators`."""
    budget = Budget()
    kind = result["file"]["type"]
    deep: dict = {"limits": {"text_chars": TEXT_LIMIT, "archive_depth": ARCHIVE_DEPTH, "archive_entries": ARCHIVE_ENTRIES, "seconds": TIME_BUDGET}}  # fmt: skip
    text = ""
    if kind in ("text", "rtf") or true_type.startswith("script:"):
        text = data[:TEXT_LIMIT].decode("utf-8", "replace")
    sources = "\n".join((result.get("macros") or []) + (result.get("decoded") or []))
    lang = language(true_type, text) if text else None
    if text or sources:
        whole = text + "\n" + sources
        deep["script"] = {
            "language": lang,
            "imports": imports_of(lang, text),
            **line_shape(text or sources),
        }
        obf = hits(whole, OBFUSCATION) if budget.left() else {}
        if budget.left() and (found := decode_then_run(whole)):
            obf["decode_then_run"] = found
        if deep["script"]["minified_or_packed"] and lang in (
            "javascript",
            "powershell",
            "python",
        ):
            obf.setdefault(
                "packed_lines",
                [f"longest line {deep['script']['longest_line']} characters"],
            )
        deep["obfuscation"] = obf
        if obf:
            indicators.setdefault("obfuscated_script", []).extend(
                f"{k}: {v[0]}" for k, v in obf.items()
            )
    strings_text = "\n".join(result.get("strings") or [])
    enc = (
        hits((text or "") + "\n" + sources + "\n" + strings_text, ENCRYPTION)
        if budget.left()
        else {}
    )
    if kind in ("pe", "elf"):
        enc |= (
            hits(data[: 4 * 1024 * 1024].decode("latin-1"), ENCRYPTION[:1])
            if budget.left()
            else {}
        )
    deep["encryption"] = enc
    if enc:
        indicators.setdefault("encryption_capability", []).extend(
            f"{k}: {v[0]}" for k, v in enc.items()
        )
    deep["libraries"] = libraries(kind, data, result.get("pe"))
    tree, found = archive_tree(kind, data, budget) if budget.left() else (None, {})
    deep["archive_tree"] = tree
    for code, items in found.items():
        indicators.setdefault(code, []).extend(items[:8])
    deep["budget_exceeded"] = budget.exceeded
    return deep
