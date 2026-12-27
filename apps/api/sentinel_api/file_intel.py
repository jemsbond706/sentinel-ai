"""AI File Intelligence: what the static analysis in `malware.py` found, said with evidence and kept in its place.

Added on top of the existing report, still without running anything and without sending the file anywhere:
- the real type and MIME, ELF headers, e-mail messages (headers, sender authentication results, links, attachment
  hashes), APK/JAR/MSI recognition, and whether a Windows file carries an Authenticode signature;
- capabilities for collecting and sending data, read from strings (an upload URL, a messenger bot API, `curl -T`);
- possible effects on the file system and configuration;
- an evidence ID for every indicator, an ATT&CK map, a confidence level and advice for the administrator;
- a conclusion written by rules over that evidence.

Three levels never mix: a static indicator says the file *can* do something; only monitoring logs can say it *did*.
This module never claims that data was sent. Text found inside the file is treated as untrusted data: it is shown
quoted and short, never followed.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import re
import struct

from . import file_deep

MIME = {
    "pe": "application/vnd.microsoft.portable-executable", "elf": "application/x-elf", "macho": "application/x-mach-binary",
    "pdf": "application/pdf", "zip": "application/zip", "rar": "application/vnd.rar", "7z": "application/x-7z-compressed",
    "gzip": "application/gzip", "ole": "application/x-ole-storage", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "apk": "application/vnd.android.package-archive", "jar": "application/java-archive", "msi": "application/x-msi",
    "lnk": "application/x-ms-shortcut", "rtf": "application/rtf", "text": "text/plain", "email": "message/rfc822", "binary": "application/octet-stream",
}  # fmt: skip
SCRIPT_EXT = {".py": "python", ".ps1": "powershell", ".psm1": "powershell", ".sh": "bash", ".bash": "bash", ".js": "javascript",
              ".mjs": "javascript", ".html": "html", ".htm": "html", ".hta": "html", ".vbs": "vbscript", ".bat": "batch", ".cmd": "batch"}  # fmt: skip
# Indicator codes this module adds to the report, with weight and ATT&CK technique (joined to malware.INDICATORS).
INDICATORS = {
    "exfil_capability": (20, "T1041"),
    "collection_capability": (10, "T1005"),
    "email_auth_failed": (20, "T1566.001"),
    "email_risky_attachment": (40, "T1566.001"),
    "email_sender_mismatch": (15, "T1566.001"),
    "elf_suspicious": (20, "T1027.002"),
    "config_change": (15, "T1543.002"),
    "yara_match": (40, ""),
    **file_deep.INDICATORS,
}

EXFIL = [
    (
        "messenger_api",
        re.compile(
            r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services",
            re.I,
        ),
    ),
    (
        "paste_or_share",
        re.compile(r"pastebin\.com/api|transfer\.sh|file\.io|anonfiles|mega\.nz", re.I),
    ),
    (
        "upload_command",
        re.compile(
            r"curl\s+[^\n]{0,80}(?:-T\s|--upload-file|-F\s|--data-binary\s+@)|Invoke-WebRequest[^\n]{0,80}-Method\s+Post|wget\s+--post-file",
            re.I,
        ),
    ),
    (
        "raw_socket_upload",
        re.compile(
            r"/dev/tcp/\d|nc\s+-[a-z]*\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s+\d+\s*<",
            re.I,
        ),
    ),
    ("ftp_upload", re.compile(r"\bSTOR\s+\S+|ftp://[^\s\"']+@", re.I)),
]
COLLECTION = [
    (
        "browser_data",
        re.compile(r"Login Data|cookies\.sqlite|Local State|key4\.db", re.I),
    ),
    (
        "credentials_files",
        re.compile(
            r"/etc/shadow|\\SAM\b|\.ssh/id_rsa|\.aws/credentials|wallet\.dat", re.I
        ),
    ),
    (
        "archive_before_send",
        re.compile(r"Compress-Archive|tar\s+-?c[zj]?f|7z\s+a\s|zip\s+-r", re.I),
    ),
    (
        "screen_or_keys",
        re.compile(
            r"GetAsyncKeyState|SetWindowsHookEx|CopyFromScreen|xinput|scrot\b", re.I
        ),
    ),
]
CONFIG = [
    (
        "systemd_unit",
        re.compile(r"/etc/systemd/system/[\w.-]+\.service|systemctl\s+enable", re.I),
    ),
    ("cron", re.compile(r"/etc/cron\.|crontab\s+-", re.I)),
    ("hosts_file", re.compile(r"/etc/hosts\b|\\drivers\\etc\\hosts", re.I)),
    (
        "firewall_change",
        re.compile(r"iptables\s+-[AIDF]|netsh\s+advfirewall|ufw\s+disable", re.I),
    ),
    ("shadow_copies", re.compile(r"vssadmin\s+delete|wbadmin\s+delete", re.I)),
    ("ssh_keys", re.compile(r"authorized_keys", re.I)),
]
ADVICE = {
    **file_deep.ADVICE,
    "exfil_capability": "Look in proxy, firewall and DNS logs for connections from the host to the destinations listed; block them if not expected.",
    "collection_capability": "Check whether the files the sample reads exist on the host and rotate any credentials found there.",
    "email_auth_failed": "Treat the message as spoofed until the sender's domain is confirmed; report it to the mail administrators.",
    "email_risky_attachment": "Do not open the attachment; quarantine the message for every recipient.",
    "email_sender_mismatch": "Compare the From and Reply-To addresses with the known sender before replying.",
    "elf_suspicious": "Compare the binary with the package manager's copy (dpkg -V / rpm -V) before trusting it.",
    "config_change": "Review the named configuration on the host for unexpected changes.",
    "persistence": "Review Run keys, services, cron and systemd units on the host.",
    "ransomware": "Isolate the host from the network and verify backups are intact and offline.",
    "encoded_powershell": "Enable PowerShell script block logging (event 4104) to see what such commands do.",
}


def evidence_ids(sha256: str, indicators: dict[str, list[str]]) -> dict[str, list[str]]:
    return {code: ["EV-" + hashlib.sha256(f"{sha256}|{code}|{item}".encode()).hexdigest()[:16].upper() for item in (items or [""])]
            for code, items in indicators.items()}  # fmt: skip


def elf_header(data: bytes) -> dict | None:
    if data[:4] != b"\x7fELF" or len(data) < 64:
        return None
    klass, order = data[4], data[5]
    endian = "<" if order == 1 else ">"
    try:
        kind, machine = struct.unpack_from(endian + "HH", data, 16)
        if klass == 2:
            shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            shnum = struct.unpack_from(endian + "H", data, 60)[0]
        else:
            shoff = struct.unpack_from(endian + "I", data, 32)[0]
            shnum = struct.unpack_from(endian + "H", data, 48)[0]
    except struct.error:
        return {"valid": False}
    interp = re.search(rb"/lib(?:64)?/ld-[\w.-]+\.so[\w.]*", data[:4096])
    return {
        "valid": True, "class": "64-bit" if klass == 2 else "32-bit", "endian": "little" if order == 1 else "big",
        "type": {1: "relocatable", 2: "executable", 3: "shared object or PIE", 4: "core"}.get(kind, str(kind)),
        "machine": {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 243: "RISC-V", 8: "MIPS"}.get(machine, str(machine)),
        "section_headers": shnum, "section_offset": shoff, "interpreter": interp.group().decode() if interp else None,
        "upx": b"UPX!" in data[:65536],
    }  # fmt: skip


def authenticode(data: bytes) -> dict | None:
    """Whether a PE carries a certificate table. Its chain is not verified here: there is no trust store offline."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe : pe + 4] != b"PE\x00\x00":
            return None
        magic = struct.unpack_from("<H", data, pe + 24)[0]
        directory = pe + 24 + (96 if magic == 0x10B else 112)
        offset, size = struct.unpack_from("<II", data, directory + 4 * 8)
    except struct.error:
        return {"present": False, "verified": None, "status": "unreadable"}
    present = size > 0 and offset + size <= len(data)
    return {"present": present, "verified": None, "status": "present_not_verified" if present else "unsigned", "size": size if present else 0}  # fmt: skip


def looks_like_email(data: bytes, name: str) -> bool:
    if name.lower().endswith(".eml"):
        return True
    head = data[:4096].decode("latin-1", "replace")
    return sum(bool(re.search(rf"^{h}:", head, re.M | re.I)) for h in ("Received", "From", "To", "Subject", "Message-ID", "MIME-Version")) >= 3  # fmt: skip


def parse_email(data: bytes, detect) -> tuple[dict, dict[str, list[str]]]:
    message = email.message_from_bytes(
        data[: 10 * 1024 * 1024], policy=email.policy.default
    )
    found: dict[str, list[str]] = {}
    auth = " ".join(str(v) for v in message.get_all("Authentication-Results", []) or [])
    results = {
        k: (
            m.group(1).lower()
            if (m := re.search(rf"\b{k}=(\w+)", auth, re.I))
            else None
        )
        for k in ("spf", "dkim", "dmarc")
    }
    failed = [
        f"{k}={v}"
        for k, v in results.items()
        if v in ("fail", "softfail", "permerror", "none")
    ]
    if failed:
        found["email_auth_failed"] = failed
    sender, reply = str(message.get("From") or ""), str(message.get("Reply-To") or "")
    domain = lambda s: (re.search(r"@([\w.-]+)", s) or [None, ""])[1].lower()  # noqa: E731
    if reply and domain(reply) and domain(reply) != domain(sender):
        found["email_sender_mismatch"] = [
            f"From {domain(sender)} / Reply-To {domain(reply)}"
        ]
    attachments, links = [], set()
    for part in message.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename:
            kind = detect(payload, None)
            attachments.append(
                {
                    "name": filename[:200],
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "type": kind,
                }
            )
            if kind in ("pe", "elf", "lnk", "jar", "apk", "macho") or re.search(
                r"\.(exe|scr|js|vbs|hta|iso|img|lnk|ps1|bat|cmd)$", filename, re.I
            ):
                found.setdefault("email_risky_attachment", []).append(filename[:200])
        elif part.get_content_type() in ("text/plain", "text/html"):
            try:
                text = payload.decode(part.get_content_charset() or "utf-8", "replace")
            except LookupError:  # an unknown charset name in the message
                text = payload.decode("utf-8", "replace")
            links.update(re.findall(r"https?://[^\s\"'<>]{4,300}", text)[:50])
    info = {
        "from": sender[:300], "to": str(message.get("To") or "")[:300], "subject": str(message.get("Subject") or "")[:300],
        "date": str(message.get("Date") or "")[:100], "return_path": str(message.get("Return-Path") or "")[:300], "reply_to": reply[:300],
        "received_hops": len(message.get_all("Received", []) or []), "authentication": results,
        "attachments": attachments[:20], "links": sorted(links)[:50],
    }  # fmt: skip
    return info, found


def scan(text: str, table) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    for name, pattern in table:
        for m in pattern.finditer(text):
            hits.setdefault(name, [])
            snippet = (
                text[max(0, m.start() - 20) : m.end() + 40].replace("\n", " ").strip()
            )
            if len(hits[name]) < 4 and snippet not in hits[name]:
                hits[name].append(snippet[:160])
    return hits


def true_type(kind: str, name: str, archive: dict | None, data: bytes) -> str:
    low = name.lower()
    if kind == "ole" and low.endswith(".msi"):
        return "msi"
    if kind in ("zip", "docx", "xlsx", "pptx", "apk", "jar"):
        return kind
    if kind == "text":
        for ext, lang in SCRIPT_EXT.items():
            if low.endswith(ext):
                return f"script:{lang}"
        if data.startswith(b"#!"):
            first = data[:80].split(b"\n")[0].decode("latin-1")
            return "script:" + (
                "python"
                if "python" in first
                else "bash"
                if "sh" in first
                else "unknown"
            )
    return kind


def enrich(result: dict, data: bytes, name: str, detect) -> None:
    """Adds `intel` to a report from `malware.analyse` and the indicators it found to `result["indicators"]`."""
    kind = result["file"]["type"]
    indicators: dict[str, list[str]] = result["indicators"]
    is_email = kind == "text" and looks_like_email(data, name)
    real = "email" if is_email else true_type(kind, name, result.get("archive"), data)
    intel: dict = {"true_type": real, "mime": MIME.get(real.split(":")[0], "text/plain" if real.startswith("script:") else "application/octet-stream")}  # fmt: skip
    if kind == "elf":
        header = elf_header(data)
        intel["elf"] = header
        if (
            header
            and header.get("valid")
            and (header["upx"] or header["section_headers"] == 0)
        ):
            indicators.setdefault("elf_suspicious", []).append(
                "UPX packed" if header["upx"] else "no section headers"
            )
    signature = authenticode(data)
    intel["signature"] = signature or {
        "present": False,
        "verified": None,
        "status": "not_applicable",
    }
    if is_email:
        info, found = parse_email(data, detect)
        intel["email"] = info
        for code, items in found.items():
            indicators.setdefault(code, []).extend(items[:8])
    text = (
        data[: 4 * 1024 * 1024].decode("utf-8", "replace")
        + "\n"
        + "\n".join(result.get("decoded") or [])
        + "\n"
        + "\n".join(result.get("macros") or [])
    )
    exfil, collect, config = (
        scan(text, EXFIL),
        scan(text, COLLECTION),
        scan(text, CONFIG),
    )
    if exfil:
        indicators["exfil_capability"] = [f"{k}: {v[0]}" for k, v in exfil.items()][:8]
    if collect:
        indicators["collection_capability"] = [
            f"{k}: {v[0]}" for k, v in collect.items()
        ][:8]
    if config:
        indicators["config_change"] = [f"{k}: {v[0]}" for k, v in config.items()][:8]
    iocs = result.get("iocs") or {}
    intel["network"] = {"static_only": True, "urls": (iocs.get("urls") or [])[:20], "domains": (iocs.get("domains") or [])[:20], "ips": (iocs.get("ips") or [])[:20]}  # fmt: skip
    intel["data_transfer"] = {
        "capabilities": exfil, "collection": collect,
        "statement": "Static indicators only: they show what the file could do. Whether any data was sent can be shown only by network or host monitoring logs.",
    }  # fmt: skip
    intel["system_impact"] = config
    intel["embedded"] = {"macros": len(result.get("macros") or []), "decoded_scripts": len(result.get("decoded") or []),
                         "archive_entries": len((result.get("archive") or {}).get("names") or [])}  # fmt: skip
    try:
        intel["deep"] = file_deep.deepen(result, data, real, indicators)
    except Exception:  # noqa: BLE001 - the deeper reading is extra; the base report must still be returned
        intel["deep"] = {"status": "error"}
    result["intel"] = intel


def conclude(result: dict, verdict: str, points: int, weights: dict) -> dict:
    """The analyst-facing conclusion: every statement names its evidence IDs. Written by rules, not a language model."""
    indicators = (
        {r["code"]: r["evidence"] for r in result["indicators"]}
        if isinstance(result["indicators"], list)
        else result["indicators"]
    )
    ids = evidence_ids(result["file"]["sha256"], indicators)
    techniques = sorted(
        {weights[c][1] for c in indicators if c in weights and weights[c][1]}
    )
    families = {c.split("_")[0] for c in indicators if weights.get(c, (0,))[0] >= 15}
    confidence = (
        "high"
        if len(families) >= 3 or "eicar" in indicators
        else "medium"
        if len(families) >= 1
        else "low"
    )
    lines = []
    for code in sorted(indicators, key=lambda c: -weights.get(c, (0,))[0])[:6]:
        lines.append({"text": f"{code.replace('_', ' ')}: {indicators[code][0] if indicators[code] else ''}"[:240], "evidence": ids[code][:3], "kind": "static_indicator"})  # fmt: skip
    advice = [ADVICE[c] for c in indicators if c in ADVICE][:6] or [
        "No action beyond normal handling; keep the report with the case."
    ]
    return {
        "verdict": verdict, "risk_score": points, "confidence": confidence, "techniques": techniques,
        "statements": lines, "evidence_ids": ids, "advice": advice,
        "claims": {"static_indicators": len(indicators), "confirmed_by_monitoring": 0, "ai_assessment": "rules"},
        "note": "Static analysis only. Nothing was executed. No statement here means that data left the network.",
        "by": "rules",
    }  # fmt: skip


YARA_BUILTIN = [
    (
        "nazar_eicar_test_file",
        'rule nazar_eicar_test_file {\n meta:\n  description = "EICAR antivirus test file"\n strings:\n  $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"\n condition:\n  $e\n}',
    ),
    (
        "nazar_lab_marker",
        'rule nazar_lab_marker {\n meta:\n  description = "Marker of the Nazar synthetic lab exercise"\n strings:\n  $m = "NAZAR-LAB-MARKER"\n condition:\n  $m\n}',
    ),
]
