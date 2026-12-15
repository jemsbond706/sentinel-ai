"""Security knowledge bases downloaded by the intel worker and shared by every organization.

| Feed      | Source                                   | What it adds                                         |
|-----------|------------------------------------------|------------------------------------------------------|
| attack    | MITRE ATT&CK Enterprise (STIX 2.1)       | tactics, techniques, sub-techniques, mitigations,    |
|           |                                          | threat groups and the techniques they use            |
| capec     | MITRE CAPEC (STIX 2.1)                   | attack patterns linked to CWE and ATT&CK             |
| cwe       | MITRE CWE, Research Concepts view (CSV)  | weakness names and descriptions                      |
| d3fend    | MITRE D3FEND inferred mappings           | defensive countermeasures for each ATT&CK technique  |
| sigma     | SigmaHQ rule package                     | detection rules tagged with ATT&CK techniques        |
| std_*     | OWASP and NIST publications              | standards a Knowledge Center can import              |
| nvd       | NIST NVD CVE API 2.0 (opt-in)            | description, CVSS, CWE and products of CVEs that     |
|           |                                          | appear in a vulnerability register                   |

Every download except NVD sends nothing about Nazar or its users. NVD is asked one CVE ID at a time, and
only when NVD_ENABLED=true or NVD_API_KEY is set: the CVE IDs in vulnerability registers are public
identifiers, but the set of them says which weaknesses an organization has, so it is opt-in.

All parsing is defensive: sizes are capped, archives are read entry by entry with limits, YAML is read with
safe_load, and nothing downloaded is executed or rendered as HTML.
"""

import csv
import hashlib
import io
import json
import os
import re
import time
import zipfile
from datetime import date, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

import yaml

from .threat_intel import USER_AGENT, feed_failed

MAX_DOWNLOAD = 120 * 1024 * 1024
ERRORS = (HTTPError, URLError, TimeoutError, OSError, ValueError, KeyError, TypeError)

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CAPEC_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json"
)
CWE_URL = "https://cwe.mitre.org/data/csv/1000.csv.zip"
D3FEND_URL = "https://d3fend.mitre.org/api/ontology/inference/d3fend-full-mappings.json"
SIGMA_PACKAGES = ("core", "core+", "core++", "all_rules", "emerging_threats_addon")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CITATION = re.compile(r"\s*\(Citation:[^)]*\)")
MARKDOWN_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
MARKDOWN_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)(\{:[^}]*\})?")
HTML_TAG = re.compile(r"</?[a-zA-Z][^>]{0,300}>")


def download(
    url: str,
    opener=urlopen,
    headers: dict | None = None,
    limit=MAX_DOWNLOAD,
    timeout=120,
):
    request = Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with opener(request, timeout=timeout) as response:  # noqa: S310 - fixed https hosts only
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError("download too large")
    return body


def clean(text, limit: int) -> str:
    """Plain text for storage: no ATT&CK citation markers, markdown links reduced to their text."""
    text = CITATION.sub("", str(text or ""))
    text = MARKDOWN_LINK.sub(r"\1", text)
    return text.replace("\x00", "").strip()[:limit]


def mark_fetched(
    connection, feed: str, entries: int, version: str | None = None
) -> None:
    connection.execute(
        """INSERT INTO intel_feeds (feed, fetched_at, attempted_at, entries, error)
           VALUES (%s, now(), now(), %s, NULL)
           ON CONFLICT (feed) DO UPDATE SET fetched_at = now(), attempted_at = now(),
             entries = EXCLUDED.entries, error = NULL""",
        (feed, entries),
    )
    connection.execute(
        """INSERT INTO kb_meta (feed, version) VALUES (%s, %s)
           ON CONFLICT (feed) DO UPDATE SET version = EXCLUDED.version""",
        (feed, version),
    )


def replace(connection, table: str, columns: tuple[str, ...], rows) -> None:
    connection.execute(f"DELETE FROM {table}")  # noqa: S608 - table names are constants
    with connection.cursor().copy(
        f"COPY {table} ({', '.join(columns)}) FROM STDIN"  # noqa: S608
    ) as copy:
        for row in rows:
            copy.write_row(row)


# ---------------------------------------------------------------- MITRE ATT&CK


def _mitre_id(obj, prefix: str = "") -> str | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and str(
            ref.get("external_id", "")
        ).startswith(prefix):
            return str(ref["external_id"])
    return None


def _live(obj) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def parse_attack(body: bytes) -> dict:
    """Enterprise ATT&CK STIX bundle -> rows for the attack_* tables."""
    objects = json.loads(body).get("objects") or []
    by_id = {o.get("id"): o for o in objects}
    version = next(
        (
            o.get("x_mitre_version")
            for o in objects
            if o.get("type") == "x-mitre-collection"
        ),
        None,
    )
    matrix = next((o for o in objects if o.get("type") == "x-mitre-matrix"), {})
    tactics, shortnames = [], {}
    for order, ref in enumerate(matrix.get("tactic_refs") or []):
        tactic = by_id.get(ref) or {}
        tid = _mitre_id(tactic, "TA")
        if tid and tactic.get("x_mitre_shortname"):
            shortnames[tactic["x_mitre_shortname"]] = tid
            tactics.append(
                (tid, tactic["x_mitre_shortname"], str(tactic.get("name"))[:80], order)
            )

    techniques, stix_to_technique = [], {}
    for o in objects:
        if o.get("type") != "attack-pattern" or not _live(o):
            continue
        tid = _mitre_id(o, "T")
        if not tid or not TECHNIQUE.match(tid):
            continue
        phases = {
            shortnames[p["phase_name"]]
            for p in o.get("kill_chain_phases") or []
            if p.get("kill_chain_name") == "mitre-attack"
            and p.get("phase_name") in shortnames
        }
        stix_to_technique[o["id"]] = tid
        techniques.append(
            (
                tid,
                str(o.get("name"))[:200],
                clean(o.get("description"), 4000),
                [t for t, *_ in tactics if t in phases],
                [str(p)[:40] for p in o.get("x_mitre_platforms") or []][:20],
                tid.split(".")[0] if "." in tid else None,
                o.get("modified"),
            )
        )

    mitigations, stix_to_mitigation = [], {}
    groups, stix_to_group = [], {}
    for o in objects:
        if not _live(o):
            continue
        if o.get("type") == "course-of-action" and (mid := _mitre_id(o, "M")):
            stix_to_mitigation[o["id"]] = mid
            mitigations.append(
                (mid, str(o.get("name"))[:200], clean(o.get("description"), 3000))
            )
        elif o.get("type") == "intrusion-set" and (gid := _mitre_id(o, "G")):
            stix_to_group[o["id"]] = gid
            aliases = [
                str(a)[:80] for a in o.get("aliases") or [] if a != o.get("name")
            ][:30]
            groups.append(
                (
                    gid,
                    str(o.get("name"))[:120],
                    aliases,
                    clean(o.get("description"), 3000),
                )
            )

    mitigates, uses, revoked = {}, set(), {}
    for o in objects:
        if (
            o.get("type") != "relationship"
            or o.get("revoked")
            or o.get("x_mitre_deprecated")
        ):
            continue
        kind, source, target = (
            o.get("relationship_type"),
            o.get("source_ref"),
            o.get("target_ref"),
        )
        if (
            kind == "mitigates"
            and source in stix_to_mitigation
            and target in stix_to_technique
        ):
            key = (stix_to_technique[target], stix_to_mitigation[source])
            mitigates[key] = clean(o.get("description"), 1000)
        elif kind == "uses" and source in stix_to_group and target in stix_to_technique:
            uses.add((stix_to_group[source], stix_to_technique[target]))
        elif kind == "revoked-by" and target in stix_to_technique:
            old = _mitre_id(by_id.get(source) or {}, "T")
            if old and TECHNIQUE.match(old) and old not in {t[0] for t in techniques}:
                revoked[old] = stix_to_technique[target]

    return {
        "version": version,
        "tactics": tactics,
        "techniques": techniques,
        "mitigations": mitigations,
        "technique_mitigations": [(t, m, note) for (t, m), note in mitigates.items()],
        "groups": groups,
        "group_techniques": sorted(uses),
        "revoked": sorted(revoked.items()),
    }


def store_attack(connection, data: dict) -> int:
    if len(data["techniques"]) < 100 or len(data["tactics"]) < 10:
        raise ValueError("ATT&CK download looks incomplete")
    with connection.transaction():
        connection.execute("SET LOCAL statement_timeout = '120s'")
        replace(
            connection,
            "attack_tactics",
            ("id", "shortname", "name", "ord"),
            data["tactics"],
        )
        replace(
            connection,
            "attack_techniques",
            ("id", "name", "description", "tactics", "platforms", "parent", "modified"),
            data["techniques"],
        )
        replace(
            connection,
            "attack_mitigations",
            ("id", "name", "description"),
            data["mitigations"],
        )
        replace(
            connection,
            "attack_technique_mitigations",
            ("technique", "mitigation", "note"),
            data["technique_mitigations"],
        )
        replace(
            connection,
            "attack_groups",
            ("id", "name", "aliases", "description"),
            data["groups"],
        )
        replace(
            connection,
            "attack_group_techniques",
            ("group_id", "technique"),
            data["group_techniques"],
        )
        replace(connection, "attack_revoked", ("old", "new"), data["revoked"])
        mark_fetched(connection, "attack", len(data["techniques"]), data["version"])
    return len(data["techniques"])


# ---------------------------------------------------------------- MITRE CAPEC


def parse_capec(body: bytes) -> list[tuple]:
    rows = []
    for o in json.loads(body).get("objects") or []:
        if (
            o.get("type") != "attack-pattern"
            or o.get("revoked")
            or o.get("x_capec_status") == "Deprecated"
        ):
            continue
        capec_id, cwes, techniques = None, set(), set()
        for ref in o.get("external_references") or []:
            source, ext = ref.get("source_name"), str(ref.get("external_id") or "")
            if source == "capec" and ext.startswith("CAPEC-") and ext[6:].isdigit():
                capec_id = int(ext[6:])
            elif source == "cwe" and ext.startswith("CWE-") and ext[4:].isdigit():
                cwes.add(int(ext[4:]))
            elif source == "ATTACK":
                technique = ext.upper() if ext.upper().startswith("T") else f"T{ext}"
                if TECHNIQUE.match(technique):
                    techniques.add(technique)
        if capec_id:
            rows.append(
                (
                    capec_id,
                    str(o.get("name"))[:200],
                    clean(o.get("description"), 3000),
                    (str(o.get("x_capec_severity") or "")[:20] or None),
                    (str(o.get("x_capec_likelihood_of_attack") or "")[:20] or None),
                    sorted(cwes),
                    sorted(techniques),
                )
            )
    return list({row[0]: row for row in rows}.values())


# ---------------------------------------------------------------- MITRE CWE


def parse_cwe(body: bytes) -> list[tuple]:
    """The CWE CSV export (zipped): CWE-ID, Name, Weakness Abstraction, Status, Description, ..."""
    rows = []
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        for info in archive.infolist()[:5]:
            if (
                not info.filename.lower().endswith(".csv")
                or info.file_size > 64 * 1024 * 1024
            ):
                continue
            text = archive.read(info).decode("utf-8-sig", "replace")
            for row in csv.DictReader(io.StringIO(text)):
                raw = (
                    str(row.get("CWE-ID") or row.get("ID") or "")
                    .removeprefix("CWE-")
                    .strip()
                )
                if not raw.isdigit() or not row.get("Name"):
                    continue
                rows.append(
                    (
                        int(raw),
                        str(row["Name"])[:300],
                        (str(row.get("Weakness Abstraction") or "")[:20] or None),
                        (str(row.get("Status") or "")[:20] or None),
                        clean(row.get("Description"), 3000),
                    )
                )
    return list({row[0]: row for row in rows}.values())


# ---------------------------------------------------------------- MITRE D3FEND


def _local(uri: str) -> str:
    return str(uri or "").rsplit("#", 1)[-1].rsplit("/", 1)[-1]


def parse_d3fend(body: bytes) -> list[tuple]:
    """SPARQL 1.1 JSON results: one binding per (offensive technique, defensive technique, artifact)."""
    rows = {}
    for b in (json.loads(body).get("results") or {}).get("bindings") or []:
        value = lambda key: str((b.get(key) or {}).get("value") or "")  # noqa: E731
        technique = value("off_tech_id").upper()
        countermeasure = _local(value("def_tech"))
        if not TECHNIQUE.match(technique) or not re.fullmatch(
            r"[A-Za-z0-9]{2,120}", countermeasure
        ):
            continue
        key = (technique, countermeasure)
        if key not in rows:
            rows[key] = (
                technique,
                countermeasure,
                (value("def_tech_label") or countermeasure)[:200],
                value("def_tactic_label")[:40] or None,
                value("def_artifact_label")[:120] or None,
            )
    return list(rows.values())


# ---------------------------------------------------------------- SigmaHQ


def sigma_url(package: str | None = None) -> str:
    package = (package or os.getenv("SIGMA_PACKAGE", "core+")).strip().lower()
    if package not in SIGMA_PACKAGES:
        package = "core+"
    return f"https://github.com/SigmaHQ/sigma/releases/latest/download/{quote(f'sigma_{package}.zip')}"


def _day(value):
    if isinstance(value, date):
        return value
    try:
        return datetime.strptime(str(value).replace("/", "-")[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def parse_sigma_rule(path: str, text: str) -> tuple | None:
    try:
        rule = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(rule, dict) or not rule.get("title") or not rule.get("id"):
        return None
    if str(rule.get("status") or "").lower() in {"deprecated", "unsupported"}:
        return None
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", str(rule["id"])):
        return None
    tags = [str(t).lower() for t in rule.get("tags") or [] if isinstance(t, str | int)]
    techniques = sorted(
        {
            t[7:].upper()
            for t in tags
            if t.startswith("attack.t") and TECHNIQUE.match(t[7:].upper())
        }
    )
    source = rule.get("logsource") if isinstance(rule.get("logsource"), dict) else {}
    fps = (
        rule.get("falsepositives")
        if isinstance(rule.get("falsepositives"), list)
        else []
    )
    author = rule.get("author")
    return (
        str(rule["id"]).lower(),
        str(rule["title"])[:200],
        (str(rule.get("status") or "")[:20] or None),
        (str(rule.get("level") or "")[:20] or None),
        clean(rule.get("description"), 2000),
        (str(source.get("product") or "")[:40] or None),
        (str(source.get("service") or "")[:60] or None),
        (str(source.get("category") or "")[:60] or None),
        techniques,
        path[:300],
        (str(author)[:200] if author else None),
        _day(rule.get("modified") or rule.get("date")),
        [str(f)[:200] for f in fps][:10],
        text[:20000],
    )


def parse_sigma(body: bytes, max_rules: int = 20000) -> list[tuple]:
    rules, total = {}, 0
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        for info in archive.infolist():
            if len(rules) >= max_rules:
                break
            if info.is_dir() or not info.filename.lower().endswith((".yml", ".yaml")):
                continue
            if info.file_size > 256 * 1024:
                continue
            total += info.file_size
            if total > 300 * 1024 * 1024:
                raise ValueError("Sigma package too large")
            row = parse_sigma_rule(
                info.filename, archive.read(info).decode("utf-8", "replace")
            )
            if row:
                rules[row[0]] = row
    return list(rules.values())


# ---------------------------------------------------------------- standards for the Knowledge Center

OWASP_TOP10 = "https://raw.githubusercontent.com/OWASP/Top10/master/2025/docs/en/"
OWASP_API = (
    "https://raw.githubusercontent.com/OWASP/API-Security/master/editions/2023/en/"
)
OWASP_ASVS = "https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/"
STANDARDS: dict[str, dict] = {
    "owasp_top10_2025": {
        "title": "OWASP Top 10:2025",
        "license": "CC BY-SA 4.0, OWASP Foundation",
        "category": "security_standards",
        "home": "https://owasp.org/Top10/",
        "media_type": "text/plain",
        "parts": [
            OWASP_TOP10 + f"{name}.md"
            for name in (
                "A01_2025-Broken_Access_Control",
                "A02_2025-Security_Misconfiguration",
                "A03_2025-Software_Supply_Chain_Failures",
                "A04_2025-Cryptographic_Failures",
                "A05_2025-Injection",
                "A06_2025-Insecure_Design",
                "A07_2025-Authentication_Failures",
                "A08_2025-Software_or_Data_Integrity_Failures",
                "A09_2025-Security_Logging_and_Alerting_Failures",
                "A10_2025-Mishandling_of_Exceptional_Conditions",
            )
        ],
    },
    "owasp_api_top10_2023": {
        "title": "OWASP API Security Top 10 (2023)",
        "license": "CC BY-SA 4.0, OWASP Foundation",
        "category": "security_standards",
        "home": "https://owasp.org/API-Security/",
        "media_type": "text/plain",
        "parts": [
            OWASP_API + f"{name}.md"
            for name in (
                "0xa1-broken-object-level-authorization",
                "0xa2-broken-authentication",
                "0xa3-broken-object-property-level-authorization",
                "0xa4-unrestricted-resource-consumption",
                "0xa5-broken-function-level-authorization",
                "0xa6-unrestricted-access-to-sensitive-business-flows",
                "0xa7-server-side-request-forgery",
                "0xa8-security-misconfiguration",
                "0xa9-improper-inventory-management",
                "0xaa-unsafe-consumption-of-apis",
            )
        ],
    },
    "owasp_asvs_5": {
        "title": "OWASP Application Security Verification Standard 5.0",
        "license": "CC BY-SA 4.0, OWASP Foundation",
        "category": "security_standards",
        "home": "https://owasp.org/www-project-application-security-verification-standard/",
        "media_type": "text/plain",
        "parts": [
            OWASP_ASVS + f"{name}.md"
            for name in (
                "0x10-V1-Encoding-and-Sanitization",
                "0x11-V2-Validation-and-Business-Logic",
                "0x12-V3-Web-Frontend-Security",
                "0x13-V4-API-and-Web-Service",
                "0x14-V5-File-Handling",
                "0x15-V6-Authentication",
                "0x16-V7-Session-Management",
                "0x17-V8-Authorization",
                "0x18-V9-Self-contained-Tokens",
                "0x19-V10-OAuth-and-OIDC",
                "0x20-V11-Cryptography",
                "0x21-V12-Secure-Communication",
                "0x22-V13-Configuration",
                "0x23-V14-Data-Protection",
                "0x24-V15-Secure-Coding-and-Architecture",
                "0x25-V16-Security-Logging-and-Error-Handling",
                "0x26-V17-WebRTC",
            )
        ],
    },
    "nist_csf_2": {
        "title": "NIST Cybersecurity Framework (CSF) 2.0",
        "license": "Public domain (U.S. Government work), NIST CSWP 29",
        "category": "security_standards",
        "home": "https://www.nist.gov/cyberframework",
        "media_type": "application/pdf",
        "parts": ["https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf"],
    },
    "nist_sp800_61r3": {
        "title": "NIST SP 800-61r3: Incident Response Recommendations",
        "license": "Public domain (U.S. Government work)",
        "category": "cyber_defense",
        "home": "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
        "media_type": "application/pdf",
        "parts": [
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf"
        ],
    },
}
STANDARD_LIMIT = 10 * 1024 * 1024


def fetch_standard(slug: str, opener=urlopen) -> tuple[str, bytes]:
    spec = STANDARDS[slug]
    if spec["media_type"] == "application/pdf":
        body = download(spec["parts"][0], opener, limit=STANDARD_LIMIT)
        if not body.startswith(b"%PDF-"):
            raise ValueError("not a PDF")
        return spec["media_type"], body
    sections = [
        f"{spec['title']}\nSource: {spec['home']}\nLicense: {spec['license']}\n"
    ]
    for url in spec["parts"]:
        text = download(url, opener, limit=2 * 1024 * 1024, timeout=60).decode(
            "utf-8", "replace"
        )
        sections.append(HTML_TAG.sub("", MARKDOWN_IMAGE.sub("", text)))
    body = "\n\n".join(sections).encode()
    if len(body) > STANDARD_LIMIT:
        raise ValueError("standard too large")
    return spec["media_type"], body


def refresh_standard(connection, slug: str, opener=urlopen) -> int:
    feed = f"std_{slug}"[:40]
    try:
        media_type, body = fetch_standard(slug, opener)
    except ERRORS as error:
        feed_failed(connection, feed, f"{type(error).__name__}: {error}")
        return -1
    with connection.transaction():
        connection.execute(
            """INSERT INTO kb_standards (slug, media_type, body, sha256, fetched_at)
               VALUES (%s, %s, %s, %s, now())
               ON CONFLICT (slug) DO UPDATE SET media_type = EXCLUDED.media_type, body = EXCLUDED.body,
                 sha256 = EXCLUDED.sha256, fetched_at = now()""",
            (slug, media_type, body, hashlib.sha256(body).hexdigest()),
        )
        # Entries counts the documents that were joined (chapters), not bytes.
        mark_fetched(connection, feed, len(STANDARDS[slug]["parts"]))
    return len(body)


# ---------------------------------------------------------------- NVD (opt-in, one CVE at a time)


def nvd_enabled() -> bool:
    return bool(os.getenv("NVD_API_KEY", "").strip()) or os.getenv(
        "NVD_ENABLED", ""
    ).strip().lower() in {
        "1",
        "true",
        "yes",
    }


def parse_nvd(cve: str, body: bytes) -> tuple:
    """One NVD API 2.0 answer -> an nvd_cve row (missing=True when NVD does not know the CVE)."""
    items = json.loads(body).get("vulnerabilities") or []
    item = next(
        (i.get("cve") or {} for i in items if (i.get("cve") or {}).get("id") == cve),
        None,
    )
    if not item:
        return (cve, "", None, None, None, None, [], [], None, None, None, True)
    description = next(
        (
            d.get("value")
            for d in item.get("descriptions") or []
            if d.get("lang") == "en"
        ),
        "",
    )
    score = severity = vector = version = None
    metrics = item.get("metrics") or {}
    for key, label in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key) or []
        entry = next(
            (e for e in entries if e.get("type") == "Primary"),
            entries[0] if entries else None,
        )
        if entry:
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or entry.get("baseSeverity")
            vector, version = data.get("vectorString"), label
            break
    cwes = sorted(
        {
            int(d["value"][4:])
            for w in item.get("weaknesses") or []
            for d in w.get("description") or []
            if str(d.get("value", "")).startswith("CWE-")
            and str(d["value"])[4:].isdigit()
        }
    )
    products = set()
    for config in item.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                parts = str(match.get("criteria") or "").split(":")
                if match.get("vulnerable") and len(parts) > 5:
                    products.add(f"{parts[3]}:{parts[4]}"[:120])
    return (
        cve,
        clean(description, 4000),
        float(score) if isinstance(score, int | float) else None,
        (str(severity)[:20] if severity else None),
        (str(vector)[:200] if vector else None),
        version,
        cwes,
        sorted(products)[:50],
        (str(item.get("vulnStatus"))[:40] if item.get("vulnStatus") else None),
        item.get("published"),
        item.get("lastModified"),
        False,
    )


NVD_COLUMNS = "cve, description, cvss, severity, vector, cvss_version, cwe, products, status, published, modified, missing"


def store_nvd(connection, row: tuple) -> None:
    connection.execute(
        f"""INSERT INTO nvd_cve ({NVD_COLUMNS}, fetched_at) VALUES ({", ".join(["%s"] * 12)}, now())
            ON CONFLICT (cve) DO UPDATE SET description = EXCLUDED.description, cvss = EXCLUDED.cvss,
              severity = EXCLUDED.severity, vector = EXCLUDED.vector, cvss_version = EXCLUDED.cvss_version,
              cwe = EXCLUDED.cwe, products = EXCLUDED.products, status = EXCLUDED.status,
              published = EXCLUDED.published, modified = EXCLUDED.modified, missing = EXCLUDED.missing,
              fetched_at = now()""",  # noqa: S608 - fixed column list
        row,
    )


def nvd_due(connection, limit: int) -> list[str]:
    """CVE IDs in any vulnerability register that NVD has not been asked about in the last week."""
    rows = connection.execute(
        """SELECT DISTINCT c FROM vulnerabilities, unnest(cve) AS c
           WHERE NOT EXISTS (SELECT 1 FROM nvd_cve n WHERE n.cve = c AND n.fetched_at > now() - interval '7 days')
           LIMIT %s""",
        (limit * 3,),
    ).fetchall()
    return [c for (c,) in rows if CVE.match(str(c))][:limit]


def refresh_nvd(connection, opener=urlopen, sleep=time.sleep) -> int:
    """Ask NVD about a few register CVEs per round, within its public rate limits
    (5 requests in 30 s without a key, 50 with one)."""
    if not nvd_enabled():
        return 0
    key = os.getenv("NVD_API_KEY", "").strip()
    headers = {"apiKey": key} if key else {}
    done = 0
    for cve in nvd_due(connection, 20 if key else 4):
        try:
            row = parse_nvd(
                cve,
                download(
                    NVD_URL + cve, opener, headers, limit=4 * 1024 * 1024, timeout=30
                ),
            )
        except HTTPError as error:
            if error.code in (403, 429, 503):
                feed_failed(connection, "nvd", f"HTTP {error.code}: rate limited")
                break
            feed_failed(connection, "nvd", f"HTTP {error.code}")
            continue
        except ERRORS as error:
            feed_failed(connection, "nvd", f"{type(error).__name__}: {error}")
            break
        store_nvd(connection, row)
        connection.commit()
        done += 1
        sleep(0.7 if key else 6.5)
    if done:
        total = connection.execute("SELECT count(*) FROM nvd_cve").fetchone()[0]
        mark_fetched(connection, "nvd", total)
    return done


# ---------------------------------------------------------------- refresh (one feed per worker round)


def refresh_attack(connection, opener=urlopen) -> int:
    try:
        return store_attack(connection, parse_attack(download(ATTACK_URL, opener)))
    except ERRORS as error:
        feed_failed(connection, "attack", f"{type(error).__name__}: {error}")
        return -1


def _store_table(connection, feed, table, columns, rows, minimum, version=None) -> int:
    if len(rows) < minimum:
        raise ValueError(f"download looks incomplete ({len(rows)} rows)")
    with connection.transaction():
        connection.execute("SET LOCAL statement_timeout = '120s'")
        replace(connection, table, columns, rows)
        mark_fetched(connection, feed, len(rows), version)
    return len(rows)


def refresh_capec(connection, opener=urlopen) -> int:
    try:
        rows = parse_capec(download(CAPEC_URL, opener))
        return _store_table(
            connection,
            "capec",
            "capec",
            (
                "id",
                "name",
                "description",
                "severity",
                "likelihood",
                "cwe",
                "techniques",
            ),
            rows,
            300,
        )
    except ERRORS as error:
        feed_failed(connection, "capec", f"{type(error).__name__}: {error}")
        return -1


def refresh_cwe(connection, opener=urlopen) -> int:
    try:
        rows = parse_cwe(download(CWE_URL, opener))
        return _store_table(
            connection,
            "cwe",
            "cwe",
            ("id", "name", "abstraction", "status", "description"),
            rows,
            300,
        )
    except (*ERRORS, zipfile.BadZipFile, csv.Error) as error:
        feed_failed(connection, "cwe", f"{type(error).__name__}: {error}")
        return -1


def refresh_d3fend(connection, opener=urlopen) -> int:
    try:
        rows = parse_d3fend(download(D3FEND_URL, opener))
        return _store_table(
            connection,
            "d3fend",
            "d3fend_countermeasures",
            ("technique", "countermeasure", "name", "tactic", "artifact"),
            rows,
            100,
        )
    except ERRORS as error:
        feed_failed(connection, "d3fend", f"{type(error).__name__}: {error}")
        return -1


SIGMA_COLUMNS = (
    "id",
    "title",
    "status",
    "level",
    "description",
    "product",
    "service",
    "category",
    "techniques",
    "path",
    "author",
    "modified",
    "false_positives",
    "body",
)


def refresh_sigma(connection, opener=urlopen) -> int:
    try:
        rows = parse_sigma(download(sigma_url(), opener))
        package = os.getenv("SIGMA_PACKAGE", "core+").strip().lower()
        return _store_table(
            connection, "sigma", "sigma_rules", SIGMA_COLUMNS, rows, 50, package
        )
    except (*ERRORS, zipfile.BadZipFile) as error:
        feed_failed(connection, "sigma", f"{type(error).__name__}: {error}")
        return -1


FEEDS: dict[str, dict] = {
    "attack": {
        "label": "MITRE ATT&CK Enterprise",
        "hours": 168,
        "refresh": refresh_attack,
    },
    "d3fend": {"label": "MITRE D3FEND", "hours": 168, "refresh": refresh_d3fend},
    "capec": {"label": "MITRE CAPEC", "hours": 168, "refresh": refresh_capec},
    "cwe": {"label": "MITRE CWE", "hours": 168, "refresh": refresh_cwe},
    "sigma": {
        "label": "SigmaHQ detection rules",
        "hours": 24,
        "refresh": refresh_sigma,
    },
}
for _slug, _spec in STANDARDS.items():
    FEEDS[f"std_{_slug}"[:40]] = {
        "label": _spec["title"],
        "hours": 720,
        "refresh": (
            lambda slug: (
                lambda connection, opener=urlopen: refresh_standard(
                    connection, slug, opener
                )
            )
        )(_slug),
    }
