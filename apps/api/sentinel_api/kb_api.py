"""Security knowledge for the web UI: ATT&CK techniques with their defences and detections, CVE and CWE
details, Sigma rules, search across all of it, and the standards library for the Knowledge Center.

Everything here reads what the intel worker downloaded; the API never calls outside services.
"""

import re
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from psycopg.rows import dict_row

from . import knowledge, mitre
from . import security_kb as kb
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/kb",
    tags=["knowledge-bases"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CWE = re.compile(r"^(?:CWE-)?(\d{1,5})$")
SIGMA_ID = re.compile(r"^[0-9a-f-]{36}$")
SEARCH_TERM = re.compile(r"[^\w .\-]+", re.UNICODE)


def rows(cursor, sql: str, params=()) -> list[dict]:
    return cursor.execute(sql, params).fetchall()


def attack_link(technique: str) -> str:
    return mitre.SOURCE_URL + technique.replace(".", "/")


@router.get("/techniques/{technique}")
def technique(technique: str, member: Member) -> dict:
    """One ATT&CK technique with everything that helps defend against it or test for it."""
    tid = technique.strip().upper()
    if not mitre.TECHNIQUE_ID.match(tid):
        raise HTTPException(422, {"code": "invalid_technique"})
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        replaced = cursor.execute(
            "SELECT new FROM attack_revoked WHERE old = %s", (tid,)
        ).fetchone()
        if replaced:
            return {"revoked": True, "id": tid, "replaced_by": replaced["new"]}
        found = cursor.execute(
            """SELECT id, name, description, tactics, platforms, parent, modified
               FROM attack_techniques WHERE id = %s""",
            (tid,),
        ).fetchone()
        if not found:
            offline = mitre.TECHNIQUES.get(tid)
            if not offline:
                raise HTTPException(404, {"code": "unknown_technique"})
            found = {
                "id": tid,
                "name": offline[0],
                "description": "",
                "tactics": list(offline[1]),
                "platforms": [],
                "parent": None,
                "modified": None,
            }
        children = [
            r[0]
            for r in connection.execute(
                "SELECT id FROM attack_techniques WHERE parent = %s", (tid,)
            ).fetchall()
        ]
        # Rules and countermeasures for the parent apply to a sub-technique, and a parent's view
        # includes those written for its sub-techniques.
        family = [tid, *([found["parent"]] if found["parent"] else []), *children]
        result = {
            **found,
            "url": attack_link(tid),
            "tactic_names": dict(
                connection.execute(
                    "SELECT id, name FROM attack_tactics WHERE id = ANY(%s)",
                    (found["tactics"],),
                ).fetchall()
            ),
            "parent_name": (
                connection.execute(
                    "SELECT name FROM attack_techniques WHERE id = %s",
                    (found["parent"],),
                ).fetchone()
                or [None]
            )[0]
            if found["parent"]
            else None,
            "subtechniques": rows(
                cursor,
                "SELECT id, name FROM attack_techniques WHERE parent = %s ORDER BY id",
                (tid,),
            ),
            # Blue team: what to do about it
            "mitigations": rows(
                cursor,
                """SELECT m.id, m.name, tm.note FROM attack_technique_mitigations tm
                   JOIN attack_mitigations m ON m.id = tm.mitigation
                   WHERE tm.technique = %s ORDER BY m.id""",
                (tid,),
            ),
            "d3fend": rows(
                cursor,
                """SELECT DISTINCT ON (countermeasure) countermeasure AS id, name, tactic, artifact, technique
                   FROM d3fend_countermeasures WHERE technique = ANY(%s)
                   ORDER BY countermeasure, technique DESC LIMIT 100""",
                (family,),
            ),
            "sigma": rows(
                cursor,
                """SELECT id, title, level, status, product, service, category FROM sigma_rules
                   WHERE techniques && %s
                   ORDER BY array_position(ARRAY['critical','high','medium','low','informational'], level), title
                   LIMIT 100""",
                (family,),
            ),
            "sigma_total": connection.execute(
                "SELECT count(*) FROM sigma_rules WHERE techniques && %s", (family,)
            ).fetchone()[0],
            # Red team: how attackers do it and which weaknesses it relies on
            "capec": rows(
                cursor,
                """SELECT id, name, severity, likelihood, cwe FROM capec
                   WHERE techniques && %s ORDER BY id LIMIT 50""",
                (family,),
            ),
            "groups": rows(
                cursor,
                """SELECT g.id, g.name, g.aliases FROM attack_group_techniques gt
                   JOIN attack_groups g ON g.id = gt.group_id
                   WHERE gt.technique = %s ORDER BY g.name LIMIT 60""",
                (tid,),
            ),
            "groups_total": connection.execute(
                "SELECT count(*) FROM attack_group_techniques WHERE technique = %s",
                (tid,),
            ).fetchone()[0],
            "incidents": connection.execute(
                """SELECT count(*) FROM incidents WHERE org_id = %s AND techniques && %s""",
                (member.org_id, [tid]),
            ).fetchone()[0],
        }
    return result


@router.get("/sigma/{rule_id}")
def sigma_rule(rule_id: str, member: Member) -> dict:
    rid = rule_id.strip().lower()
    if not SIGMA_ID.match(rid):
        raise HTTPException(422, {"code": "invalid_rule"})
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        rule = cursor.execute(
            """SELECT id, title, status, level, description, product, service, category, techniques, path,
                      author, modified, false_positives, body FROM sigma_rules WHERE id = %s""",
            (rid,),
        ).fetchone()
    if not rule:
        raise HTTPException(404, {"code": "unknown_rule"})
    return {
        **rule,
        "url": f"https://github.com/SigmaHQ/sigma/blob/master/{rule['path']}",
        "license": "Detection Rule License (DRL) 1.1",
    }


def cwe_id(value: str) -> int:
    match = CWE.match(value.strip().upper())
    if not match:
        raise HTTPException(422, {"code": "invalid_cwe"})
    return int(match.group(1))


@router.get("/cwe/{weakness}")
def weakness(weakness: str, member: Member) -> dict:
    number = cwe_id(weakness)
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        found = cursor.execute(
            "SELECT id, name, abstraction, status, description FROM cwe WHERE id = %s",
            (number,),
        ).fetchone()
        patterns = rows(
            cursor,
            "SELECT id, name, severity, techniques FROM capec WHERE %s = ANY(cwe) ORDER BY id LIMIT 50",
            (number,),
        )
    if not found and not patterns:
        raise HTTPException(404, {"code": "unknown_cwe"})
    return {
        "id": number,
        "name": found["name"] if found else None,
        "abstraction": found["abstraction"] if found else None,
        "description": found["description"] if found else "",
        "url": f"https://cwe.mitre.org/data/definitions/{number}.html",
        "capec": patterns,
        "techniques": sorted({t for p in patterns for t in p["techniques"]}),
    }


@router.get("/cve/{cve}")
def vulnerability(cve: str, member: Member) -> dict:
    """A CVE as the knowledge bases see it: NVD details, CISA KEV, EPSS, its weaknesses, the attack
    patterns that exploit them and the ATT&CK techniques those map to."""
    cid = cve.strip().upper()
    if not CVE.match(cid):
        raise HTTPException(422, {"code": "invalid_cve"})
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        nvd = cursor.execute(
            """SELECT description, cvss, severity, vector, cvss_version, cwe, products, status, published,
                      modified, fetched_at, missing FROM nvd_cve WHERE cve = %s""",
            (cid,),
        ).fetchone()
        kev = cursor.execute(
            "SELECT vendor, product, name, date_added, due_date, ransomware FROM kev WHERE cve = %s",
            (cid,),
        ).fetchone()
        epss = cursor.execute(
            "SELECT score, percentile FROM epss WHERE cve = %s", (cid,)
        ).fetchone()
        worker = connection.execute(
            "SELECT nvd FROM intel_status WHERE id = 1"
        ).fetchone()
        own = rows(
            cursor,
            """SELECT id, title, severity, status, cwe FROM vulnerabilities
               WHERE org_id = %s AND %s = ANY(cve) ORDER BY title LIMIT 20""",
            (member.org_id, cid),
        )
        weaknesses = set(nvd["cwe"] if nvd else [])
        for item in own:
            if item.get("cwe") and CWE.match(str(item["cwe"]).upper()):
                weaknesses.add(int(CWE.match(str(item["cwe"]).upper()).group(1)))
        cwes = rows(
            cursor,
            "SELECT id, name FROM cwe WHERE id = ANY(%s::int[]) ORDER BY id",
            (sorted(weaknesses),),
        )
        patterns = rows(
            cursor,
            "SELECT id, name, severity, techniques FROM capec WHERE cwe && %s::int[] ORDER BY id LIMIT 30",
            (sorted(weaknesses),),
        )
        techniques = sorted({t for p in patterns for t in p["techniques"]})
        named = rows(
            cursor,
            "SELECT id, name FROM attack_techniques WHERE id = ANY(%s) ORDER BY id",
            (techniques,),
        )
    return {
        "id": cid,
        "nvd": nvd if nvd and not nvd["missing"] else None,
        "nvd_enabled": bool(worker and worker[0]),
        "kev": kev,
        "epss": epss,
        "cwe": [{**c, "known": True} for c in cwes]
        + [
            {"id": w, "name": None, "known": False}
            for w in sorted(weaknesses - {c["id"] for c in cwes})
        ],
        "capec": patterns,
        "techniques": named,
        "registered": own,
        "links": {
            "nvd": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "cve": f"https://www.cve.org/CVERecord?id={cid}",
        },
    }


@router.get("/search")
def search(
    member: Member,
    q: Annotated[str, Query(min_length=2, max_length=80)],
) -> dict:
    """Find techniques, groups, weaknesses, attack patterns and detection rules by ID or name."""
    term = SEARCH_TERM.sub(" ", q).strip()
    if len(term) < 2:
        raise HTTPException(422, {"code": "invalid_query"})
    like = f"%{term.replace('%', '').replace('_', ' ')}%"
    upper = term.upper()
    number = (
        int(m.group(1))
        if (m := re.match(r"^(?:CWE-|CAPEC-)?(\d{1,5})$", upper))
        else None
    )
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return {
            "query": term,
            "techniques": rows(
                cursor,
                """SELECT id, name, tactics, parent FROM attack_techniques
                   WHERE id = %s OR name ILIKE %s ORDER BY (id = %s) DESC, parent NULLS FIRST, id LIMIT 25""",
                (upper, like, upper),
            ),
            "groups": rows(
                cursor,
                """SELECT id, name, aliases FROM attack_groups
                   WHERE id = %s OR name ILIKE %s OR array_to_string(aliases, ' ') ILIKE %s
                   ORDER BY name LIMIT 15""",
                (upper, like, like),
            ),
            "mitigations": rows(
                cursor,
                "SELECT id, name FROM attack_mitigations WHERE id = %s OR name ILIKE %s ORDER BY id LIMIT 15",
                (upper, like),
            ),
            "cwe": rows(
                cursor,
                "SELECT id, name FROM cwe WHERE id = %s OR name ILIKE %s ORDER BY id LIMIT 15",
                (number, like),
            ),
            "capec": rows(
                cursor,
                "SELECT id, name, techniques FROM capec WHERE id = %s OR name ILIKE %s ORDER BY id LIMIT 15",
                (number, like),
            ),
            "sigma": rows(
                cursor,
                """SELECT id, title, level, techniques FROM sigma_rules
                   WHERE title ILIKE %s OR %s = ANY(techniques) ORDER BY title LIMIT 25""",
                (like, upper),
            ),
            "countermeasures": rows(
                cursor,
                """SELECT countermeasure AS id, min(name) AS name, min(tactic) AS tactic,
                          array_agg(DISTINCT technique ORDER BY technique) AS techniques
                   FROM d3fend_countermeasures WHERE name ILIKE %s
                   GROUP BY countermeasure ORDER BY 2 LIMIT 15""",
                (like,),
            ),
        }


@router.get("/standards")
def standards(member: Member) -> dict:
    """Freely licensed standards the worker downloaded, and whether this organization imported each one."""
    with connect_postgres() as connection:
        stored = {
            slug: (media_type, size, digest, fetched)
            for slug, media_type, size, digest, fetched in connection.execute(
                "SELECT slug, media_type, octet_length(body), sha256, fetched_at FROM kb_standards"
            ).fetchall()
        }
        imported = dict(
            connection.execute(
                """SELECT sha256, id FROM knowledge_documents WHERE org_id = %s AND sha256 = ANY(%s)""",
                (member.org_id, [v[2] for v in stored.values()]),
            ).fetchall()
        )
    return {
        "standards": [
            {
                "slug": slug,
                "title": spec["title"],
                "license": spec["license"],
                "category": spec["category"],
                "url": spec["home"],
                "available": slug in stored,
                "media_type": stored[slug][0] if slug in stored else spec["media_type"],
                "size_bytes": stored[slug][1] if slug in stored else None,
                "fetched_at": stored[slug][3] if slug in stored else None,
                "document_id": str(imported[stored[slug][2]])
                if slug in stored and stored[slug][2] in imported
                else None,
            }
            for slug, spec in kb.STANDARDS.items()
        ],
        "role": member.role,
    }


@router.post("/standards/{slug}/import", status_code=202)
async def import_standard(
    slug: str, member: Admin, background: BackgroundTasks
) -> dict:
    """Copy a downloaded standard into this organization's Knowledge Center through the normal upload
    pipeline: sandboxed parsing, prompt-injection screening, chunking and embedding."""
    spec = kb.STANDARDS.get(slug)
    if not spec:
        raise HTTPException(404, {"code": "unknown_standard"})
    with connect_postgres() as connection:
        row = connection.execute(
            "SELECT media_type, body FROM kb_standards WHERE slug = %s", (slug,)
        ).fetchone()
    if not row:
        raise HTTPException(409, {"code": "not_downloaded"})
    media_type, body = row[0], bytes(row[1])
    filename = f"{slug}.pdf" if media_type == "application/pdf" else f"{slug}.txt"
    created = await run_in_threadpool(
        knowledge.store_document,
        member,
        filename,
        spec["title"],
        spec["category"],
        media_type,
        body,
    )
    background.add_task(
        knowledge.embed_document, member.org_id, member.actor_id, UUID(created["id"])
    )
    return created
