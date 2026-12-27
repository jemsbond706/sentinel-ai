"""Blue Team: defensive coverage and analytical attack chains, computed from what Nazar already knows.

Two read-only views, both scoped to the member's organization and built from existing tables -- no new
storage, no device is ever contacted:

* coverage   -- for a fixed catalogue of SOC / security-control categories (firewall, DPI/IDS-IPS, endpoint,
               SIEM & log collection, WAF, web/DNS proxy, e-mail security, vulnerability management, identity/MFA,
               backup, network segmentation, device monitoring) report a status (healthy / partial / missing /
               unknown) with the evidence behind it and what to do next, plus a live rollup of every device class
               and the state of the defensive devices (firewalls, DPI/IDS, sensors) themselves.
* chains     -- group recent security events by attacker into ordered kill-chain sequences (recon -> access ->
               execution -> command-and-control -> lateral movement -> exfiltration -> impact), so an analyst
               reads the story of an intrusion rather than a flat list, with a phase funnel over the whole window.

The point of both is request (2) and (7): monitor every SOC system and every kind of device, and tie the raw
events into analytical chains. Everything is derived from monitoring, syslog-derived security events, the
analyzer heartbeat, vulnerabilities and device profiles; nothing here is fabricated.
"""

from __future__ import annotations

import re
from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row

from .auth import BoundedBodyRoute, no_cache
from .inventory import Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/defense",
    tags=["defense"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)


def unavailable(error: psycopg.Error) -> HTTPException:
    return HTTPException(503, "Service temporarily unavailable")


# Windows, all bounded.
EVENT_WINDOW_DAYS = 7
ACTIVE_LOG_MINUTES = 60
CHAIN_WINDOW_DAYS = 7
CHAIN_MAX_ATTACKERS = 15
CHAIN_MAX_STEPS = 400

Status = Literal["healthy", "partial", "missing", "unknown"]

# ---------------------------------------------------------------------------
# Kill-chain phases for analytical chains. Ordered; rank is the position.
# ---------------------------------------------------------------------------
PHASES: tuple[tuple[str, str], ...] = (
    ("recon", "Reconnaissance"),
    ("access", "Initial access"),
    ("credential", "Credential access"),
    ("execution", "Execution / exploitation"),
    ("malware", "Malware"),
    ("c2", "Command & control"),
    ("lateral", "Lateral movement"),
    ("collection", "Collection"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
)
PHASE_RANK = {key: i for i, (key, _) in enumerate(PHASES)}
SEVERITY_RANK = {"information": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Keyword -> phase. Matched against "category name action vendor", lowercased. First hit wins, in list order,
# so more specific terms come before general ones.
PHASE_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("ransomware", "impact"),
    ("ransom", "impact"),
    ("ddos", "impact"),
    ("dos", "impact"),
    ("flood", "impact"),
    ("wiper", "impact"),
    ("defac", "impact"),
    ("exfil", "exfiltration"),
    ("data leak", "exfiltration"),
    ("data-leak", "exfiltration"),
    ("tunnel", "exfiltration"),
    ("dns tunnel", "exfiltration"),
    ("upload", "collection"),
    ("harvest", "collection"),
    ("collection", "collection"),
    ("lateral", "lateral"),
    ("psexec", "lateral"),
    ("pass-the", "lateral"),
    ("smb", "lateral"),
    ("rdp", "lateral"),
    ("beacon", "c2"),
    ("command and control", "c2"),
    ("command-and-control", "c2"),
    ("c2", "c2"),
    ("c&c", "c2"),
    ("callback", "c2"),
    ("botnet", "c2"),
    ("trojan", "malware"),
    ("virus", "malware"),
    ("malware", "malware"),
    ("worm", "malware"),
    ("backdoor", "malware"),
    ("spyware", "malware"),
    ("rootkit", "malware"),
    ("exploit", "execution"),
    ("injection", "execution"),
    ("sqli", "execution"),
    ("sql inject", "execution"),
    ("xss", "execution"),
    ("rce", "execution"),
    ("remote code", "execution"),
    ("overflow", "execution"),
    ("shellcode", "execution"),
    ("web attack", "execution"),
    ("brute", "credential"),
    ("brute-force", "credential"),
    ("brute force", "credential"),
    ("credential", "credential"),
    ("password", "credential"),
    ("login fail", "credential"),
    ("auth fail", "credential"),
    ("authentication fail", "credential"),
    ("phish", "access"),
    ("spam", "access"),
    ("brute login", "access"),
    ("unauthorized", "access"),
    ("intrusion", "access"),
    ("brute-login", "access"),
    ("recon", "recon"),
    ("scan", "recon"),
    ("probe", "recon"),
    ("sweep", "recon"),
    ("enumerat", "recon"),
    ("portscan", "recon"),
    ("port scan", "recon"),
)


# Pre-compiled word-boundary patterns, so "rce" does not match inside "force" and "dos" not inside "windows".
_PHASE_MATCHERS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])"), phase)
    for word, phase in PHASE_KEYWORDS
)


def phase_of(text: str) -> str | None:
    """Best-effort kill-chain phase for one event, from free-text category/name. None when nothing matches."""
    low = text.lower()
    for matcher, phase in _PHASE_MATCHERS:
        if matcher.search(low):
            return phase
    return None


# ---------------------------------------------------------------------------
# Control catalogue. Each control is classified from the gathered signals by a pure function. Keeping the logic
# pure (no DB) means it is unit-tested directly, the way the assessment checks are.
# ---------------------------------------------------------------------------
# Event families a control "reports" -- an ILIKE pattern list matched against "category name vendor".
CONTROL_EVENT_PATTERNS: dict[str, tuple[str, ...]] = {
    "firewall": (
        "firewall",
        "fortigate",
        "palo alto",
        "pan-os",
        "asa",
        "checkpoint",
        "pfsense",
        "iptables",
    ),
    "dpi_ids": (
        "ids",
        "ips",
        "intrusion",
        "suricata",
        "snort",
        "dpi",
        "signature",
        "deep packet",
    ),
    "waf": ("waf", "modsec", "web application firewall", "owasp"),
    "proxy_dns": (
        "proxy",
        "url filter",
        "web filter",
        "dns filter",
        "squid",
        "umbrella",
        "content filter",
    ),
    "email_security": (
        "spam",
        "phish",
        "mail",
        "smtp",
        "proofpoint",
        "mimecast",
        "antispam",
    ),
    "endpoint": (
        "endpoint",
        "edr",
        "defender",
        "crowdstrike",
        "sentinelone",
        "antivirus",
        "epp",
    ),
}


def gather(connection, org_id) -> dict:
    """Collect every signal the coverage view needs, in one scoped pass."""
    with connection.cursor(row_factory=dict_row) as cur:
        analyzer = cur.execute(
            """SELECT heartbeat_at, processed,
                      extract(epoch FROM clock_timestamp() - heartbeat_at)::int AS age
               FROM analyzer_status WHERE id = 1"""
        ).fetchone()
        sources = cur.execute(
            """SELECT count(*) AS total,
                      count(*) FILTER (WHERE last_seen > now() - make_interval(mins => %s)) AS active
               FROM syslog_sources WHERE org_id = %s""",
            (ACTIVE_LOG_MINUTES, org_id),
        ).fetchone()
        # Event counts per control family over the window.
        events = {}
        for key, patterns in CONTROL_EVENT_PATTERNS.items():
            row = cur.execute(
                """SELECT count(*) AS n, max(occurred_at) AS last_at
                   FROM security_events
                   WHERE org_id = %s AND occurred_at > now() - make_interval(days => %s)
                     AND lower(coalesce(category, '') || ' ' || name || ' ' || coalesce(vendor, '')) LIKE ANY(%s)""",
                (org_id, EVENT_WINDOW_DAYS, [f"%{p}%" for p in patterns]),
            ).fetchone()
            events[key] = {"count": row["n"], "last_at": row["last_at"]}
        total_events = cur.execute(
            """SELECT count(*) AS n FROM security_events
               WHERE org_id = %s AND occurred_at > now() - make_interval(days => %s)""",
            (org_id, EVENT_WINDOW_DAYS),
        ).fetchone()["n"]
        vulns = cur.execute(
            """SELECT count(*) AS total,
                      count(*) FILTER (WHERE status IN ('open', 'in_progress')) AS open,
                      count(*) FILTER (WHERE status IN ('open', 'in_progress')
                                       AND severity IN ('critical', 'high')) AS severe,
                      count(*) FILTER (WHERE status IN ('open', 'in_progress') AND due_at < now()) AS overdue
               FROM vulnerabilities WHERE org_id = %s""",
            (org_id,),
        ).fetchone()
        collectors = cur.execute(
            """SELECT count(*) AS total,
                      count(*) FILTER (WHERE last_seen_at > now() - interval '15 minutes') AS active
               FROM collector_agents WHERE org_id = %s""",
            (org_id,),
        ).fetchone()
        policy = cur.execute(
            "SELECT mode FROM ai_firewall_policy WHERE org_id = %s", (org_id,)
        ).fetchone()
        ai_assets = cur.execute(
            "SELECT count(*) AS n FROM ai_assets WHERE org_id = %s", (org_id,)
        ).fetchone()["n"]
        # Device profiles: facts rollup and device-class / defensive-device status.
        devices = cur.execute(
            """SELECT a.id, a.name, host(a.address) AS address,
                      coalesce(p.device_class, 'unknown') AS device_class, p.facts,
                      latest.reachable, latest.observed_at
               FROM assets a
               LEFT JOIN device_profiles p ON p.org_id = a.org_id AND p.asset_id = a.id
               LEFT JOIN LATERAL (
                   SELECT reachable, observed_at FROM monitoring_samples
                   WHERE org_id = a.org_id AND asset_id = a.id AND scheduled
                   ORDER BY observed_at DESC LIMIT 1
               ) latest ON true
               WHERE a.org_id = %s ORDER BY a.address""",
            (org_id,),
        ).fetchall()
    return {
        "analyzer": analyzer,
        "sources": sources,
        "events": events,
        "total_events": total_events,
        "vulns": vulns,
        "collectors": collectors,
        "policy": policy["mode"] if policy else None,
        "ai_assets": ai_assets,
        "devices": devices,
    }


DEFENSIVE_CLASSES = ("firewall", "network")


def device_summary(devices: list[dict]) -> dict:
    """Per-device-class up/down rollup, and the list of defensive devices with their live state."""
    rollup: dict[str, dict] = {}
    defensive = []
    for d in devices:
        cls = d["device_class"] or "unknown"
        bucket = rollup.setdefault(cls, {"total": 0, "up": 0, "down": 0, "unknown": 0})
        bucket["total"] += 1
        if d["reachable"] is True:
            bucket["up"] += 1
            state = "up"
        elif d["reachable"] is False:
            bucket["down"] += 1
            state = "down"
        else:
            bucket["unknown"] += 1
            state = "unknown"
        if cls in DEFENSIVE_CLASSES:
            defensive.append(
                {
                    "name": d["name"],
                    "address": d["address"],
                    "device_class": cls,
                    "state": state,
                    "observed_at": d["observed_at"],
                }
            )
    classes = [
        {"device_class": cls, **vals}
        for cls, vals in sorted(rollup.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
    ]
    return {"classes": classes, "defensive": defensive}


def fact_rollup(devices: list[dict]) -> dict:
    """Count, across profiled assets, how many have / lack each protective fact relevant to a control."""
    out = {
        k: {"yes": 0, "no": 0}
        for k in ("edr", "mfa_admin", "backup", "segmented", "logging")
    }
    for d in devices:
        facts = d.get("facts") or {}
        for key in out:
            val = facts.get(key)
            if val is True:
                out[key]["yes"] += 1
            elif val is False:
                out[key]["no"] += 1
    return out


def control(key: str, status: Status, evidence: list[str], recommend: bool) -> dict:
    return {"key": key, "status": status, "evidence": evidence, "recommend": recommend}


def classify(signals: dict) -> list[dict]:
    """The control catalogue, classified from signals. Pure: no DB, so it is unit-tested directly."""
    ev = signals["events"]
    dev = device_summary(signals["devices"])
    facts = fact_rollup(signals["devices"])
    classes = {c["device_class"]: c for c in dev["classes"]}
    fw = classes.get("firewall", {"total": 0, "up": 0})
    out: list[dict] = []

    # 1. Firewall.
    fw_events = ev["firewall"]["count"]
    if fw["total"] and fw_events:
        out.append(
            control(
                "firewall",
                "healthy",
                [
                    f"{fw['total']} firewall device(s), {fw['up']} up",
                    f"{fw_events} firewall log event(s) in {EVENT_WINDOW_DAYS}d",
                ],
                False,
            )
        )
    elif fw["total"] or fw_events:
        out.append(
            control(
                "firewall",
                "partial",
                ([f"{fw['total']} firewall device(s) monitored"] if fw["total"] else [])
                + (
                    [f"{fw_events} firewall event(s)"]
                    if fw_events
                    else ["no firewall logs reaching the SIEM"]
                ),
                True,
            )
        )
    else:
        out.append(
            control(
                "firewall",
                "missing",
                ["no firewall device monitored and no firewall logs"],
                True,
            )
        )

    # 2. DPI / IDS / IPS.
    ids = ev["dpi_ids"]["count"]
    out.append(
        control(
            "dpi_ids",
            "healthy" if ids else "unknown",
            [f"{ids} IDS/IPS/DPI event(s) in {EVENT_WINDOW_DAYS}d"]
            if ids
            else [
                "no IDS/IPS/DPI events seen -- is deep-packet inspection forwarding alerts?"
            ],
            not ids,
        )
    )

    # 3. Endpoint protection (EDR / antivirus).
    endpoint_events = ev["endpoint"]["count"]
    edr = facts["edr"]
    if endpoint_events or edr["yes"]:
        status: Status = (
            "healthy"
            if not edr["no"] and (endpoint_events or edr["yes"])
            else "partial"
        )
        out.append(
            control(
                "endpoint",
                status,
                (
                    [f"{edr['yes']} host(s) with EDR, {edr['no']} without"]
                    if (edr["yes"] or edr["no"])
                    else []
                )
                + ([f"{endpoint_events} endpoint event(s)"] if endpoint_events else []),
                bool(edr["no"]),
            )
        )
    else:
        out.append(
            control(
                "endpoint",
                "unknown",
                ["no endpoint-protection signal (facts or events)"],
                True,
            )
        )

    # 4. SIEM & log collection -- the backbone that feeds everything else.
    analyzer = signals["analyzer"]
    srcs = signals["sources"]
    online = bool(analyzer and analyzer["age"] is not None and analyzer["age"] < 120)
    if online and srcs["active"]:
        out.append(
            control(
                "siem_logging",
                "healthy",
                [
                    f"analyzer online, {srcs['active']}/{srcs['total']} source(s) active",
                    f"{signals['total_events']} event(s) ingested in {EVENT_WINDOW_DAYS}d",
                ],
                False,
            )
        )
    elif srcs["total"] or (analyzer and analyzer["heartbeat_at"]):
        out.append(
            control(
                "siem_logging",
                "partial",
                (
                    [f"{srcs['active']}/{srcs['total']} source(s) active"]
                    if srcs["total"]
                    else ["no log sources registered"]
                )
                + (["analyzer offline"] if not online else []),
                True,
            )
        )
    else:
        out.append(
            control("siem_logging", "missing", ["no log collection configured"], True)
        )

    # 5. WAF.
    waf = ev["waf"]["count"]
    out.append(
        control(
            "waf",
            "healthy" if waf else "unknown",
            [f"{waf} WAF event(s) in {EVENT_WINDOW_DAYS}d"]
            if waf
            else ["no web-application-firewall events seen"],
            not waf,
        )
    )

    # 6. Web / DNS proxy filtering.
    proxy = ev["proxy_dns"]["count"]
    out.append(
        control(
            "proxy_dns",
            "healthy" if proxy else "unknown",
            [f"{proxy} proxy / URL-filter event(s)"]
            if proxy
            else ["no web/DNS filtering events seen"],
            not proxy,
        )
    )

    # 7. E-mail security.
    mail = ev["email_security"]["count"]
    out.append(
        control(
            "email_security",
            "healthy" if mail else "unknown",
            [f"{mail} mail-security event(s)"]
            if mail
            else ["no e-mail security events seen"],
            not mail,
        )
    )

    # 8. Vulnerability management.
    v = signals["vulns"]
    if v["total"]:
        status = "partial" if v["overdue"] else "healthy"
        out.append(
            control(
                "vuln_mgmt",
                status,
                [f"{v['open']} open ({v['severe']} severe), {v['overdue']} overdue"],
                bool(v["overdue"]),
            )
        )
    else:
        out.append(
            control(
                "vuln_mgmt",
                "unknown",
                ["no vulnerability data -- is scanning running?"],
                True,
            )
        )

    # 9. Identity / MFA for admins.
    mfa = facts["mfa_admin"]
    if mfa["yes"] or mfa["no"]:
        out.append(
            control(
                "mfa_identity",
                "partial" if mfa["no"] else "healthy",
                [f"{mfa['yes']} asset(s) with admin MFA, {mfa['no']} without"],
                bool(mfa["no"]),
            )
        )
    else:
        out.append(
            control(
                "mfa_identity",
                "unknown",
                ["admin-MFA not recorded on any profile"],
                True,
            )
        )

    # 10. Backup & recovery.
    bk = facts["backup"]
    if bk["yes"] or bk["no"]:
        out.append(
            control(
                "backup",
                "partial" if bk["no"] else "healthy",
                [f"{bk['yes']} asset(s) with backup, {bk['no']} without"],
                bool(bk["no"]),
            )
        )
    else:
        out.append(
            control("backup", "unknown", ["backup not recorded on any profile"], True)
        )

    # 11. Network segmentation.
    seg = facts["segmented"]
    if seg["yes"] or seg["no"]:
        out.append(
            control(
                "segmentation",
                "partial" if seg["no"] else "healthy",
                [f"{seg['yes']} asset(s) segmented, {seg['no']} flat"],
                bool(seg["no"]),
            )
        )
    else:
        out.append(
            control("segmentation", "unknown", ["segmentation not recorded"], True)
        )

    # 12. Device monitoring / uptime.
    col = signals["collectors"]
    total_dev = sum(c["total"] for c in dev["classes"])
    down = sum(c["down"] for c in dev["classes"])
    if total_dev:
        status = "partial" if down else "healthy"
        out.append(
            control(
                "device_monitoring",
                status,
                [
                    f"{total_dev} device(s) across {len(dev['classes'])} class(es), {down} down",
                    f"{col['active']}/{col['total']} collector(s) active",
                ],
                bool(down),
            )
        )
    else:
        out.append(
            control("device_monitoring", "unknown", ["no devices monitored"], True)
        )

    return out


SCORE = {"healthy": 0, "partial": 1, "unknown": 1, "missing": 2}


def coverage_score(controls: list[dict]) -> int:
    """0-100 coverage score: full marks when every control is healthy."""
    if not controls:
        return 0
    worst = len(controls) * 2
    lost = sum(SCORE[c["status"]] for c in controls)
    return max(0, round(100 * (1 - lost / worst)))


@router.get("/coverage")
def coverage(member: Member) -> dict:
    try:
        with connect_postgres() as connection:
            signals = gather(connection, member.org_id)
    except psycopg.Error as error:
        raise unavailable() from error
    controls = classify(signals)
    dev = device_summary(signals["devices"])
    counts = {
        s: sum(1 for c in controls if c["status"] == s)
        for s in ("healthy", "partial", "missing", "unknown")
    }
    return {
        "controls": controls,
        "score": coverage_score(controls),
        "counts": counts,
        "devices": dev,
        "window_days": EVENT_WINDOW_DAYS,
        "role": member.role,
    }


def build_chains(rows: list[dict]) -> list[dict]:
    """Group attack events by attacker into ordered kill-chain steps. Pure, so it is unit-tested directly.

    rows: security events, newest or oldest first, each with src_ip, occurred_at, name, category, severity,
    dst_ip, subject, action.
    """
    by_attacker: dict[str, dict] = {}
    for r in rows:
        attacker = r.get("src_ip")
        if not attacker:
            continue
        phase = phase_of(
            f"{r.get('category') or ''} {r.get('name') or ''} {r.get('action') or ''}"
        )
        if phase is None:
            continue
        chain = by_attacker.setdefault(
            attacker,
            {
                "attacker": attacker,
                "country": r.get("src_country"),
                "steps": {},
                "targets": set(),
                "events": 0,
                "worst": "low",
                "first_at": r["occurred_at"],
                "last_at": r["occurred_at"],
            },
        )
        chain["events"] += 1
        chain["first_at"] = min(chain["first_at"], r["occurred_at"])
        chain["last_at"] = max(chain["last_at"], r["occurred_at"])
        if r.get("dst_ip"):
            chain["targets"].add(r["dst_ip"])
        elif r.get("subject"):
            chain["targets"].add(r["subject"])
        if SEVERITY_RANK.get(r.get("severity"), 0) > SEVERITY_RANK.get(
            chain["worst"], 0
        ):
            chain["worst"] = r["severity"]
        step = chain["steps"].setdefault(
            phase,
            {
                "phase": phase,
                "count": 0,
                "first_at": r["occurred_at"],
                "last_at": r["occurred_at"],
                "example": r.get("name"),
            },
        )
        step["count"] += 1
        step["first_at"] = min(step["first_at"], r["occurred_at"])
        step["last_at"] = max(step["last_at"], r["occurred_at"])

    chains = []
    for chain in by_attacker.values():
        steps = sorted(
            chain["steps"].values(),
            key=lambda s: (PHASE_RANK[s["phase"]], s["first_at"]),
        )
        chains.append(
            {
                "attacker": chain["attacker"],
                "country": chain["country"],
                "events": chain["events"],
                "worst": chain["worst"],
                "first_at": chain["first_at"],
                "last_at": chain["last_at"],
                "targets": sorted(chain["targets"])[:8],
                "depth": len(steps),
                "reached": PHASE_RANK[steps[-1]["phase"]] if steps else 0,
                "steps": steps,
            }
        )
    # Rank: deepest reach first, then severity, then event volume.
    chains.sort(
        key=lambda c: (c["reached"], SEVERITY_RANK.get(c["worst"], 0), c["events"]),
        reverse=True,
    )
    return chains[:CHAIN_MAX_ATTACKERS]


@router.get("/chains")
def chains(
    member: Member, days: int = Query(default=CHAIN_WINDOW_DAYS, ge=1, le=30)
) -> dict:
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cur,
        ):
            rows = cur.execute(
                """SELECT host(src_ip) AS src_ip, host(dst_ip) AS dst_ip, occurred_at, name, category,
                          action, subject, severity, src_country
                   FROM security_events
                   WHERE org_id = %s AND family = 'attack' AND src_ip IS NOT NULL
                     AND occurred_at > now() - make_interval(days => %s)
                   ORDER BY occurred_at DESC LIMIT %s""",
                (member.org_id, days, CHAIN_MAX_STEPS),
            ).fetchall()
    except psycopg.Error as error:
        raise unavailable() from error
    chains_out = build_chains(rows)
    funnel = {key: 0 for key, _ in PHASES}
    for c in chains_out:
        for s in c["steps"]:
            funnel[s["phase"]] += s["count"]
    return {
        "chains": chains_out,
        "funnel": [
            {"phase": key, "name": name, "count": funnel[key]} for key, name in PHASES
        ],
        "window_days": days,
        "attackers": len(chains_out),
        "role": member.role,
    }
