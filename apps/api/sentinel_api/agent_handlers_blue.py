"""Blue Team agents that read what other modules of Nazar already keep: B04, B05, B07, B16-B19, B21, B24, B26-B28.

The shape is the one of agent_handlers.py: `read` only asks (SELECT, one organization, a period or a limit), `judge` is
a pure function of what was read. None of them looks at a device, calls a model or writes. Each answers its own
question from records an existing module stores; what Nazar does not collect is named in `missing_data` and never
guessed. B15 (threat hunting) has no handler: Nazar keeps no hunt hypotheses or hunt results to read.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from datetime import timedelta

from . import mitre
from .playbooks import PLAYBOOKS

HOUR, DAY = timedelta(hours=1), timedelta(days=1)
SERIOUS = ("high", "critical")
NETWORK = ("suricata-eve", "zeek-notice")
ENDPOINT = ("wazuh-alerts", "osquery-results")
MASKS = ("vpn", "active_vpn", "proxy", "tor", "hosting")
# asset_details.criticality runs 1-4; 3 and 4 are the devices the organization cannot do without.
CRITICAL = 3
BACKUP_AGE = 7 * DAY
AUDIT_AGE = 90 * DAY
INNER = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"))  # fmt: skip


def L(*args, **kwargs):
    return base.L(*args, **kwargs)


def R(*args, **kwargs):
    return base.R(*args, **kwargs)


def out(*args, **kwargs):
    return base.out(*args, **kwargs)


def rows(c, sql: str, args) -> list[dict]:
    return c.execute(sql, args).fetchall()


def level(values) -> str:
    return base.worst(v for v in values if v in base.ORDER)


def newest_of(values):
    return max((v for v in values if v), default=None)


def private(address) -> bool:
    """An address of an inner network (RFC 1918, carrier NAT, loopback, link-local, IPv6 unique local)."""
    try:
        found = ipaddress.ip_address(str(address))
    except ValueError:
        return False
    return any(found.version == net.version and found in net for net in INNER)


# ---------- B04 SIEM Correlation ----------


def read_b04(c, org, start, end) -> dict:
    return {
        "groups": rows(c, """SELECT g.id, g.seq, g.state, g.severity, g.origin, g.last_at, count(*) AS signals, coalesce(sum(m.count), 0)::bigint AS records,
                                    count(DISTINCT m.source) AS sources, count(*) FILTER (WHERE m.joined_by <> 'first') AS joined
                             FROM alert_groups g JOIN alert_members m ON m.org_id = g.org_id AND m.group_id = g.id
                             WHERE g.org_id = %s AND g.last_at >= %s AND g.last_at < %s GROUP BY g.org_id, g.id ORDER BY signals DESC, g.last_at DESC LIMIT 300""", (org, start, end)),
        "reasons": rows(c, """SELECT m.joined_by AS reason, count(*) AS n FROM alert_members m JOIN alert_groups g ON g.org_id = m.org_id AND g.id = m.group_id
                              WHERE m.org_id = %s AND g.last_at >= %s AND g.last_at < %s AND m.joined_by <> 'first' GROUP BY 1 ORDER BY n DESC LIMIT 20""", (org, start, end)),
        "incidents": rows(c, "SELECT id, seq, title FROM incidents WHERE org_id = %s AND origin = 'agent' AND correlation_key IS NOT NULL AND created_at >= %s AND created_at < %s ORDER BY created_at DESC LIMIT 20", (org, start, end)),
        "newest": rows(c, "SELECT max(last_at) AS at FROM alert_groups WHERE org_id = %s", (org,))[0]["at"],
    }  # fmt: skip


def judge_b04(d, start, end) -> dict:
    groups = d["groups"]
    if not groups:
        # Nothing was grouped in the period. Whether nothing happened or nothing arrived is not known from here.
        return out(start, end, L("b04.none"), missing=["no_correlated_signal_in_period"], advice=["check_correlation_feed"], newest=d["newest"], stale_after=DAY, confidence=0.4, insufficient=True)  # fmt: skip

    def ref(g):
        return R(
            "alert_group", g["id"], f"#{g['seq']} · {g['severity']} · {g['signals']}"
        )

    joined = [g for g in groups if g["signals"] > 1]
    mixed = [g for g in groups if g["sources"] > 1]
    alone = len(groups) - len(joined)
    facts = [L("b04.totals", groups=len(groups), signals=sum(g["signals"] for g in groups), records=sum(g["records"] for g in groups))]  # fmt: skip
    if joined:
        facts.append(L("b04.joined", [ref(g) for g in joined[:6]], n=len(joined)))
    if d["reasons"]:
        facts.append(L("b04.reasons", reasons=", ".join(f"{r['reason']} {r['n']}" for r in d["reasons"])))  # fmt: skip
    if mixed:
        facts.append(L("b04.mixed", [ref(g) for g in mixed[:6]], n=len(mixed)))
    if alone:
        facts.append(L("b04.alone", n=alone))
    if d["incidents"]:
        facts.append(L("b04.incidents", [R("incident", i["id"], f"#{i['seq']} {i['title']}") for i in d["incidents"][:6]], n=len(d["incidents"])))  # fmt: skip
    live = [g for g in joined if g["state"] in ("new", "acknowledged")]
    return out(start, end, L("b04.summary", groups=len(groups), joined=len(joined), mixed=len(mixed)), facts, severity=level(g["severity"] for g in live),
               newest=d["newest"], stale_after=DAY, demo=all(g["origin"] == "synthetic" for g in groups), confidence=0.85)  # fmt: skip


# ---------- B05 Network Threat Defense, B07 Endpoint XDR Analysis: events of the sensors that are connected ----------


def sensor_reader(plugins: tuple[str, ...]):
    def read(c, org, start, end) -> dict:
        return {
            "sensors": rows(c, "SELECT id, name, plugin_id, last_ok_at, failures FROM connectors WHERE org_id = %s AND enabled AND plugin_id = ANY(%s) ORDER BY name LIMIT 100", (org, list(plugins))),
            "events": rows(c, """SELECT k.plugin_id, e.name, e.severity, e.device, e.subject, host(e.src_ip) AS src, host(e.dst_ip) AS dst, count(*) AS n, max(e.id) AS id, max(e.occurred_at) AS last
                                 FROM security_events e JOIN connectors k ON k.org_id = e.org_id AND k.id = e.connector_id
                                 WHERE e.org_id = %s AND k.plugin_id = ANY(%s) AND e.occurred_at >= %s AND e.occurred_at < %s GROUP BY 1, 2, 3, 4, 5, 6, 7 ORDER BY n DESC LIMIT 500""", (org, list(plugins), start, end)),
        }  # fmt: skip

    return read


def sensors_state(
    d, start, end, name: str, absent: str, silent_code: str, advice: str, blind: str
):
    """What both sensor agents say before they look at a single event: (early answer or None, newest, failing)."""
    sensors = d["sensors"]
    if not sensors:
        return out(start, end, L(f"{name}.no_sensor"), missing=[absent, blind], advice=[advice], confidence=0.3, insufficient=True), None, []  # fmt: skip
    newest = newest_of([s["last_ok_at"] for s in sensors] + [e["last"] for e in d["events"]])  # fmt: skip
    failing = [s for s in sensors if s["failures"]]
    if not d["events"] and (newest is None or end - newest > DAY):
        # A sensor that is registered and says nothing proves nothing about the network or the hosts.
        return out(start, end, L(f"{name}.silent", n=len(sensors)), missing=[silent_code, blind], advice=[advice], newest=newest, stale_after=DAY, confidence=0.3, insufficient=True), newest, failing  # fmt: skip
    return None, newest, failing


def by_sensor(events) -> str:
    seen = Counter()
    for e in events:
        seen[e["plugin_id"]] += e["n"]
    return ", ".join(f"{k} {n}" for k, n in seen.most_common())


def judge_b05(d, start, end) -> dict:
    early, newest, failing = sensors_state(d, start, end, "b05", "network_sensor_not_connected", "network_sensor_silent", "connect_network_sensor", "netflow_not_collected")  # fmt: skip
    if early:
        return early
    events = d["events"]
    total = sum(e["n"] for e in events)
    missing = ["netflow_not_collected"] + (["network_sensor_failing"] if failing else [])  # fmt: skip
    if not total:
        return out(start, end, L("b05.quiet", n=len(d["sensors"])), missing=missing, newest=newest, stale_after=DAY, confidence=0.7)  # fmt: skip

    def ref(e):
        return R(
            "event", e["id"], f"{e['src'] or '?'} → {e['dst'] or '?'} · {e['name']}"
        )

    names = Counter()
    for e in events:
        names[e["name"]] += e["n"]
    inside = [e for e in events if e["src"] and e["dst"] and private(e["src"]) and private(e["dst"])]  # fmt: skip
    inbound = [e for e in events if e["src"] and not private(e["src"])]
    serious = [e for e in events if e["severity"] in SERIOUS]
    facts = [
        L("b05.totals", n=total, sensors=by_sensor(events)),
        L("b05.signatures", names="; ".join(f"{k} ({n})" for k, n in names.most_common(5))),
    ]  # fmt: skip
    if serious:
        facts.append(L("b05.serious", [ref(e) for e in serious[:6]], n=sum(e["n"] for e in serious)))  # fmt: skip
    if inbound:
        facts.append(L("b05.inbound", [R("address", ip, f"{ip} ({n})") for ip, n in Counter(_sum(inbound, "src")).most_common(5)], n=sum(e["n"] for e in inbound)))  # fmt: skip
    if failing:
        facts.append(L("b05.failing", tag="blind", n=len(failing), of=len(d["sensors"])))  # fmt: skip
    # Two inner addresses in one notice may be lateral movement or an ordinary admin session: a person decides.
    guesses = [L("b05.inside", [ref(e) for e in inside[:6]], n=sum(e["n"] for e in inside))] if inside else []  # fmt: skip
    worst_inside = any(e["severity"] in SERIOUS for e in inside)
    return out(start, end, L("b05.summary", n=total, inside=len(inside), serious=len(serious)), facts, hypotheses=guesses, missing=missing,
               severity="high" if worst_inside else "medium" if inside or serious else "low", newest=newest, stale_after=DAY,
               advice=["review_inner_sessions"] if inside else [], confidence=0.7)  # fmt: skip


def _sum(events, key: str) -> dict:
    total = Counter()
    for e in events:
        total[e[key]] += e["n"]
    return dict(total)


def judge_b07(d, start, end) -> dict:
    early, newest, failing = sensors_state(d, start, end, "b07", "endpoint_sensor_not_connected", "endpoint_sensor_silent", "connect_endpoint_sensor", "windows_events_not_collected")  # fmt: skip
    if early:
        return early
    events = d["events"]
    total = sum(e["n"] for e in events)
    missing = ["windows_events_not_collected"] + (["endpoint_sensor_failing"] if failing else [])  # fmt: skip
    if not total:
        return out(start, end, L("b07.quiet", n=len(d["sensors"])), missing=missing, newest=newest, stale_after=DAY, confidence=0.7)  # fmt: skip

    def ref(e):
        return R(
            "event",
            e["id"],
            f"{e['last']:%m-%d %H:%M} · {e['device'] or '?'} · {e['name']}",
        )

    hosts = _sum([e for e in events if e["device"]], "device")
    nameless = total - sum(hosts.values())
    serious = sorted((e for e in events if e["severity"] in SERIOUS), key=lambda e: e["last"], reverse=True)  # fmt: skip
    accounts = {e["subject"] for e in serious if e["subject"]}
    # A host with a serious alert and several different kinds of alert in one period is worth a person's look first.
    kinds = Counter(e["device"] for e in events if e["device"])
    hot = sorted({e["device"] for e in serious if e["device"] and kinds[e["device"]] >= 3})  # fmt: skip
    facts = [
        L("b07.totals", n=total, hosts=len(hosts), sensors=by_sensor(events)),
        L("b07.hosts", hosts=", ".join(f"{k} {n}" for k, n in Counter(hosts).most_common(6)) or "-"),
    ]  # fmt: skip
    if serious:
        facts.append(L("b07.timeline", [ref(e) for e in serious[:8]], n=sum(e["n"] for e in serious)))  # fmt: skip
    if accounts:
        facts.append(L("b07.accounts", n=len(accounts)))
    if nameless:
        facts.append(L("b07.nameless", tag="blind", n=nameless))
    if failing:
        facts.append(L("b07.failing", tag="blind", n=len(failing), of=len(d["sensors"])))  # fmt: skip
    guesses = [L("b07.hot", [ref(next(e for e in serious if e["device"] == h)) for h in hot[:6]], n=len(hot))] if hot else []  # fmt: skip
    return out(start, end, L("b07.summary", n=total, hosts=len(hosts), serious=len(serious)), facts, hypotheses=guesses, missing=missing,
               severity=level(e["severity"] for e in serious) if serious else "low", newest=newest, stale_after=DAY,
               advice=["review_endpoint_hosts"] if hot else [], confidence=0.7)  # fmt: skip


# ---------- B16 Incident Investigator ----------


def read_b16(c, org, start, end) -> dict:
    return {
        "open": rows(c, """SELECT i.id, i.seq, i.title, i.stage, i.origin, i.owner_id, i.due_at, i.paused_at, i.reopened_at, coalesce(i.updated_at, i.created_at) AS touched, g.root, g.origin AS telemetry,
                                  (SELECT count(*) FROM investigation_notes n WHERE n.org_id = i.org_id AND n.investigation_id = i.id) AS notes,
                                  (SELECT count(*) FROM evidence_items e WHERE e.org_id = i.org_id AND e.investigation_id = i.id) AS evidence
                           FROM investigations i LEFT JOIN alert_groups g ON g.org_id = i.org_id AND g.id = i.group_id
                           WHERE i.org_id = %s AND i.state = 'open' ORDER BY i.created_at LIMIT 300""", (org,)),
        "opened": rows(c, "SELECT count(*) AS n FROM investigations WHERE org_id = %s AND created_at >= %s AND created_at < %s", (org, start, end))[0]["n"],
        "closed": rows(c, "SELECT count(*) AS n FROM investigations WHERE org_id = %s AND state = 'closed' AND closed_at >= %s AND closed_at < %s", (org, start, end))[0]["n"],
    }  # fmt: skip


def judge_b16(d, start, end) -> dict:
    cases = d["open"]
    if not cases and not d["opened"] and not d["closed"]:
        return out(start, end, L("b16.none"), missing=["no_investigation_case"], advice=["open_investigation"], confidence=0.4, insufficient=True)  # fmt: skip
    facts = [L("b16.period", opened=d["opened"], closed=d["closed"])]
    if not cases:
        return out(start, end, L("b16.all_closed", closed=d["closed"]), facts, confidence=0.8)  # fmt: skip
    ref = lambda i: R("investigation", i["id"], f"#{i['seq']} {i['title']}")  # noqa: E731
    named = lambda found: [ref(i) for i in found[:6]]  # noqa: E731
    unowned = [i for i in cases if not i["owner_id"]]
    late = [i for i in cases if i["due_at"] and i["due_at"] < end and not i["paused_at"]]  # fmt: skip
    bare = [i for i in cases if not i["notes"] and not i["evidence"]]
    waiting = [i for i in cases if i["stage"] == "waiting_evidence"]
    again = [i for i in cases if i["reopened_at"] and i["reopened_at"] >= start]
    rooted = [i for i in cases if i["root"]]
    facts.append(L("b16.stages", n=len(cases), stages=", ".join(f"{k} {n}" for k, n in Counter(i["stage"] for i in cases).most_common())))  # fmt: skip
    if late:
        facts.append(L("b16.overdue", named(late), "open", n=len(late)))
    if unowned:
        facts.append(L("b16.unowned", named(unowned), "open", n=len(unowned)))
    if bare:
        facts.append(L("b16.bare", named(bare), "blind", n=len(bare)))
    if waiting:
        facts.append(L("b16.waiting_evidence", named(waiting), "open", n=len(waiting)))
    if again:
        facts.append(L("b16.reopened", named(again), n=len(again)))
    # The root cause in a case is what the correlation engine assumed. It stays a guess until a person confirms it.
    guesses = [L("b16.root", named(rooted), n=len(rooted))] if rooted else []
    return out(start, end, L("b16.summary", n=len(cases), overdue=len(late), bare=len(bare)), facts, hypotheses=guesses,
               severity="high" if late else "medium" if unowned or bare else "information", newest=max(i["touched"] for i in cases), stale_after=7 * DAY,
               demo=all(i["telemetry"] == "synthetic" for i in cases), missing=["cases_without_evidence"] if bare else [], advice=["collect_case_evidence"] if bare or waiting else [], confidence=0.85)  # fmt: skip


# ---------- B17 Attack Chain Builder ----------

CONCERNED = "org_id = %s AND ((created_at >= %s AND created_at < %s) OR status NOT IN ('resolved', 'closed'))"
CONCERNED_I = "i.org_id = %s AND ((i.created_at >= %s AND i.created_at < %s) OR i.status NOT IN ('resolved', 'closed'))"


def read_b17(c, org, start, end) -> dict:
    found = {
        "incidents": rows(c, f"SELECT id, seq, title, severity, status, techniques, updated_at FROM incidents WHERE {CONCERNED} AND cardinality(techniques) > 0 ORDER BY created_at DESC LIMIT 300", (org, start, end)),
        "untagged": rows(c, f"SELECT count(*) AS n FROM incidents WHERE {CONCERNED} AND cardinality(techniques) = 0", (org, start, end))[0]["n"],
        "techniques": rows(c, f"SELECT DISTINCT t.id, t.name, t.tactics FROM incidents i JOIN attack_techniques t ON t.id = ANY(i.techniques) WHERE {CONCERNED_I} LIMIT 2000", (org, start, end)),
        "tactics": rows(c, "SELECT id, name, ord FROM attack_tactics ORDER BY ord LIMIT 100", ()),
        "catalogue": "attack",
    }  # fmt: skip
    if not found["tactics"]:
        # The ATT&CK catalogue was never downloaded: the subset built into Nazar (mitre.py) names the tactics.
        found |= {
            "catalogue": "builtin",
            "tactics": [{"id": key, "name": name, "ord": at} for at, (key, name) in enumerate(mitre.TACTICS)],
            "techniques": [{"id": key, "name": name, "tactics": list(tactics)} for key, (name, tactics) in mitre.TECHNIQUES.items()],
        }  # fmt: skip
    return found


def judge_b17(d, start, end) -> dict:
    incidents = d["incidents"]
    if not incidents:
        return out(start, end, L("b17.none", untagged=d["untagged"]), missing=["no_technique_tagged", "events_carry_no_technique"], advice=["tag_incident_techniques"], confidence=0.3, insufficient=True)  # fmt: skip
    order = {t["id"]: at for at, t in enumerate(sorted(d["tactics"], key=lambda t: t["ord"]))}  # fmt: skip
    tactic_name = {t["id"]: t["name"] for t in d["tactics"]}
    known = {t["id"]: t for t in d["techniques"]}

    def stages(incident) -> list[str]:
        """The tactics an incident's techniques belong to, in the catalogue's order. An unknown technique gives none."""
        seen = set()
        for key in incident["techniques"]:
            found = known.get(key) or known.get(key.split(".")[0])
            seen |= {t for t in (found["tactics"] if found else ()) if t in order}
        return sorted(seen, key=order.get)

    ref = lambda i: R("incident", i["id"], f"#{i['seq']} {i['title']}")  # noqa: E731
    used = Counter(key for i in incidents for key in i["techniques"])
    unknown = sorted(key for key in used if key not in known and key.split(".")[0] not in known)  # fmt: skip
    chains = [(i, stages(i)) for i in incidents]
    seen = sorted({t for _, found in chains for t in found}, key=order.get)
    long = [(i, found) for i, found in chains if len(found) >= 2]
    facts = [L("b17.techniques", [ref(i) for i in incidents[:6]], n=len(used), incidents=len(incidents), top=", ".join(f"{k} ×{n}" for k, n in used.most_common(6)))]  # fmt: skip
    if seen:
        facts.append(L("b17.tactics", n=len(seen), tactics=" → ".join(tactic_name[t] for t in seen)))  # fmt: skip
    if unknown:
        facts.append(L("b17.unknown", tag="blind", n=len(unknown), ids=", ".join(unknown[:8])))  # fmt: skip
    if d["untagged"]:
        facts.append(L("b17.untagged", tag="open", n=d["untagged"]))
    # Which technique followed which was not observed: the order is the catalogue's, laid over what people tagged.
    guesses = [L("b17.chain", [ref(i)], steps=len(found), chain=" → ".join(tactic_name[t] for t in found)) for i, found in long[:5]]  # fmt: skip
    live = [(i, found) for i, found in long if i["status"] not in ("resolved", "closed")]  # fmt: skip
    missing = ["events_carry_no_technique"] + (["attack_catalogue_not_loaded"] if d["catalogue"] != "attack" else []) + (["incidents_without_techniques"] if d["untagged"] else [])  # fmt: skip
    return out(start, end, L("b17.summary", incidents=len(incidents), techniques=len(used), chains=len(long)), facts, hypotheses=guesses, missing=missing,
               severity="high" if any(len(found) >= 3 for _, found in live) else "medium" if live else "low", newest=max(i["updated_at"] for i in incidents), stale_after=7 * DAY,
               advice=["tag_incident_techniques"] if d["untagged"] else [], confidence=0.6)  # fmt: skip


# ---------- B18 Source & Attribution Analyst ----------

SOURCES = "FROM security_events WHERE org_id = %s AND family = 'attack' AND occurred_at >= %s AND occurred_at < %s"


def read_b18(c, org, start, end) -> dict:
    return {
        "totals": rows(c, f"SELECT count(*) AS n, count(*) FILTER (WHERE src_ip IS NULL) AS nameless, max(occurred_at) AS newest {SOURCES}", (org, start, end))[0],
        "countries": rows(c, f"SELECT coalesce(src_country, '') AS country, count(*) AS n, count(DISTINCT src_ip) AS addresses {SOURCES} AND src_ip IS NOT NULL GROUP BY 1 ORDER BY n DESC LIMIT 30", (org, start, end)),
        # The busiest sources of the period with whatever a person already looked up about them; nothing is looked up here.
        "top": rows(c, f"""SELECT host(e.src_ip) AS ip, e.n, e.country, i.data, i.fetched_at
                           FROM (SELECT src_ip, count(*) AS n, max(src_country) AS country {SOURCES} AND src_ip IS NOT NULL GROUP BY src_ip ORDER BY n DESC LIMIT 50) e
                           LEFT JOIN intel_ip i ON i.ip = e.src_ip ORDER BY e.n DESC LIMIT 50""", (org, start, end)),
    }  # fmt: skip


def masks(data) -> list[str]:
    """Which anonymizer signs the stored lookups of one address carry (provider -> its answer)."""
    found = set()
    for answer in (data or {}).values() if isinstance(data, dict) else ():
        if isinstance(answer, dict) and "error" not in answer:
            found |= {key for key in MASKS if answer.get(key) is True}
    return sorted(found)


def judge_b18(d, start, end) -> dict:
    totals, top = d["totals"], d["top"]
    if not totals["n"]:
        return out(start, end, L("b18.none"), missing=["no_attack_source_in_period"], newest=totals["newest"], stale_after=DAY, confidence=0.3, insufficient=True)  # fmt: skip

    def ref(s, extra=""):
        return R(
            "address", s["ip"], f"{s['ip']} · {s['country'] or '?'} · {s['n']}{extra}"
        )

    with_address = totals["n"] - totals["nameless"]
    placed = sum(r["n"] for r in d["countries"] if r["country"])
    inner = [s for s in top if private(s["ip"])]
    outer = [s for s in top if not private(s["ip"])]
    looked = [s for s in outer if s["data"]]
    masked = [(s, masks(s["data"])) for s in looked]
    masked = [(s, found) for s, found in masked if found]
    facts = [L("b18.sources", [ref(s) for s in top[:6]], n=with_address, addresses=sum(r["addresses"] for r in d["countries"]))]  # fmt: skip
    if placed:
        facts.append(L("b18.countries", percent=round(placed / with_address * 100, 1), countries=", ".join(f"{r['country']} {r['n']}" for r in d["countries"] if r["country"])[:300]))  # fmt: skip
    if totals["nameless"]:
        facts.append(L("b18.nameless", tag="blind", n=totals["nameless"]))
    if inner:
        # An inner address is a device of the organization or the address after NAT: who stood behind it is not in the log.
        facts.append(L("b18.inner", [ref(s) for s in inner[:6]], "blind", n=len(inner)))  # fmt: skip
    facts.append(L("b18.looked_up", n=len(looked), of=len(outer)))
    # An address is where the traffic came from last. It is never a person and seldom a country of origin.
    facts.append(L("b18.address_is_not_person"))
    guesses = [L("b18.masked", [ref(s, f" · {'/'.join(found)}") for s, found in masked[:6]], n=len(masked))] if masked else []  # fmt: skip
    missing = (["source_address_missing"] if totals["nameless"] else []) + (["sources_not_looked_up"] if len(looked) < len(outer) else []) + (["country_unknown"] if placed < with_address else [])  # fmt: skip
    return out(start, end, L("b18.summary", n=with_address, masked=len(masked), inner=len(inner)), facts, hypotheses=guesses, missing=missing,
               severity="medium" if masked or inner else "low", newest=totals["newest"], stale_after=DAY, advice=["look_up_top_sources"] if len(looked) < len(outer) else [],
               confidence=0.6 if looked else 0.5)  # fmt: skip


# ---------- B19 Malware Triage Analyst ----------


def read_b19(c, org, start, end) -> dict:
    return {
        "files": rows(c, """SELECT id, seq, file_name, file_type, sha256, verdict, score, created_at,
                                   CASE WHEN jsonb_typeof(report -> 'ioc_matches') = 'array' THEN jsonb_array_length(report -> 'ioc_matches') ELSE 0 END AS iocs
                            FROM malware_analyses WHERE org_id = %s AND created_at >= %s AND created_at < %s ORDER BY score DESC, created_at DESC LIMIT 500""", (org, start, end)),
        "repeats": rows(c, """SELECT sha256, count(*) AS n FROM malware_analyses WHERE org_id = %s AND sha256 IN
                                  (SELECT sha256 FROM malware_analyses WHERE org_id = %s AND created_at >= %s AND created_at < %s AND verdict <> 'clean')
                              GROUP BY sha256 HAVING count(*) > 1 ORDER BY n DESC LIMIT 50""", (org, org, start, end)),
        "newest": rows(c, "SELECT max(created_at) AS at FROM malware_analyses WHERE org_id = %s", (org,))[0]["at"],
    }  # fmt: skip


def judge_b19(d, start, end) -> dict:
    files = d["files"]
    if not files:
        # Files are analysed when a person hands one in. No file is not "no malware".
        return out(start, end, L("b19.none"), missing=["no_file_analysed_in_period"], newest=d["newest"], stale_after=30 * DAY, confidence=0.4, insufficient=True)  # fmt: skip

    def ref(f):
        return R(
            "malware_analysis", f["id"], f"#{f['seq']} {f['file_name']} · {f['score']}"
        )

    by = Counter(f["verdict"] for f in files)
    bad = [f for f in files if f["verdict"] == "malicious"]
    odd = [f for f in files if f["verdict"] == "suspicious"]
    listed = [f for f in files if f["iocs"]]
    again = {r["sha256"]: r["n"] for r in d["repeats"]}
    repeated = [f for f in files if f["sha256"] in again]
    facts = [L("b19.verdicts", n=len(files), malicious=by["malicious"], suspicious=by["suspicious"], clean=by["clean"])]  # fmt: skip
    if bad:
        facts.append(L("b19.malicious", [ref(f) for f in bad[:6]], "open", n=len(bad)))
    if odd:
        facts.append(L("b19.suspicious", [ref(f) for f in odd[:6]], "open", n=len(odd)))
    if listed:
        facts.append(L("b19.known_indicators", [ref(f) for f in listed[:6]], n=len(listed)))  # fmt: skip
    if repeated:
        facts.append(L("b19.repeated", [ref(f) for f in repeated[:6]], n=len({f["sha256"] for f in repeated})))  # fmt: skip
    # The verdict is static: nothing was run. A clean verdict says the known signs are absent, not that the file is safe.
    facts.append(L("b19.static_only"))
    return out(start, end, L("b19.summary", n=len(files), malicious=len(bad), suspicious=len(odd)), facts, severity="high" if bad else "medium" if odd else "information",
               missing=["dynamic_analysis_not_available"], newest=max(f["created_at"] for f in files), advice=["contain_malicious_file"] if bad else [], confidence=0.7)  # fmt: skip


# ---------- B21 Incident Response Planner ----------


def read_b21(c, org, start, end) -> dict:
    return {"rows": rows(c, """SELECT i.id, i.seq, i.title, i.severity, i.status, i.updated_at, p.playbook, cardinality(p.completed) AS done, p.started_at
                               FROM incidents i LEFT JOIN incident_playbooks p ON p.org_id = i.org_id AND p.incident_id = i.id
                               WHERE i.org_id = %s AND i.status NOT IN ('resolved', 'closed') ORDER BY i.created_at, p.started_at LIMIT 1000""", (org,))}  # fmt: skip


def judge_b21(d, start, end) -> dict:
    found = d["rows"]
    if not found:
        return out(start, end, L("b21.none"), missing=["no_open_incident"], confidence=0.5, insufficient=True)  # fmt: skip
    incidents: dict = {}
    for r in found:
        incidents.setdefault(r["id"], {**r, "plans": []})
        if r["playbook"]:
            incidents[r["id"]]["plans"].append(r)
    ref = lambda i: R("incident", i["id"], f"#{i['seq']} {i['title']}")  # noqa: E731
    named = lambda rows_: [ref(i) for i in rows_[:6]]  # noqa: E731
    every = list(incidents.values())
    bare = [i for i in every if not i["plans"]]
    urgent = [i for i in bare if i["severity"] in SERIOUS]
    plans = [p for i in every for p in i["plans"]]
    total = sum(len(PLAYBOOKS[p["playbook"]]["steps"]) for p in plans if p["playbook"] in PLAYBOOKS)  # fmt: skip
    done = sum(p["done"] or 0 for p in plans if p["playbook"] in PLAYBOOKS)
    idle = [i for i in every if i["plans"] and not any(p["done"] for p in i["plans"]) and any(end - p["started_at"] > DAY for p in i["plans"])]  # fmt: skip
    foreign = sorted({p["playbook"] for p in plans if p["playbook"] not in PLAYBOOKS})
    facts = [L("b21.plans", n=len(every), planned=len(every) - len(bare), playbooks=", ".join(f"{k} {n}" for k, n in Counter(p["playbook"] for p in plans).most_common(6)) or "-")]  # fmt: skip
    if urgent:
        facts.append(L("b21.urgent", named(urgent), "open", n=len(urgent)))
    if bare:
        facts.append(L("b21.without_plan", named(bare), "open", n=len(bare)))
    if total:
        facts.append(L("b21.progress", done=done, total=total, percent=round(done / total * 100)))  # fmt: skip
    if idle:
        facts.append(L("b21.idle", named(idle), "open", n=len(idle)))
    if foreign:
        facts.append(L("b21.unknown_playbook", tag="blind", names=", ".join(foreign[:6])))  # fmt: skip
    # A playbook is a checklist for people. Nazar ticks nothing and carries out no step.
    facts.append(L("b21.people_act"))
    return out(start, end, L("b21.summary", n=len(every), without=len(bare), urgent=len(urgent)), facts, severity=level(i["severity"] for i in bare) if bare else "medium" if idle else "information",
               newest=max(i["updated_at"] for i in every), stale_after=7 * DAY, advice=["attach_playbook"] if bare else [], confidence=0.85)  # fmt: skip


# ---------- B24 Recovery & Lessons Learned ----------

REVIEW = 90 * DAY


def read_b24(c, org, start, end) -> dict:
    return {
        "closed": rows(c, """SELECT i.id, i.seq, i.title, i.severity, coalesce(i.resolved_at, i.closed_at) AS at, l.updated_at AS lesson_at, l.improve <> '' AS improve
                             FROM incidents i LEFT JOIN lessons l ON l.org_id = i.org_id AND l.incident_id = i.id
                             WHERE i.org_id = %s AND i.status IN ('resolved', 'closed') AND coalesce(i.resolved_at, i.closed_at) >= %s AND coalesce(i.resolved_at, i.closed_at) < %s ORDER BY 5 DESC LIMIT 500""", (org, end - REVIEW, end)),
        "backups": rows(c, """SELECT a.id, a.name, a.simulated, d.last_backup_at, d.last_backup_ok FROM asset_details d JOIN assets a ON a.org_id = d.org_id AND a.id = d.asset_id
                              WHERE d.org_id = %s AND d.backup_required ORDER BY a.name LIMIT 1000""", (org,)),
        "repairs": rows(c, "SELECT state, count(*) AS n FROM recovery_runs WHERE org_id = %s AND requested_at >= %s AND requested_at < %s GROUP BY state ORDER BY state LIMIT 20", (org, start, end)),
    }  # fmt: skip


def judge_b24(d, start, end) -> dict:
    closed, backups = d["closed"], d["backups"]
    repairs = {r["state"]: r["n"] for r in d["repairs"]}
    if not closed and not backups and not repairs:
        return out(start, end, L("b24.none"), missing=["no_closed_incident", "backup_state_not_recorded", "restore_test_not_recorded"], advice=["record_backup_state"], confidence=0.3, insufficient=True)  # fmt: skip
    case = lambda i: R("incident", i["id"], f"#{i['seq']} {i['title']}")  # noqa: E731
    device = lambda a: R("asset", a["id"], a["name"])  # noqa: E731
    unwritten = [i for i in closed if not i["lesson_at"]]
    grave = [i for i in unwritten if i["severity"] in SERIOUS]
    thin = [i for i in closed if i["lesson_at"] and not i["improve"]]
    failed = [a for a in backups if a["last_backup_ok"] is False]
    unknown = [a for a in backups if a["last_backup_at"] is None and a["last_backup_ok"] is not False]  # fmt: skip
    old = [a for a in backups if a["last_backup_at"] and a["last_backup_ok"] is not False and end - a["last_backup_at"] > BACKUP_AGE]  # fmt: skip
    facts = []
    if closed:
        facts.append(L("b24.lessons", n=len(closed), written=len(closed) - len(unwritten)))  # fmt: skip
    if unwritten:
        facts.append(L("b24.unwritten", [case(i) for i in (grave or unwritten)[:6]], "open", n=len(unwritten), serious=len(grave)))  # fmt: skip
    if thin:
        facts.append(L("b24.no_improvement", [case(i) for i in thin[:6]], "open", n=len(thin)))  # fmt: skip
    if backups:
        facts.append(L("b24.backups", n=len(backups), good=len(backups) - len(failed) - len(unknown) - len(old)))  # fmt: skip
    if failed:
        facts.append(L("b24.backup_failed", [device(a) for a in failed[:6]], "open", n=len(failed)))  # fmt: skip
    if old:
        facts.append(L("b24.backup_old", [device(a) for a in old[:6]], "open", n=len(old)))  # fmt: skip
    if unknown:
        facts.append(L("b24.backup_unknown", [device(a) for a in unknown[:6]], "blind", n=len(unknown)))  # fmt: skip
    if repairs:
        facts.append(L("b24.repairs", recovered=repairs.get("recovered", 0), failed=repairs.get("failed", 0) + repairs.get("rolled_back", 0), waiting=repairs.get("waiting", 0)))  # fmt: skip
    # A backup that ran is not a restore that worked: Nazar keeps no record of a restore test.
    missing = ["restore_test_not_recorded"] + ([] if backups else ["backup_state_not_recorded"]) + (["backup_state_unknown"] if unknown else []) + ([] if closed else ["no_closed_incident"])  # fmt: skip
    return out(start, end, L("b24.summary", unwritten=len(unwritten), failed=len(failed), old=len(old) + len(unknown)), facts, missing=missing,
               severity="high" if failed else "medium" if grave or old or unknown or repairs.get("failed") else "low" if unwritten or thin else "information",
               newest=newest_of(a["last_backup_at"] for a in backups), stale_after=BACKUP_AGE if backups else None, demo=bool(backups) and not closed and all(a["simulated"] for a in backups),
               advice=(["write_lessons"] if unwritten else []) + (["check_failed_backups"] if failed else []), confidence=0.8 if backups and closed else 0.6)  # fmt: skip


# ---------- B26 Detection Engineering ----------


def read_b26(c, org, start, end) -> dict:
    return {"rules": rows(c, """SELECT id, title, state, version, tested_version, tested_at, test_ok, owner_id, updated_at,
                                       CASE WHEN jsonb_typeof(fixtures -> 'positive') = 'array' THEN jsonb_array_length(fixtures -> 'positive') ELSE 0 END AS positive,
                                       CASE WHEN jsonb_typeof(fixtures -> 'negative') = 'array' THEN jsonb_array_length(fixtures -> 'negative') ELSE 0 END AS negative
                                FROM detection_rules WHERE org_id = %s AND state <> 'deprecated' ORDER BY title LIMIT 2000""", (org,))}  # fmt: skip


def judge_b26(d, start, end) -> dict:
    rules = d["rules"]
    if not rules:
        return out(start, end, L("b26.none"), missing=["no_detection_rule"], advice=["write_detection_rule"], confidence=0.3, insufficient=True)  # fmt: skip
    ref = lambda r: R("detection_rule", r["id"], f"{r['title']} v{r['version']}")  # noqa: E731
    named = lambda found: [ref(r) for r in found[:6]]  # noqa: E731
    active = [r for r in rules if r["state"] == "active"]
    current = lambda r: r["tested_version"] == r["version"]  # noqa: E731
    failing = [r for r in active if current(r) and r["test_ok"] is False]
    untested = [r for r in active if not current(r)]
    one_sided = [r for r in active if current(r) and r["test_ok"] and not (r["positive"] and r["negative"])]  # fmt: skip
    drafts = [r for r in rules if r["state"] == "draft"]
    ready = [r for r in drafts if current(r) and r["test_ok"] and r["positive"] and r["negative"]]  # fmt: skip
    loose = [r for r in active if not r["owner_id"]]
    by = Counter(r["state"] for r in rules)
    facts = [L("b26.states", active=by["active"], draft=by["draft"], disabled=by["disabled"])]  # fmt: skip
    if failing:
        facts.append(L("b26.failing", named(failing), "open", n=len(failing)))
    if untested:
        # Changed after its last test, or never tested: what it catches now is not proven.
        facts.append(L("b26.untested", named(untested), "blind", n=len(untested)))
    if one_sided:
        facts.append(L("b26.one_sided", named(one_sided), "open", n=len(one_sided)))
    if ready:
        # Ready is a statement about the tests. Switching a rule on stays a person's decision.
        facts.append(L("b26.ready", named(ready), "open", n=len(ready)))
    if drafts:
        facts.append(L("b26.drafts", n=len(drafts), ready=len(ready)))
    if loose:
        facts.append(L("b26.unowned", named(loose), "open", n=len(loose)))
    proven = len(active) - len(failing) - len(untested)
    return out(start, end, L("b26.summary", active=len(active), proven=proven, failing=len(failing), untested=len(untested)), facts,
               severity="high" if failing else "medium" if untested or not active else "low" if one_sided else "information", newest=newest_of(r["tested_at"] for r in rules),
               stale_after=30 * DAY, missing=(["no_active_detection_rule"] if not active else []) + (["rules_not_tested"] if untested else []),
               advice=["retest_changed_rules"] if untested or failing else [], insufficient=not active, confidence=0.9 if active else 0.4)  # fmt: skip


# ---------- B27 Exposure & Inventory Risk ----------


def read_b27(c, org, start, end) -> dict:
    return {
        "assets": rows(c, """SELECT a.id, a.name, host(a.address) AS address, a.kind, a.simulated, a.unit_id, d.owner_id, d.criticality, d.duplicate_of, d.updated_at
                             FROM assets a LEFT JOIN asset_details d ON d.org_id = a.org_id AND d.asset_id = a.id WHERE a.org_id = %s ORDER BY a.name LIMIT 3000""", (org,)),
        "services": rows(c, "SELECT id, name, kind, criticality, owner_id FROM twin_nodes WHERE org_id = %s AND kind IN ('service', 'application', 'database') ORDER BY name LIMIT 1000", (org,)),
    }  # fmt: skip


def judge_b27(d, start, end) -> dict:
    assets, services = d["assets"], d["services"]
    if not assets:
        return out(start, end, L("b27.none"), missing=["no_registered_asset", "network_services_not_scanned"], advice=["register_first_devices"], confidence=0.3, insufficient=True)  # fmt: skip
    ref = lambda a: R("asset", a["id"], f"{a['name']} · {a['address']}")  # noqa: E731
    named = lambda found: [ref(a) for a in found[:6]]  # noqa: E731
    ownerless = [a for a in assets if not a["owner_id"]]
    vital = [a for a in ownerless if (a["criticality"] or 0) >= CRITICAL]
    homeless = [a for a in assets if not a["unit_id"]]
    unrated = [a for a in assets if a["criticality"] is None]
    twins = [a for a in assets if a["duplicate_of"]]
    orphan_services = [s for s in services if not s["owner_id"]]
    facts = [L("b27.totals", n=len(assets), owned=len(assets) - len(ownerless), services=len(services))]  # fmt: skip
    if vital:
        facts.append(L("b27.critical_ownerless", named(vital), "open", n=len(vital)))
    if ownerless:
        facts.append(L("b27.ownerless", named(ownerless), "open", n=len(ownerless)))
    if homeless:
        facts.append(L("b27.no_unit", named(homeless), "open", n=len(homeless)))
    if unrated:
        facts.append(L("b27.unrated", named(unrated), "blind", n=len(unrated)))
    if twins:
        facts.append(L("b27.duplicates", named(twins), "open", n=len(twins)))
    if orphan_services:
        facts.append(L("b27.services_ownerless", [R("service", s["id"], f"{s['name']} · {s['kind']}") for s in orphan_services[:6]], "open", n=len(orphan_services)))  # fmt: skip
    drill = [a for a in assets if a["simulated"]]
    # Nazar scans nothing: a service nobody registered is not in this answer, and that is said every time.
    missing = ["network_services_not_scanned"] + (["criticality_not_set"] if unrated else []) + (["services_not_registered"] if not services else [])  # fmt: skip
    return out(start, end, L("b27.summary", n=len(assets), ownerless=len(ownerless), critical=len(vital)), facts, missing=missing,
               severity="high" if vital else "medium" if ownerless or homeless or orphan_services else "low" if unrated or twins else "information",
               newest=newest_of(a["updated_at"] for a in assets), stale_after=180 * DAY, demo=len(drill) == len(assets), advice=["assign_asset_owners"] if ownerless or orphan_services else [], confidence=0.8)  # fmt: skip


# ---------- B28 Security Configuration & Compliance ----------


def read_b28(c, org, start, end) -> dict:
    return {
        # The newest audit of every device (or, where no device is linked, of every name).
        "audits": rows(c, """SELECT DISTINCT ON (coalesce(asset_id::text, name)) id, seq, name, control_kind, asset_id, rule_count, verdict, score, created_at,
                                    CASE WHEN jsonb_typeof(report -> 'findings') = 'array' THEN jsonb_array_length(report -> 'findings') ELSE 0 END AS findings
                             FROM control_audits WHERE org_id = %s ORDER BY coalesce(asset_id::text, name), created_at DESC LIMIT 500""", (org,)),
        "unaudited": rows(c, """SELECT a.id, a.name FROM assets a WHERE a.org_id = %s AND a.kind = 'firewall'
                                AND NOT EXISTS (SELECT 1 FROM control_audits u WHERE u.org_id = a.org_id AND u.asset_id = a.id) ORDER BY a.name LIMIT 100""", (org,)),
    }  # fmt: skip


def judge_b28(d, start, end) -> dict:
    audits, unaudited = d["audits"], d["unaudited"]
    walls = [R("asset", a["id"], a["name"]) for a in unaudited[:6]]
    if not audits:
        facts = [L("b28.unaudited", walls, "blind", n=len(unaudited))] if unaudited else []  # fmt: skip
        return out(start, end, L("b28.none"), facts, missing=["no_configuration_audit", "live_configuration_not_read"], advice=["upload_configuration"], confidence=0.3, insufficient=True)  # fmt: skip

    def ref(a):
        return R(
            "control_audit",
            a["id"],
            f"#{a['seq']} {a['name']} · {a['verdict']} · {a['score']}",
        )

    named = lambda found: [ref(a) for a in found[:6]]  # noqa: E731
    fresh = [a for a in audits if end - a["created_at"] <= AUDIT_AGE]
    old = [a for a in audits if end - a["created_at"] > AUDIT_AGE]
    broken = [a for a in fresh if a["verdict"] == "critical"]
    weak = [a for a in fresh if a["verdict"] == "weak"]
    by = Counter(a["control_kind"] for a in audits)
    facts = [L("b28.audits", n=len(audits), fresh=len(fresh), kinds=", ".join(f"{k} {n}" for k, n in by.most_common(6)), findings=sum(a["findings"] for a in fresh))]  # fmt: skip
    if broken:
        facts.append(L("b28.critical", named(broken), "open", n=len(broken)))
    if weak:
        facts.append(L("b28.weak", named(weak), "open", n=len(weak)))
    if old:
        # An old audit describes a configuration that may no longer be the one in force: it counts for nothing.
        facts.append(L("b28.old", named(old), "blind", n=len(old)))
    if unaudited:
        facts.append(L("b28.unaudited", walls, "blind", n=len(unaudited)))
    # What was audited is a file a person uploaded, checked against Nazar's own rules. It is not a CIS benchmark run.
    facts.append(L("b28.uploaded_file"))
    missing = ["live_configuration_not_read"] + (["configuration_audit_old"] if old else []) + (["firewalls_never_audited"] if unaudited else [])  # fmt: skip
    return out(start, end, L("b28.summary", n=len(fresh), critical=len(broken), weak=len(weak), old=len(old)), facts, missing=missing,
               severity="critical" if broken else "medium" if weak or old or unaudited else "information", newest=max(a["created_at"] for a in audits), stale_after=AUDIT_AGE,
               advice=(["fix_configuration_findings"] if broken or weak else []) + (["upload_configuration"] if old or unaudited else []), insufficient=not fresh, confidence=0.8 if fresh else 0.3)  # fmt: skip


# agent id -> (read, judge). B15 is absent on purpose: see the top of this file.
HANDLERS: dict[str, tuple] = {
    "B04": (read_b04, judge_b04),
    "B05": (sensor_reader(NETWORK), judge_b05),
    "B07": (sensor_reader(ENDPOINT), judge_b07),
    "B16": (read_b16, judge_b16),
    "B17": (read_b17, judge_b17),
    "B18": (read_b18, judge_b18),
    "B19": (read_b19, judge_b19),
    "B21": (read_b21, judge_b21),
    "B24": (read_b24, judge_b24),
    "B26": (read_b26, judge_b26),
    "B27": (read_b27, judge_b27),
    "B28": (read_b28, judge_b28),
}

# Taken in last, as grc_agents.py does: whichever module is imported first, the helpers are whole when a judge runs.
from . import agent_handlers as base  # noqa: E402
