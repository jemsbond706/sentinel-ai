"""Agents S02, S08, S09, S10, S14 and R03, R04, R10, R12: what Nazar's own stored records say, each from its own side.

Same contract as agent_handlers.py: `read` asks the database (SELECT only, one organization), `judge` is a pure
function of what was read. Nothing here connects to a device, a database of the owner, a target or a model.

The Red Team ones read what earlier, authorised work left behind (imported tool reports, passive web checks, offline
replays, engagement findings) and say in which state it is: open or closed, how old, what is still owed. They start
nothing and describe no technique.

Each answer also names what its catalogue entry promises and Nazar does not collect (LLDP tables, traces, restore
tests, server capacity), so a reader never takes a narrower picture for the whole one.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

HOUR, DAY = timedelta(hours=1), timedelta(days=1)
BUSINESS = ("service", "application", "database")
SLO_PERCENT, HARD_PERCENT, SLOW_MS, LEAST_SAMPLES = 99.0, 90.0, 500, 3
BACKUP_AGE = 7 * DAY  # the same limit coverage.py holds a backup to
REPORT_AGE, SCAN_AGE, REPLAY_AGE = 90 * DAY, 30 * DAY, 30 * DAY
LEVELS = {"info": "information", "informational": "information"}


def L(*args, **kwargs):
    return base.L(*args, **kwargs)


def R(*args, **kwargs):
    return base.R(*args, **kwargs)


def out(*args, **kwargs):
    return base.out(*args, **kwargs)


def rows(c, sql: str, args) -> list[dict]:
    return c.execute(sql, args).fetchall()


def latest(values):
    return max((v for v in values if v), default=None)


def percent(part, whole) -> float:
    return round(part / whole * 100, 2) if whole else 0.0


def real_first(found: list[dict], is_demo) -> tuple[list[dict], bool]:
    """Demo rows are never mixed into real ones: the real ones alone, or, when there are none, the demo ones marked."""
    real = [r for r in found if not is_demo(r)]
    return (real, False) if real else (found, bool(found))


# ---------- S02 Network Topology & Dependencies ----------


def read_s02(c, org, start, end) -> dict:
    return {
        "nodes": rows(c, "SELECT id, name, kind, criticality, updated_at FROM twin_nodes WHERE org_id = %s ORDER BY name LIMIT 2000", (org,)),
        "links": rows(c, "SELECT id, source_id, target_id, alternative, confidence, valid_from FROM twin_links WHERE org_id = %s AND valid_to IS NULL ORDER BY valid_from DESC LIMIT 5000", (org,)),
        "drawn": rows(c, "SELECT kind, count(*) AS n, max(created_at) AS newest FROM topology_links WHERE org_id = %s GROUP BY kind", (org,)),
    }  # fmt: skip


def judge_s02(d, start, end) -> dict:
    nodes, links = d["nodes"], d["links"]
    drawn = {r["kind"]: r["n"] for r in d["drawn"]}
    # Nazar has no LLDP, ARP or FDB table: the graph is what people declared, and the answer always says so.
    blind = ["lldp_fdb_not_collected"]
    if not nodes and not links and not drawn:
        return out(start, end, L("s02.empty"), missing=["dependency_map_empty", *blind], advice=["describe_dependencies"], confidence=0.3, insufficient=True)  # fmt: skip
    ref = lambda n: R("twin_node", n["id"], f"{n['name']} · {n['kind']}")  # noqa: E731
    needs = {x["source_id"] for x in links}
    alone = {x["source_id"] for x in links if not x["alternative"]}
    undeclared = [n for n in nodes if n["kind"] in BUSINESS and n["id"] not in needs]
    single = [n for n in nodes if (n["criticality"] or 0) >= 3 and n["id"] in alone]
    weak = [x for x in links if x["confidence"] < 50]
    facts = [L("s02.graph", nodes=len(nodes), links=len(links), kinds=", ".join(f"{k} {n}" for k, n in Counter(n["kind"] for n in nodes).most_common(6)) or "-")]  # fmt: skip
    if single:
        facts.append(L("s02.single", [ref(n) for n in single[:8]], "open", n=len(single)))  # fmt: skip
    if undeclared:
        facts.append(L("s02.undeclared", [ref(n) for n in undeclared[:8]], "blind", n=len(undeclared)))  # fmt: skip
    if weak:
        facts.append(L("s02.weak", n=len(weak), of=len(links)))
    if drawn:
        facts.append(L("s02.drawn", manual=drawn.get("manual", 0), hidden=drawn.get("hidden", 0)))  # fmt: skip
    newest = latest([*(n["updated_at"] for n in nodes), *(x["valid_from"] for x in links), *(r["newest"] for r in d["drawn"])])  # fmt: skip
    return out(start, end, L("s02.summary", nodes=len(nodes), links=len(links), single=len(single), undeclared=len(undeclared)), facts,
               severity="medium" if single else "low" if undeclared or weak else "information", newest=newest, stale_after=180 * DAY,
               missing=[*blind, *(["dependencies_not_declared"] if undeclared else [])], advice=["add_alternative_path"] if single else ["describe_dependencies"] if undeclared else [], confidence=0.7)  # fmt: skip


# ---------- S08 Database & Search Reliability ----------


def read_s08(c, org, start, end) -> dict:
    return {"sources": rows(c, "SELECT id, name, kind, status, checked_at, last_ok_at, latency_ms, errors FROM data_sources WHERE org_id = %s AND enabled ORDER BY name LIMIT 500", (org,))}  # fmt: skip


def judge_s08(d, start, end) -> dict:
    sources = d["sources"]
    # A connection check tells whether the server answers and how fast. Replication, lag and backups are inside the
    # server and are not read by anything in Nazar.
    inside = "database_internals_not_collected"
    if not sources:
        return out(start, end, L("s08.none"), missing=["no_data_source_connected", inside], advice=["add_data_source"], confidence=0.3, insufficient=True)  # fmt: skip

    def ref(s):
        return R("data_source", s["id"], f"{s['name']} · {s['kind']} · {s['status']}")

    tested = [s for s in sources if s["status"] != "untested"]
    untested = [s for s in sources if s["status"] == "untested"]
    facts = [L("s08.statuses", n=len(sources), statuses=", ".join(f"{k} {n}" for k, n in Counter(s["status"] for s in sources).most_common()))]  # fmt: skip
    if untested:
        facts.append(L("s08.untested", [ref(s) for s in untested[:8]], "blind", n=len(untested)))  # fmt: skip
    if not tested:
        return out(start, end, L("s08.unknown", n=len(sources)), facts, missing=["data_sources_untested", inside], advice=["check_data_sources"], confidence=0.3, insufficient=True)  # fmt: skip
    bad = [s for s in tested if s["status"] != "connected"]
    old = [s for s in tested if s["checked_at"] is None or end - s["checked_at"] > DAY]
    slow = [s for s in tested if s["status"] == "connected" and (s["latency_ms"] or 0) > 1000]  # fmt: skip
    if bad:
        facts.append(L("s08.failing", [ref(s) for s in bad[:8]], "open", n=len(bad)))
    if slow:
        facts.append(L("s08.slow", [R("data_source", s["id"], f"{s['name']} · {s['latency_ms']} ms") for s in slow[:8]], n=len(slow)))  # fmt: skip
    if old:
        facts.append(L("s08.unchecked", [ref(s) for s in old[:8]], "blind", n=len(old)))
    level = "high" if len(bad) == len(tested) else "medium" if bad else "low" if slow or old or untested else "information"  # fmt: skip
    return out(start, end, L("s08.summary", n=len(sources), connected=len(tested) - len(bad), failing=len(bad), untested=len(untested)), facts, severity=level,
               newest=latest(s["checked_at"] for s in tested), stale_after=DAY, missing=[inside, *(["data_sources_not_rechecked"] if old else [])],
               advice=["check_data_sources"] if bad or old else [], confidence=0.6 if old else 0.8)  # fmt: skip


# ---------- S09 Application & API SRE ----------


def read_s09(c, org, start, end) -> dict:
    return {"assets": rows(c, """SELECT a.id, a.name, a.simulated, count(*) AS n, count(*) FILTER (WHERE s.reachable) AS up,
                                        percentile_cont(0.95) WITHIN GROUP (ORDER BY s.latency_ms) AS p95, max(s.observed_at) AS newest
                                 FROM monitoring_samples s JOIN assets a ON a.org_id = s.org_id AND a.id = s.asset_id
                                 WHERE s.org_id = %s AND s.observed_at >= %s AND s.observed_at < %s GROUP BY a.id, a.name, a.simulated ORDER BY a.name LIMIT 2000""", (org, start, end))}  # fmt: skip


def judge_s09(d, start, end) -> dict:
    # Probes say whether a registered address answered and how fast. No request path, error code or trace is stored.
    beyond = "application_traces_not_collected"
    found, demo = real_first(d["assets"], lambda a: a["simulated"])
    if not found:
        return out(start, end, L("s09.none"), missing=["no_probe_samples_in_period", beyond], advice=["enable_monitoring_schedule"], confidence=0.3, insufficient=True)  # fmt: skip
    judged = [a for a in found if a["n"] >= LEAST_SAMPLES]
    newest = latest(a["newest"] for a in found)
    if not judged:
        return out(start, end, L("s09.too_few", n=len(found), least=LEAST_SAMPLES), missing=["too_few_probe_samples", beyond], newest=newest, stale_after=HOUR, demo=demo, confidence=0.3, insufficient=True)  # fmt: skip
    share = lambda a: percent(a["up"], a["n"])  # noqa: E731
    breach = sorted((a for a in judged if share(a) < SLO_PERCENT), key=share)
    hard = [a for a in breach if share(a) < HARD_PERCENT]
    slow = sorted((a for a in judged if a["p95"] is not None and a["p95"] > SLOW_MS), key=lambda a: -a["p95"])  # fmt: skip
    samples, up = sum(a["n"] for a in judged), sum(a["up"] for a in judged)
    facts = [L("s09.overall", assets=len(judged), samples=samples, percent=percent(up, samples), target=SLO_PERCENT)]  # fmt: skip
    if breach:
        facts.append(L("s09.breaches", [R("asset", a["id"], f"{a['name']} · {share(a)}%") for a in breach[:8]], "open", n=len(breach), target=SLO_PERCENT))  # fmt: skip
    if slow:
        facts.append(L("s09.slow", [R("asset", a["id"], f"{a['name']} · {int(a['p95'])} ms") for a in slow[:8]], n=len(slow), ms=SLOW_MS))  # fmt: skip
    if len(judged) < len(found):
        facts.append(L("s09.thin", tag="blind", n=len(found) - len(judged), least=LEAST_SAMPLES))  # fmt: skip
    return out(start, end, L("s09.summary", assets=len(judged), percent=percent(up, samples), breaches=len(breach), slow=len(slow)), facts,
               severity="high" if hard else "medium" if breach else "low" if slow else "information", newest=newest, stale_after=HOUR, demo=demo,
               missing=[beyond], advice=["investigate_availability"] if breach else [], confidence=0.8)  # fmt: skip


# ---------- S10 Backup & Disaster Recovery ----------


def read_s10(c, org, start, end) -> dict:
    return {"assets": rows(c, """SELECT a.id, a.name, a.kind, a.simulated, d.backup_required, d.last_backup_at, d.last_backup_ok, d.backup_source
                                 FROM assets a LEFT JOIN asset_details d ON d.org_id = a.org_id AND d.asset_id = a.id
                                 WHERE a.org_id = %s AND a.kind IN ('server', 'vm') ORDER BY a.name LIMIT 3000""", (org,))}  # fmt: skip


def judge_s10(d, start, end) -> dict:
    # What a device's passport holds is the last backup result a person or an import wrote down. A restore that was
    # tried, and RPO/RTO targets per system, are stored nowhere.
    beyond = "restore_tests_not_recorded"
    found, demo = real_first(d["assets"], lambda a: a["simulated"])
    need = [a for a in found if a["backup_required"] is not False]
    if not need:
        return out(start, end, L("s10.no_scope", n=len(found)), missing=["no_backup_scope", beyond], advice=["record_backup_requirement"], demo=demo, confidence=0.3, insufficient=True)  # fmt: skip

    def ref(a):
        return R(
            "asset",
            a["id"],
            f"{a['name']} · {a['last_backup_at']:%Y-%m-%d}"
            if a["last_backup_at"]
            else a["name"],
        )

    unknown = [a for a in need if a["last_backup_ok"] is None]
    failed = [a for a in need if a["last_backup_ok"] is False]
    passed = [a for a in need if a["last_backup_ok"]]
    old = [a for a in passed if a["last_backup_at"] is None or end - a["last_backup_at"] > BACKUP_AGE]  # fmt: skip
    good = len(passed) - len(old)
    newest = latest(a["last_backup_at"] for a in need)
    if len(unknown) == len(need):
        return out(start, end, L("s10.unknown", n=len(need)), [L("s10.unrecorded", [ref(a) for a in unknown[:8]], "blind", n=len(unknown))],
                   missing=["backup_results_not_recorded", beyond], advice=["record_backup_results"], demo=demo, confidence=0.3, insufficient=True)  # fmt: skip
    facts = [L("s10.coverage", need=len(need), good=good, percent=percent(good, len(need)), days=BACKUP_AGE.days)]  # fmt: skip
    if failed:
        facts.append(L("s10.failed", [ref(a) for a in failed[:8]], "open", n=len(failed)))  # fmt: skip
    if old:
        facts.append(L("s10.old", [ref(a) for a in old[:8]], "open", n=len(old), days=BACKUP_AGE.days))  # fmt: skip
    if unknown:
        facts.append(L("s10.unrecorded", [ref(a) for a in unknown[:8]], "blind", n=len(unknown)))  # fmt: skip
    if len(need) < len(found):
        facts.append(L("s10.excluded", n=len(found) - len(need)))
    return out(start, end, L("s10.summary", need=len(need), good=good, failed=len(failed), unknown=len(unknown)), facts,
               severity="high" if failed else "medium" if old or unknown else "information", newest=newest, stale_after=BACKUP_AGE, demo=demo,
               missing=[beyond, *(["backup_results_not_recorded"] if unknown else [])], advice=["check_backup_system"] if failed or old else ["record_backup_results"] if unknown else [], confidence=0.75)  # fmt: skip


# ---------- S14 Capacity & SLA Analyst ----------


def read_s14(c, org, start, end) -> dict:
    return {"forecasts": rows(c, "SELECT kind, subject, metric, body, made_at, origin FROM forecasts WHERE org_id = %s ORDER BY made_at DESC LIMIT 2000", (org,))}  # fmt: skip


def judge_s14(d, start, end) -> dict:
    # forecast.py projects data centre readings only (load, power, runtime, fuel, temperatures). Server disk and CPU
    # capacity and an SLA projection are not computed by anything, and the answer says so every time.
    beyond = "only_datacenter_readings_forecast"
    found, demo = real_first(d["forecasts"], lambda f: f["origin"] != "production")
    demo = demo and all(f["origin"] == "synthetic" for f in found)
    if not found:
        return out(start, end, L("s14.none"), missing=["no_forecast_computed", beyond], advice=["connect_datacenter_history"], confidence=0.3, insufficient=True)  # fmt: skip
    newest = latest(f["made_at"] for f in found)
    by = Counter(f["body"].get("state") for f in found)
    states = L("s14.states", n=len(found), trend=by["trend"], flat=by["no_trend"], little=by["little_data"])  # fmt: skip
    if by["little_data"] == len(found):
        return out(start, end, L("s14.too_short", n=len(found)), [states], missing=["history_too_short", beyond], newest=newest, stale_after=3 * HOUR, demo=demo, confidence=0.3, insufficient=True)  # fmt: skip
    due = sorted((f for f in found if f["body"].get("state") == "trend" and f["body"].get("limit")), key=lambda f: f["body"]["limit"]["days"])  # fmt: skip

    def ref(f):
        limit = f["body"]["limit"]
        return R("forecast", f"{f['subject']}/{f['metric']}", f"{f['body'].get('name') or f['subject']} · {f['metric']} → {limit['key']} ~{limit['days']}d ({limit['earliest']}–{limit['latest']})")  # fmt: skip

    soon = [f for f in due if f["body"]["limit"]["key"].endswith("critical") and f["body"]["limit"]["days"] <= 3]  # fmt: skip
    facts = [states]
    if by["little_data"]:
        facts.append(L("s14.little", tag="blind", n=by["little_data"]))
    # A projection is a guess with a range, never a measurement: it is kept among the hypotheses.
    guesses = [L("s14.limit_expected", [ref(f) for f in due[:8]], n=len(due), days=14)] if due else []  # fmt: skip
    trust = min((f["body"].get("confidence") or 0 for f in due), default=70) / 100
    return out(start, end, L("s14.summary", n=len(found), trend=by["trend"], due=len(due)), facts, hypotheses=guesses,
               severity="high" if soon else "medium" if due else "information", newest=newest, stale_after=3 * HOUR, demo=demo,
               missing=[beyond, *(["history_too_short"] if by["little_data"] else [])], advice=["plan_capacity_before_limit"] if due else [], confidence=min(trust, 0.8))  # fmt: skip


# ---------- R03 Asset Port & Service Assessment ----------


def read_r03(c, org, start, end) -> dict:
    return {
        # Reports of tools the Red Team ran earlier under its own authorization and a person imported. Counted, not replayed.
        "reports": rows(c, """SELECT id, format, name, synthetic, (summary ->> 'hosts')::int AS hosts, at,
                                     (SELECT count(*) FROM jsonb_array_elements(events) e WHERE e ->> 'kind' = 'discovery') AS services,
                                     (SELECT count(*) FROM jsonb_array_elements(events) e WHERE e ->> 'kind' = 'finding') AS findings
                              FROM purple_imports WHERE org_id = %s AND format IN ('nmap', 'metasploit') ORDER BY at DESC LIMIT 100""", (org,)),
        "profiles": rows(c, "SELECT count(*) AS n, count(*) FILTER (WHERE cardinality(open_ports) > 0) AS with_ports, max(updated_at) AS newest FROM device_profiles WHERE org_id = %s", (org,))[0],
    }  # fmt: skip


def judge_r03(d, start, end) -> dict:
    profiles = d["profiles"]
    reports, demo = real_first(d["reports"], lambda r: r["synthetic"])
    if not reports and not profiles["with_ports"]:
        return out(start, end, L("r03.none"), [L("r03.nothing_scanned")], missing=["no_scanner_report_imported"], advice=["import_authorized_report"], confidence=0.3, insufficient=True)  # fmt: skip
    facts = []
    newest = latest(r["at"] for r in reports)
    old = bool(reports) and end - newest > REPORT_AGE
    services, findings = sum(r["services"] or 0 for r in reports), sum(r["findings"] or 0 for r in reports)  # fmt: skip
    if reports:
        facts.append(L("r03.reports", [R("lab_import", r["id"], f"{r['name']} · {r['format']} · {r['at']:%Y-%m-%d}") for r in reports[:8]],
                       n=len(reports), hosts=sum(r["hosts"] or 0 for r in reports), services=services))  # fmt: skip
    if findings:
        facts.append(L("r03.findings", tag="open", n=findings))
    if profiles["with_ports"]:
        facts.append(L("r03.profiles", n=profiles["with_ports"], of=profiles["n"]))
    if old:
        facts.append(L("r03.old", tag="blind", days=REPORT_AGE.days, at=newest))
    # Said in every answer on purpose: this agent read reports and started no tool.
    facts.append(L("r03.nothing_scanned"))
    return out(start, end, L("r03.summary", n=len(reports), services=services, profiles=profiles["with_ports"]), facts, severity="low" if findings else "information",
               newest=latest([newest, profiles["newest"]]), stale_after=REPORT_AGE, demo=demo, missing=["scanner_reports_outdated"] if old else [],
               advice=["import_authorized_report"] if old or not reports else [], confidence=0.7)  # fmt: skip


# ---------- R04 Web Application Audit ----------

LAST_SCANS = "(SELECT DISTINCT ON (system_id) id, target_url, finished_at FROM web_scans WHERE org_id = %s AND state = 'done' AND finished_at IS NOT NULL ORDER BY system_id, finished_at DESC) s"


def read_r04(c, org, start, end) -> dict:
    return {
        # The last finished passive check of every registered web system, with its findings by risk.
        "scans": rows(c, f"""SELECT s.id, s.target_url, s.finished_at, count(f.id) FILTER (WHERE f.risk = 'high') AS high, count(f.id) FILTER (WHERE f.risk = 'medium') AS medium,
                                    count(f.id) FILTER (WHERE f.risk = 'low') AS low, count(f.id) FILTER (WHERE f.risk = 'informational') AS info
                             FROM {LAST_SCANS} LEFT JOIN web_findings f ON f.org_id = %s AND f.scan_id = s.id
                             GROUP BY s.id, s.target_url, s.finished_at ORDER BY s.finished_at DESC LIMIT 200""", (org, org)),
        "top": rows(c, f"SELECT f.name, f.risk, count(*) AS n FROM {LAST_SCANS} JOIN web_findings f ON f.org_id = %s AND f.scan_id = s.id WHERE f.risk IN ('high', 'medium') GROUP BY f.name, f.risk ORDER BY (f.risk = 'high') DESC, n DESC LIMIT 5", (org, org)),
        "unfinished": rows(c, "SELECT state, count(*) AS n FROM web_scans WHERE org_id = %s AND state IN ('failed', 'refused', 'stopped') AND requested_at >= %s AND requested_at < %s GROUP BY state", (org, start, end)),
    }  # fmt: skip


def judge_r04(d, start, end) -> dict:
    scans = d["scans"]
    undone = sum(r["n"] for r in d["unfinished"])
    broken = [L("r04.unfinished", tag="blind", n=undone, states=", ".join(f"{r['state']} {r['n']}" for r in d["unfinished"]))] if undone else []  # fmt: skip
    if not scans:
        return out(start, end, L("r04.none"), broken, missing=["no_passive_web_check"], advice=["request_passive_check_in_scope"], confidence=0.3, insufficient=True)  # fmt: skip

    def ref(s):
        return R(
            "web_scan",
            s["id"],
            f"{s['target_url']} · high {s['high']}, medium {s['medium']}",
        )

    total = {k: sum(s[k] for s in scans) for k in ("high", "medium", "low", "info")}
    risky = sorted((s for s in scans if s["high"] or s["medium"]), key=lambda s: (-s["high"], -s["medium"]))  # fmt: skip
    old = [s for s in scans if end - s["finished_at"] > SCAN_AGE]
    facts = [L("r04.risks", n=len(scans), **total)]
    if risky:
        facts.append(L("r04.targets", [ref(s) for s in risky[:8]], "open", n=len(risky)))  # fmt: skip
    if d["top"]:
        facts.append(L("r04.top", names="; ".join(f"{r['name']} ({r['risk']}, {r['n']})" for r in d["top"])))  # fmt: skip
    if old:
        facts.append(L("r04.old", [ref(s) for s in old[:8]], "blind", n=len(old), days=SCAN_AGE.days))  # fmt: skip
    return out(start, end, L("r04.summary", n=len(scans), high=total["high"], medium=total["medium"], old=len(old)), [*facts, *broken],
               severity="high" if total["high"] else "medium" if total["medium"] else "low" if total["low"] else "information",
               newest=latest(s["finished_at"] for s in scans), stale_after=SCAN_AGE, missing=["web_checks_outdated"] if old else [],
               # Passive rules see headers and pages. What needs a signed-in session or an active test is outside this picture.
               advice=[*(["fix_web_findings"] if risky else []), *(["request_passive_check_in_scope"] if old else [])], confidence=0.75)  # fmt: skip


# ---------- R10 Security Control Validation ----------


def read_r10(c, org, start, end) -> dict:
    return {
        "replays": rows(c, "SELECT DISTINCT ON (scenario) id, scenario, passed, tp, fn, no_telemetry, at FROM exercise_runs WHERE org_id = %s ORDER BY scenario, seq DESC LIMIT 500", (org,)),
        "labs": rows(c, """SELECT DISTINCT ON (scenario) id, scenario, (scorecard ->> 'detection_coverage')::float AS coverage, (scorecard ->> 'recall')::float AS recall,
                                  retest ->> 'result' AS retest, cardinality(skipped) AS skipped, at FROM purple_runs WHERE org_id = %s ORDER BY scenario, seq DESC LIMIT 200""", (org,)),
    }  # fmt: skip


def judge_r10(d, start, end) -> dict:
    replays, labs = d["replays"], d["labs"]
    if not replays and not labs:
        return out(start, end, L("r10.none"), missing=["no_detection_replay"], advice=["replay_scenarios_offline"], confidence=0.3, insufficient=True)  # fmt: skip
    replay = lambda r: R("exercise_run", r["id"], f"{r['scenario']} · missed {r['fn']}")  # noqa: E731

    def lab(r):
        return R(
            "purple_run",
            r["id"],
            f"{r['scenario']} · {percent(r['coverage'] or 0, 1)}%",
        )

    failed = [r for r in replays if not r["passed"]]
    unseen = [r for r in replays if r["no_telemetry"]]
    measured = [r for r in labs if r["coverage"] is not None]
    low = sorted((r for r in measured if r["coverage"] < 0.8), key=lambda r: r["coverage"])  # fmt: skip
    worse = [r for r in labs if r["retest"] == "regressed"]
    skipped = [r for r in labs if r["skipped"]]
    old = [r for r in (*replays, *labs) if end - r["at"] > REPLAY_AGE]
    facts = []
    if replays:
        facts.append(L("r10.replays", n=len(replays), passed=len(replays) - len(failed)))  # fmt: skip
    if failed:
        facts.append(L("r10.failed", [replay(r) for r in failed[:8]], "open", n=len(failed)))  # fmt: skip
    if labs:
        facts.append(L("r10.labs", n=len(labs), percent=percent(sum(r["coverage"] for r in measured), len(measured)) if measured else 0.0))  # fmt: skip
    if low:
        facts.append(L("r10.low", [lab(r) for r in low[:8]], "open", n=len(low)))
    if worse:
        facts.append(L("r10.regressed", [lab(r) for r in worse[:8]], "open", n=len(worse)))  # fmt: skip
    if unseen or skipped:
        facts.append(L("r10.no_telemetry", [*(replay(r) for r in unseen[:4]), *(lab(r) for r in skipped[:4])], "blind", n=len(unseen) + len(skipped)))  # fmt: skip
    if old:
        facts.append(L("r10.old", tag="blind", n=len(old), days=REPLAY_AGE.days))
    # Prepared, harmless records replayed offline: a rule that passes here has still not been proven on a live sensor.
    facts.append(L("r10.synthetic_basis"))
    return out(start, end, L("r10.summary", scenarios=len(replays) + len(labs), failed=len(failed), low=len(low), regressed=len(worse)), facts,
               severity="high" if failed or worse else "medium" if low or unseen or skipped else "information", newest=latest(r["at"] for r in (*replays, *labs)), stale_after=REPLAY_AGE,
               missing=["not_proven_on_live_sensor", *(["telemetry_missing_in_replay"] if unseen or skipped else []), *(["replays_outdated"] if old else [])],
               advice=["tune_missed_detections"] if failed or low or worse else ["replay_scenarios_offline"] if old else [], confidence=0.8)  # fmt: skip


# ---------- R12 Purple Team & Assessment Report ----------


def read_r12(c, org, start, end) -> dict:
    return {
        "engagements": rows(c, "SELECT id, seq, title, state, ends_at, created_at FROM pentest_engagements WHERE org_id = %s AND state <> 'cancelled' ORDER BY created_at DESC LIMIT 200", (org,)),
        "findings": rows(c, """SELECT f.id, f.seq, f.engagement_id, f.title, f.severity, f.status, f.vulnerability_id, f.updated_at, v.status AS register_status, v.due_at
                               FROM pentest_findings f JOIN pentest_engagements e ON e.org_id = f.org_id AND e.id = f.engagement_id AND e.state <> 'cancelled'
                               LEFT JOIN vulnerabilities v ON v.org_id = f.org_id AND v.id = f.vulnerability_id
                               WHERE f.org_id = %s ORDER BY f.updated_at DESC LIMIT 3000""", (org,)),
    }  # fmt: skip


def judge_r12(d, start, end) -> dict:
    engagements, findings = d["engagements"], d["findings"]
    # Which finding a detection rule would have caught is recorded nowhere, so the two sides are not joined here.
    beyond = "detections_not_linked_to_findings"
    if not engagements:
        return out(start, end, L("r12.none"), missing=["no_assessment_recorded", beyond], advice=["record_assessment_results"], confidence=0.3, insufficient=True)  # fmt: skip

    # A reference leads to the engagement, where the finding is shown with its evidence.
    def ref(f):
        return R(
            "pentest_engagement",
            f["engagement_id"],
            f"#{f['seq']} {f['title']} · {f['severity']}",
        )

    confirmed = [f for f in findings if f["status"] == "confirmed"]
    drafts = [f for f in findings if f["status"] == "draft"]
    loose = [f for f in confirmed if not f["vulnerability_id"]]
    unresolved = [f for f in confirmed if f["register_status"] in ("open", "in_progress")]  # fmt: skip
    late = [f for f in unresolved if f["due_at"] and f["due_at"] < end]
    fixed = [f for f in confirmed if f["register_status"] == "fixed"]
    owed = [e for e in engagements if e["state"] in ("active", "reporting") and e["ends_at"] < end]  # fmt: skip
    by = Counter(f["severity"] for f in confirmed)
    facts = [
        L("r12.engagements", n=len(engagements), states=", ".join(f"{k} {n}" for k, n in Counter(e["state"] for e in engagements).most_common())),
        L("r12.confirmed", n=len(confirmed), critical=by["critical"], high=by["high"], medium=by["medium"], low=by["low"] + by["info"]),
    ]  # fmt: skip
    for code, found in (("r12.untracked", loose), ("r12.unresolved", unresolved), ("r12.overdue", late), ("r12.retest", fixed), ("r12.drafts", drafts)):  # fmt: skip
        if found:
            facts.append(L(code, [ref(f) for f in found[:6]], "open", n=len(found)))
    if owed:
        facts.append(L("r12.report_owed", [R("pentest_engagement", e["id"], f"#{e['seq']} {e['title']}") for e in owed[:6]], "open", n=len(owed)))  # fmt: skip
    newest = latest([*(f["updated_at"] for f in findings), *(e["created_at"] for e in engagements)])  # fmt: skip
    return out(start, end, L("r12.summary", confirmed=len(confirmed), unresolved=len(loose) + len(unresolved), retest=len(fixed), drafts=len(drafts)), facts,
               severity=base.worst(LEVELS.get(f["severity"], f["severity"]) for f in (*loose, *unresolved)), newest=newest, stale_after=365 * DAY, missing=[beyond],
               advice=[*(["promote_confirmed_findings"] if loose else []), *(["retest_fixed_findings"] if fixed else []), *(["triage_draft_findings"] if drafts else [])], confidence=0.8)  # fmt: skip


# agent id -> (read, judge)
HANDLERS = {
    "S02": (read_s02, judge_s02), "S08": (read_s08, judge_s08), "S09": (read_s09, judge_s09), "S10": (read_s10, judge_s10), "S14": (read_s14, judge_s14),
    "R03": (read_r03, judge_r03), "R04": (read_r04, judge_r04), "R10": (read_r10, judge_r10), "R12": (read_r12, judge_r12),
}  # fmt: skip


# Taken in last, as grc_agents.py does: agent_handlers will end by taking this module in, so whichever is imported
# first, both are whole.
from . import agent_handlers as base  # noqa: E402
