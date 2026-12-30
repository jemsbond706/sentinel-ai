"""Agents A01, A02, A06, A09, G07, G09 and G10: what Nazar's own stored records say, each from its own side.

Same contract as agent_handlers.py: `read` only asks the database (one organization, SELECT only), `judge` is a pure
function of what was read. None of them calls a model, sends a message or touches a device.

Only counts, identifiers, states and times leave this module. A document's title, a person's name, the text of a
prompt, a recipient's address or the wording of an error is never read into an answer: a reference is named by its
kind and the first characters of its id.

Left unbuilt on purpose, because Nazar stores nothing they could honestly read: A03 (prompt templates are code, not
records), A08 (no flow or automation indicators), A10 (no evaluation set or scores), A11 (no quota, no stored GPU or
memory samples), A12 (no model artifact checksums or licences).
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

MIN, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)


def L(*args, **kwargs):
    return base.L(*args, **kwargs)


def R(*args, **kwargs):
    return base.R(*args, **kwargs)


def out(*args, **kwargs):
    return base.out(*args, **kwargs)


def rows(c, sql: str, args) -> list[dict]:
    return c.execute(sql, args).fetchall()


def one(c, sql: str, args) -> dict:
    return c.execute(sql, args).fetchone() or {}


def short(key) -> str:
    return str(key)[:8]


def old(newest, end, after: timedelta) -> bool:
    return newest is None or end - newest > after


# ---------- A01 Model Registry & Router ----------
# Is the model the organization selected the one that really answers, and were the stored vectors made with the
# selected embedding model? (A04 measures how the requests went; this one asks which model they went to.)

WANTED = {"chat": "chat_model", "embed": "embedding_model"}


def read_a01(c, org, start, end) -> dict:
    return {
        "selected": one(c, "SELECT chat_model, embedding_model, updated_at FROM ai_settings WHERE org_id = %s", (org,)) or None,
        "served": rows(c, "SELECT operation, model, count(*) AS n, max(occurred_at) AS newest FROM ai_usage WHERE org_id = %s AND occurred_at >= %s AND occurred_at < %s GROUP BY 1, 2 ORDER BY n DESC LIMIT 50", (org, start, end)),
        "vectors": rows(c, "SELECT embedding_model AS model, count(*) AS n FROM knowledge_chunks WHERE org_id = %s AND embedding_model IS NOT NULL GROUP BY 1 ORDER BY n DESC LIMIT 20", (org,)),
    }  # fmt: skip


def judge_a01(d, start, end) -> dict:
    chosen, served, vectors = d["selected"], d["served"], d["vectors"]
    if not chosen and not served:
        return out(start, end, L("a01.none"), missing=["model_not_selected"], advice=["select_model"], confidence=0.3, insufficient=True)  # fmt: skip
    model = lambda name: R("model", name)  # noqa: E731
    total = sum(r["n"] for r in served)
    # The built-in stand-in answers under its own name whatever was selected: a drill, not a routing fault.
    drill = bool(served) and all(str(r["model"]).startswith("mock-") for r in served)
    changed = bool(chosen and chosen["updated_at"] and chosen["updated_at"] >= start)
    other = [r for r in served if chosen and not drill and r["operation"] in WANTED and r["model"] != chosen[WANTED[r["operation"]]]]  # fmt: skip
    odd = [v for v in vectors if chosen and v["model"] != chosen["embedding_model"]]
    off = sum(r["n"] for r in other)
    facts = [L("a01.selected", chat=chosen["chat_model"], embedding=chosen["embedding_model"], at=chosen["updated_at"]) if chosen else L("a01.default", (), "blind")]  # fmt: skip
    if served:
        facts.append(L("a01.served", n=total, models=", ".join(f"{r['operation']}: {r['model']} {r['n']}" for r in served[:6])))  # fmt: skip
    if drill:
        facts.append(L("a01.mock", n=total))
    if other and changed:
        # The selection changed inside the period, so requests to the former model are what one expects to see.
        facts.append(L("a01.switched", [model(r["model"]) for r in other[:6]], n=off))
    elif other:
        facts.append(L("a01.off_selection", [model(r["model"]) for r in other[:6]], "open", n=off))  # fmt: skip
    if odd:
        facts.append(L("a01.vectors_mixed", [model(v["model"]) for v in odd[:6]], "open", n=sum(v["n"] for v in odd)))  # fmt: skip
    astray = bool(other) and not changed
    return out(start, end, L("a01.summary", n=total, models=len({r["model"] for r in served}), off=off if astray else 0) if served else L("a01.idle"), facts,
               severity="medium" if astray or odd else "information", newest=max((r["newest"] for r in served if r["newest"]), default=None), stale_after=DAY,
               demo=drill, insufficient=not served, confidence=0.4 if not served else 0.6 if not chosen else 0.9,
               missing=([] if chosen else ["model_selection_default"]) + ([] if served else ["model_idle_in_period"]),
               advice=(["check_model_routing"] if astray else []) + (["reindex_knowledge"] if odd else []))  # fmt: skip


# ---------- A02 RAG Knowledge Curator ----------
# In what state is the library the answers are grounded on: indexed, stuck, searchable by words only, or holding
# passages that look like instructions to the model?


def read_a02(c, org, start, end) -> dict:
    return {
        "states": rows(c, "SELECT status, count(*) AS n, coalesce(sum(chunk_count), 0) AS chunks, count(*) FILTER (WHERE uploaded_at >= %s AND uploaded_at < %s) AS added, max(coalesce(indexed_at, uploaded_at)) AS newest FROM knowledge_documents WHERE org_id = %s GROUP BY status", (start, end, org)),
        "categories": one(c, "SELECT count(DISTINCT category) AS n FROM knowledge_documents WHERE org_id = %s", (org,)).get("n") or 0,
        "trouble": rows(c, "SELECT id, category, status, error, chunk_count, flagged_chunks, uploaded_at FROM knowledge_documents WHERE org_id = %s AND (status <> 'indexed' OR flagged_chunks > 0 OR chunk_count = 0) ORDER BY uploaded_at DESC LIMIT 200", (org,)),
    }  # fmt: skip


def judge_a02(d, start, end) -> dict:
    by = {r["status"]: r for r in d["states"]}
    total = sum(r["n"] for r in by.values())
    if not total:
        return out(start, end, L("a02.none"), missing=["knowledge_base_empty"], advice=["upload_approved_documents"], confidence=0.3, insufficient=True)  # fmt: skip
    ref = lambda x: R("document", x["id"], f"{x['category']} · {short(x['id'])}")  # noqa: E731
    named = lambda found: [ref(x) for x in found[:6]]  # noqa: E731
    stuck = [x for x in d["trouble"] if x["status"] == "processing" and end - x["uploaded_at"] > 30 * MIN]  # fmt: skip
    words = [x for x in d["trouble"] if x["status"] == "keyword_only"]
    flagged = [x for x in d["trouble"] if x["flagged_chunks"]]
    hollow = [x for x in d["trouble"] if not x["chunk_count"] and x["status"] != "processing"]  # fmt: skip
    wordy = by["keyword_only"]["n"] if "keyword_only" in by else 0
    newest = max((r["newest"] for r in by.values() if r["newest"]), default=None)
    aged = old(newest, end, 180 * DAY)
    facts = [L("a02.library", n=total, chunks=int(sum(r["chunks"] for r in by.values())), categories=d["categories"], added=sum(r["added"] for r in by.values()))]  # fmt: skip
    if stuck:
        facts.append(L("a02.stuck", named(stuck), "open", n=len(stuck)))
    if wordy:
        why = Counter(x["error"] or "?" for x in words)
        facts.append(L("a02.keyword_only", named(words), "blind", n=wordy, reasons=", ".join(f"{k} {n}" for k, n in why.most_common(4)) or "?"))  # fmt: skip
    if flagged:
        facts.append(L("a02.flagged", named(flagged), "open", n=len(flagged), chunks=sum(x["flagged_chunks"] for x in flagged)))  # fmt: skip
    if hollow:
        facts.append(L("a02.empty_docs", named(hollow), n=len(hollow)))
    return out(start, end, L("a02.summary", n=total, indexed=by["indexed"]["n"] if "indexed" in by else 0, trouble=len(stuck) + wordy + len(flagged)), facts,
               severity="medium" if stuck or wordy or flagged else "low" if hollow else "information", newest=newest, stale_after=180 * DAY, confidence=0.85,
               missing=(["knowledge_without_vectors"] if wordy else []) + (["knowledge_not_refreshed"] if aged else []),
               advice=(["reindex_knowledge"] if stuck or wordy else []) + (["review_flagged_documents"] if flagged else []))  # fmt: skip


# ---------- A06 AI Agent Behavior Monitor ----------
# How do the agents themselves behave over time: which fail run after run, which repeat one error, which went
# silent on the timetable, which never reach an answer? (G01 counts the queue; this one looks for patterns.)

BAD = ("FAILED", "TIMED_OUT")
TASKS = "FROM cc_tasks WHERE org_id = %s AND created_at >= %s AND created_at < %s AND agent_id <> 'A06'"


def read_a06(c, org, start, end) -> dict:
    off = {r["agent_id"] for r in rows(c, "SELECT agent_id FROM cc_agent_settings WHERE org_id = %s AND NOT enabled", (org,))}  # fmt: skip
    return {
        "stopped": bool(one(c, "SELECT stopped FROM cc_control WHERE org_id = %s", (org,)).get("stopped")),
        # Who should have run by itself: built, on the timetable and not switched off by the organization.
        "timetable": {key: base.AGENTS[key]["schedule_minutes"] for key in base.HANDLERS if key != "A06" and key not in off and base.AGENTS[key]["schedule_minutes"]},
        "agents": rows(c, f"""SELECT agent_id, count(*) AS n, count(*) FILTER (WHERE state = 'FAILED') AS failed, count(*) FILTER (WHERE state = 'TIMED_OUT') AS timed_out,
                                    count(*) FILTER (WHERE state = 'SUCCEEDED') AS answered, count(*) FILTER (WHERE state = 'SUCCEEDED' AND output ->> 'status' = 'evidence_insufficient') AS unsure,
                                    max(created_at) AS newest {TASKS} GROUP BY agent_id ORDER BY agent_id LIMIT 200""", (org, start, end)),
        "latest": rows(c, f"SELECT agent_id, state FROM (SELECT agent_id, state, row_number() OVER (PARTITION BY agent_id ORDER BY created_at DESC) AS k {TASKS}) t WHERE k <= 3 ORDER BY agent_id, k LIMIT 600", (org, start, end)),
        "errors": rows(c, f"SELECT agent_id, error, count(*) AS n {TASKS} AND state IN ('FAILED', 'TIMED_OUT') AND error IS NOT NULL GROUP BY 1, 2 HAVING count(*) >= 3 ORDER BY n DESC LIMIT 20", (org, start, end)),
        "last": rows(c, "SELECT agent_id, max(created_at) AS at FROM cc_tasks WHERE org_id = %s AND trigger = 'scheduled' AND created_at >= %s GROUP BY agent_id LIMIT 200", (org, end - 30 * DAY)),
    }  # fmt: skip


def judge_a06(d, start, end) -> dict:
    agents, stopped = d["agents"], d["stopped"]
    total = sum(a["n"] for a in agents)
    if not total:
        return out(start, end, L("a06.none"), [L("a06.stopped", (), "blind")] if stopped else [], missing=["agents_stopped" if stopped else "no_agent_run_in_period"],
                   advice=[] if stopped else ["check_scheduler"], stale_after=HOUR, confidence=0.3, insufficient=True)  # fmt: skip
    ref = lambda key, note="": R("agent", key, f"{key} · {note}" if note else key)  # noqa: E731
    runs: dict[str, list[str]] = {}
    for r in d["latest"]:
        runs.setdefault(r["agent_id"], []).append(r["state"])
    streak = sorted(k for k, states in runs.items() if len(states) >= 3 and all(s in BAD for s in states[:3]))  # fmt: skip
    timed = [a for a in agents if a["timed_out"]]
    never = [a for a in agents if a["answered"] >= 3 and a["unsure"] == a["answered"]]
    last = {r["agent_id"]: r["at"] for r in d["last"]}
    # Three turns missed, and never less than three rounds of the scheduler itself.
    silent = [] if stopped else sorted(k for k, minutes in d["timetable"].items() if k not in last or end - last[k] > max(3 * minutes, 45) * MIN)  # fmt: skip
    facts = [L("a06.reviewed", agents=len(agents), n=total, failed=sum(a["failed"] + a["timed_out"] for a in agents))]  # fmt: skip
    if stopped:
        facts.append(L("a06.stopped", (), "blind"))
    if streak:
        facts.append(L("a06.streak", [ref(k) for k in streak[:8]], "open", n=len(streak)))  # fmt: skip
    if d["errors"]:
        facts.append(L("a06.repeating", [ref(e["agent_id"], f"{e['error']} × {e['n']}") for e in d["errors"][:8]], "open", n=len(d["errors"])))  # fmt: skip
    if timed:
        facts.append(L("a06.timeouts", [ref(a["agent_id"], f"× {a['timed_out']}") for a in timed[:8]], n=len(timed), runs=sum(a["timed_out"] for a in timed)))  # fmt: skip
    if silent:
        facts.append(L("a06.silent", [ref(k) for k in silent[:8]], "blind", n=len(silent)))  # fmt: skip
    if never:
        facts.append(L("a06.never_answers", [ref(a["agent_id"], f"× {a['answered']}") for a in never[:8]], "blind", n=len(never)))  # fmt: skip
    return out(start, end, L("a06.summary", agents=len(agents), failing=len(streak), silent=len(silent)), facts,
               severity="high" if streak else "medium" if d["errors"] or timed or silent else "low" if never else "information",
               newest=max((a["newest"] for a in agents if a["newest"]), default=None), stale_after=HOUR, confidence=0.9,
               missing=(["agents_stopped"] if stopped else []) + (["agents_silent"] if silent else []),
               advice=(["inspect_failing_agent"] if streak or d["errors"] else []) + (["check_scheduler"] if silent else []))  # fmt: skip


# ---------- A09 AI Application Security Assessment ----------
# How exposed is the organization's AI estate by its own configuration: does the firewall act or only watch, which
# AI systems are unapproved, which reach sensitive data, which have no owner? Offline: nothing is probed.

ACTS = ("block", "redact", "require_approval")
SENSITIVE = ("confidential", "personal")
AGENTIC = ("agent", "mcp_server")


def read_a09(c, org, start, end) -> dict:
    return {
        "policy": one(c, "SELECT mode, min_severity, demo_enabled, updated_at FROM ai_firewall_policy WHERE org_id = %s", (org,)) or None,
        "assets": rows(c, "SELECT id, kind, data_access, approved, owner = '' AS unowned, updated_at FROM ai_assets WHERE org_id = %s ORDER BY approved, updated_at DESC LIMIT 500", (org,)),
        "events": rows(c, "SELECT category, count(*) AS n, count(*) FILTER (WHERE status IN ('open', 'acknowledged')) AS open FROM ai_events WHERE org_id = %s AND created_at >= %s AND created_at < %s AND NOT is_demo AND category IN ('token_abuse', 'shadow_ai') GROUP BY category", (org, start, end)),
    }  # fmt: skip


def judge_a09(d, start, end) -> dict:
    policy, assets = d["policy"], d["assets"]
    events = {e["category"]: e for e in d["events"]}
    if not policy and not assets:
        return out(start, end, L("a09.none"), missing=["ai_firewall_policy_not_set", "ai_inventory_empty", "no_model_evaluation_stored"], advice=["register_ai_assets"], confidence=0.3, insufficient=True)  # fmt: skip

    def named(found):
        return [R("ai_asset", x["id"], f"{x['kind']} · {x['data_access']} · {short(x['id'])}") for x in found[:6]]  # fmt: skip

    mode = policy["mode"] if policy else "monitor"
    watching = mode not in ACTS
    shadow = [a for a in assets if not a["approved"]]
    risky = [a for a in shadow if a["data_access"] in SENSITIVE]
    agentic = [a for a in assets if a["kind"] in AGENTIC and a["data_access"] in SENSITIVE]  # fmt: skip
    loose = [a for a in assets if a["unowned"]]
    abuse, seen = events.get("token_abuse"), events.get("shadow_ai")
    if not policy:
        facts = [L("a09.policy_default", (), "blind")]
    elif watching:
        facts = [L("a09.firewall_observes", (), "open", mode=mode)]
    else:
        facts = [L("a09.firewall_acts", mode=mode, level=policy["min_severity"])]
    if policy and policy["demo_enabled"]:
        facts.append(L("a09.demo_mode"))
    if assets:
        facts.append(L("a09.inventory", n=len(assets), approved=len(assets) - len(shadow)))  # fmt: skip
    if risky:
        facts.append(L("a09.shadow_sensitive", named(risky), "open", n=len(risky)))
    if shadow:
        facts.append(L("a09.shadow", named(shadow), "open", n=len(shadow)))
    if agentic:
        facts.append(L("a09.agents_sensitive", named(agentic), n=len(agentic)))
    if loose:
        facts.append(L("a09.no_owner", named(loose), "open", n=len(loose)))
    if abuse:
        facts.append(L("a09.token_abuse", n=abuse["n"], open=abuse["open"]))
    if seen:
        facts.append(L("a09.shadow_events", n=seen["n"], open=seen["open"]))
    newest = max((x["updated_at"] for x in (*assets, *([policy] if policy else [])) if x["updated_at"]), default=None)  # fmt: skip
    aged = old(newest, end, 90 * DAY)
    return out(start, end, L("a09.summary", assets=len(assets), shadow=len(shadow), mode=mode), facts,
               severity="high" if risky else "medium" if watching or shadow or agentic or abuse or seen else "low" if loose else "information",
               newest=newest, stale_after=90 * DAY, confidence=0.8 if policy and assets else 0.5,
               # Half of this agent's contract is evaluation results, and Nazar keeps none: said in every answer.
               missing=([] if policy else ["ai_firewall_policy_not_set"]) + ([] if assets else ["ai_inventory_empty"]) + (["ai_inventory_not_reviewed"] if aged else []) + ["no_model_evaluation_stored"],
               advice=(["enforce_ai_firewall"] if watching else []) + (["review_shadow_ai"] if shadow else []) + (["assign_ai_owner"] if loose else []) + ([] if assets else ["register_ai_assets"]))  # fmt: skip


# ---------- G07 Risk & Business Impact Director ----------
# Which devices carry the most operational risk now: how important the device is (the rating a person gave it), what
# is open on it, and how much depends on it. A device nobody rated is not scored: its impact is unknown, not low.

OPEN_CASES = "('open', 'investigating', 'contained')"


def read_g07(c, org, start, end) -> dict:
    return {
        "totals": one(c, "SELECT count(*) AS n, count(d.criticality) AS rated, count(*) FILTER (WHERE d.criticality >= 3) AS critical, max(d.updated_at) FILTER (WHERE d.criticality IS NOT NULL) AS newest FROM assets a LEFT JOIN asset_details d ON d.org_id = a.org_id AND d.asset_id = a.id WHERE a.org_id = %s", (org,)),
        "exposed": rows(c, f"""SELECT a.id, a.kind, a.simulated, d.criticality, coalesce(i.n, 0) AS incidents, coalesce(v.n, 0) AS vulns, coalesce(v.late, 0) AS late, coalesce(l.n, 0) AS dependents
                              FROM assets a LEFT JOIN asset_details d ON d.org_id = a.org_id AND d.asset_id = a.id
                              LEFT JOIN (SELECT asset_id, count(*) AS n FROM incidents WHERE org_id = %s AND status IN {OPEN_CASES} AND asset_id IS NOT NULL GROUP BY asset_id) i ON i.asset_id = a.id
                              LEFT JOIN (SELECT asset_id, count(*) AS n, count(*) FILTER (WHERE due_at < %s) AS late FROM vulnerabilities WHERE org_id = %s AND status IN ('open', 'in_progress') AND severity IN ('critical', 'high') AND asset_id IS NOT NULL GROUP BY asset_id) v ON v.asset_id = a.id
                              LEFT JOIN (SELECT target_id, count(*) AS n FROM twin_links WHERE org_id = %s AND valid_to IS NULL GROUP BY target_id) l ON l.target_id = a.id
                              WHERE a.org_id = %s AND (i.n > 0 OR v.n > 0) ORDER BY d.criticality DESC NULLS LAST, coalesce(i.n, 0) DESC, coalesce(v.n, 0) DESC LIMIT 300""", (org, end, org, org, org)),
        "unbound": one(c, f"SELECT count(*) AS n FROM incidents WHERE org_id = %s AND status IN {OPEN_CASES} AND asset_id IS NULL", (org,)).get("n") or 0,
        "services": one(c, "SELECT count(*) AS n, count(criticality) AS rated FROM twin_nodes WHERE org_id = %s AND kind IN ('service', 'application')", (org,)),
    }  # fmt: skip


def impact(a: dict) -> int:
    """0-100. Importance (1-4) times what is open on the device (an incident weighs 3, an overdue serious
    vulnerability 2, another serious one 1; six points is full pressure), raised by up to half for what depends on it."""
    pressure = min(1.0, (3 * a["incidents"] + 2 * a["late"] + (a["vulns"] - a["late"])) / 6)  # fmt: skip
    reach = 1 + min(a["dependents"], 5) / 10
    return min(100, round(100 * a["criticality"] / 4 * pressure * reach))


def judge_g07(d, start, end) -> dict:
    totals, exposed, unbound, services = d["totals"], d["exposed"], d["unbound"], d["services"]  # fmt: skip
    n, known = totals.get("n") or 0, totals.get("rated") or 0
    if not n:
        return out(start, end, L("g07.no_assets"), missing=["risk_no_asset_registered"], advice=["risk_register_assets"], confidence=0.3, insufficient=True)  # fmt: skip
    plain = lambda a: R("asset", a["id"], f"{a['kind']} · {short(a['id'])}")  # noqa: E731
    unrated = [a for a in exposed if not a["criticality"]]
    blind = [L("g07.unrated_exposed", [plain(a) for a in unrated[:6]], "blind", n=len(unrated))] if unrated else []  # fmt: skip
    if unbound:
        blind.append(L("g07.unbound", (), "blind", n=unbound))
    demo = bool(exposed) and all(a["simulated"] for a in exposed)
    if not known:
        return out(start, end, L("g07.unrated", n=n), blind, severity="medium" if exposed or unbound else "information", missing=["no_criticality_rating"],
                   advice=["set_asset_criticality"], demo=demo, confidence=0.3, insufficient=True)  # fmt: skip
    scored = sorted(((impact(a), a) for a in exposed if a["criticality"]), key=lambda x: -x[0])  # fmt: skip
    top = scored[0][0] if scored else 0
    high = [x for x in scored if x[0] >= 50]
    facts = [L("g07.rated", n=n, rated=known, critical=totals.get("critical") or 0)]
    if scored:
        refs = [R("asset", a["id"], f"{a['kind']} · C{a['criticality']} · {score} · {short(a['id'])}") for score, a in scored[:6]]  # fmt: skip
        facts.append(L("g07.top", refs, "open", n=len(scored), score=top))
    facts += blind
    if services.get("n"):
        facts.append(L("g07.services", n=services["n"], rated=services.get("rated") or 0))  # fmt: skip
    else:
        facts.append(L("g07.no_services", (), "blind"))
    aged = old(totals.get("newest"), end, 365 * DAY)
    return out(start, end, L("g07.summary", score=top, exposed=len(exposed), at_risk=len(high)), facts,
               severity="high" if top >= 75 else "medium" if top >= 40 else "low" if exposed or unbound else "information",
               newest=totals.get("newest"), stale_after=365 * DAY, demo=demo, confidence=0.85 if known == n and not unbound else 0.6,
               missing=(["criticality_partly_set"] if known < n else []) + (["cases_not_tied_to_device"] if unbound else []) + ([] if services.get("n") else ["no_service_dependencies"]) + (["risk_ratings_old"] if aged else []),
               advice=(["treat_highest_risk_first"] if high else []) + (["set_asset_criticality"] if known < n else []))  # fmt: skip


# ---------- G09 Reporting & Notification Officer ----------
# What was reported and delivered according to the stored records: which reports were drafted and approved, which
# report jobs failed, whether mail and Telegram are switched on and still deliver. It sends nothing itself.

REPORT_JOBS = "('daily_report', 'weekly_report', 'monthly_report')"


def read_g09(c, org, start, end) -> dict:
    return {
        "reports": rows(c, "SELECT kind, state, count(*) AS n, count(*) FILTER (WHERE created_by IS NULL) AS automatic FROM briefings WHERE org_id = %s AND created_at >= %s AND created_at < %s GROUP BY 1, 2 ORDER BY 1, 2 LIMIT 100", (org, start, end)),
        "last_report": one(c, "SELECT max(created_at) AS at FROM briefings WHERE org_id = %s", (org,)).get("at") or None,
        "drafts": rows(c, "SELECT id, seq, kind FROM briefings WHERE org_id = %s AND state = 'draft' AND created_at < %s ORDER BY created_at LIMIT 50", (org, end - 3 * DAY)),
        "jobs": rows(c, f"SELECT key, state, count(*) AS n FROM job_runs WHERE org_id = %s AND key IN {REPORT_JOBS} AND slot >= %s AND slot < %s GROUP BY 1, 2 ORDER BY 1, 2", (org, start, end)),
        "jobs_off": [r["key"] for r in rows(c, f"SELECT key FROM job_settings WHERE org_id = %s AND key IN {REPORT_JOBS} AND NOT enabled", (org,))],
        "mail": one(c, "SELECT enabled, cardinality(recipients) AS recipients, last_sent_at, last_error IS NOT NULL AS failing FROM mail_settings WHERE org_id = %s", (org,)) or None,
        "mail_sent": one(c, "SELECT count(*) AS sent, count(cleared_sent_at) AS cleared FROM mail_log WHERE org_id = %s AND sent_at >= %s AND sent_at < %s", (org, start, end)),
        # The two heartbeats belong to the whole installation, not to one organization: there is one mail service and one bot.
        "mail_worker": one(c, "SELECT heartbeat_at, configured FROM mail_worker_status WHERE id = 1", ()) or None,
        "telegram": one(c, "SELECT count(*) AS linked, count(*) FILTER (WHERE t.notify) AS notifying, min(t.notified_until) FILTER (WHERE t.notify) AS oldest FROM telegram_links t JOIN memberships m ON m.account_id = t.account_id WHERE m.org_id = %s", (org,)),
        "bot": one(c, "SELECT heartbeat_at FROM telegram_bot_status WHERE id = 1", ()) or None,
    }  # fmt: skip


def judge_g09(d, start, end) -> dict:
    reports, mail, chat = d["reports"], d["mail"] or {}, d["telegram"] or {}
    made, ran = sum(r["n"] for r in reports), sum(j["n"] for j in d["jobs"])
    mail_on, linked, notifying = bool(mail.get("enabled")), chat.get("linked") or 0, chat.get("notifying") or 0  # fmt: skip
    if not (made or ran or d["last_report"] or mail_on or linked):
        return out(start, end, L("g09.none"), [L("g09.sends_nothing")], missing=["no_report_in_period", "no_notification_channel"], advice=["enable_notifications"], stale_after=36 * HOUR, confidence=0.3, insufficient=True)  # fmt: skip
    kinds = Counter()
    for r in reports:
        kinds[r["kind"]] += r["n"]
    failed = [j for j in d["jobs"] if j["state"] == "failed"]
    facts = [L("g09.reports", n=made, kinds=", ".join(f"{k} {v}" for k, v in sorted(kinds.items())) or "-",
               approved=sum(r["n"] for r in reports if r["state"] == "approved"), automatic=sum(r["automatic"] for r in reports))]  # fmt: skip
    if failed:
        facts.append(L("g09.jobs_failed", [R("job", j["key"], f"{j['key']} × {j['n']}") for j in failed], "open", n=sum(j["n"] for j in failed)))  # fmt: skip
    if d["drafts"]:
        facts.append(L("g09.drafts_waiting", [R("briefing", b["id"], f"#{b['seq']} · {b['kind']}") for b in d["drafts"][:6]], "open", n=len(d["drafts"])))  # fmt: skip
    sent = d["mail_sent"].get("sent") or 0
    mail_bad = []
    if not mail_on:
        facts.append(L("g09.mail_off"))
    else:
        facts.append(L("g09.mail_sent", sent=sent, cleared=d["mail_sent"].get("cleared") or 0, recipients=mail["recipients"]))  # fmt: skip
        worker = d["mail_worker"]
        if not mail["recipients"]:
            mail_bad.append(L("g09.mail_no_recipients", (), "open"))
        if mail["failing"]:
            mail_bad.append(L("g09.mail_failing", (), "blind"))
        if worker is None or not worker["configured"] or end - worker["heartbeat_at"] > 10 * MIN:  # fmt: skip
            mail_bad.append(L("g09.mail_worker_down", (), "blind"))
    facts += mail_bad
    chat_bad = []
    if not linked:
        facts.append(L("g09.telegram_off"))
    else:
        facts.append(L("g09.telegram", linked=linked, notifying=notifying))
        bot = d["bot"]
        if notifying and (bot is None or end - bot["heartbeat_at"] > 10 * MIN):
            chat_bad.append(L("g09.telegram_bot_down", (), "blind"))
        elif notifying and chat.get("oldest") and end - chat["oldest"] > HOUR:
            # The bot moves this mark on every turn before it writes to a chat; a mark that stands still is news not sent.
            chat_bad.append(L("g09.telegram_lag", (), "blind"))
    facts += chat_bad
    # Said in every answer on purpose: this agent reads what was sent, it is not a sender.
    facts.append(L("g09.sends_nothing"))
    daily = "daily_report" not in d["jobs_off"]
    late = daily and old(d["last_report"], end, 36 * HOUR)
    return out(start, end, L("g09.summary", reports=made, mail=sent, trouble=len(failed) + len(mail_bad) + len(chat_bad)), facts,
               severity="medium" if failed or mail_bad or chat_bad else "low" if d["drafts"] or late else "information", newest=d["last_report"], stale_after=36 * HOUR if daily else None, confidence=0.85,
               missing=(["mail_not_delivering"] if mail_bad else []) + (["telegram_not_delivering"] if chat_bad else []) + ([] if mail_on or notifying else ["no_notification_channel"]) + (["reports_stale"] if late else []),
               advice=(["check_report_jobs"] if failed or late else []) + (["check_mail_delivery"] if mail_bad else []) + (["check_telegram_bot"] if chat_bad else []) + (["review_report_drafts"] if d["drafts"] else []))  # fmt: skip


# ---------- G10 Knowledge & Feedback Manager ----------
# What did the analysts teach the system in the period: how closed alerts were labelled, which AI events and
# vulnerabilities were marked false, which lessons were written, and for which closed incidents a lesson is owed.


def read_g10(c, org, start, end) -> dict:
    return {
        "labels": rows(c, "SELECT classification, count(*) AS n, count(*) FILTER (WHERE origin = 'synthetic') AS synthetic, max(closed_at) AS newest FROM alert_groups WHERE org_id = %s AND state = 'closed' AND closed_at >= %s AND closed_at < %s GROUP BY classification", (org, start, end)),
        "ai": rows(c, "SELECT status, count(*) AS n FROM ai_events WHERE org_id = %s AND NOT is_demo AND status IN ('resolved', 'false_positive') AND updated_at >= %s AND updated_at < %s GROUP BY status", (org, start, end)),
        "vuln_false": one(c, "SELECT count(*) AS n FROM vulnerabilities WHERE org_id = %s AND status = 'false_positive' AND resolved_at >= %s AND resolved_at < %s", (org, start, end)).get("n") or 0,
        "lessons": one(c, "SELECT count(*) AS n, max(updated_at) AS newest FROM lessons WHERE org_id = %s AND updated_at >= %s AND updated_at < %s", (org, start, end)),
        "owed": rows(c, "SELECT i.id, i.seq, i.severity FROM incidents i WHERE i.org_id = %s AND i.status IN ('resolved', 'closed') AND i.resolved_at >= %s AND NOT EXISTS (SELECT 1 FROM lessons l WHERE l.org_id = i.org_id AND l.incident_id = i.id) ORDER BY i.resolved_at DESC LIMIT 50", (org, end - 90 * DAY)),
    }  # fmt: skip


def judge_g10(d, start, end) -> dict:
    by = {r["classification"] or "none": r for r in d["labels"]}
    count = lambda key: by[key]["n"] if key in by else 0  # noqa: E731
    closed, bare = sum(r["n"] for r in by.values()), count("none")
    judged, wrong = closed - bare, count("false_positive")
    marks = {r["status"]: r["n"] for r in d["ai"]}
    lessons, owed = d["lessons"].get("n") or 0, d["owed"]
    if not (closed or marks or d["vuln_false"] or lessons or owed):
        return out(start, end, L("g10.none"), missing=["no_analyst_feedback_in_period"], advice=["label_closed_alerts"], stale_after=7 * DAY, confidence=0.3, insufficient=True)  # fmt: skip
    facts = []
    if closed:
        facts.append(L("g10.labels", n=judged, real=count("true_positive"), wrong=wrong, expected=count("expected"), duplicate=count("duplicate")))  # fmt: skip
    if bare:
        facts.append(L("g10.unlabeled", (), "open", n=bare))
    if marks:
        facts.append(L("g10.ai_labels", resolved=marks.get("resolved", 0), wrong=marks.get("false_positive", 0)))  # fmt: skip
    if d["vuln_false"]:
        facts.append(L("g10.vuln_false", n=d["vuln_false"]))
    if lessons:
        facts.append(L("g10.lessons", n=lessons))
    if owed:
        facts.append(L("g10.lessons_owed", [R("incident", i["id"], f"#{i['seq']} · {i['severity']}") for i in owed[:6]], "open", n=len(owed)))  # fmt: skip
    # Half of what people judged was false: the rules may be too loud. A guess until somebody reads the rules.
    noisy = [L("g10.noisy", n=wrong, percent=round(wrong / judged * 100))] if judged >= 10 and wrong * 2 >= judged else []  # fmt: skip
    serious = [i for i in owed if i["severity"] in ("high", "critical")]
    newest = max((x for x in (*(r["newest"] for r in by.values()), d["lessons"].get("newest")) if x), default=None)  # fmt: skip
    aged = old(newest, end, 7 * DAY)
    return out(start, end, L("g10.summary", labels=judged, lessons=lessons, owed=len(owed)), facts, hypotheses=noisy,
               severity="medium" if serious or noisy else "low" if owed or bare else "information", newest=newest, stale_after=7 * DAY,
               demo=bool(closed) and all(r["synthetic"] == r["n"] for r in by.values()), confidence=0.85 if judged or lessons else 0.5,
               missing=(["alerts_closed_without_label"] if bare else []) + (["feedback_stale"] if aged else []),
               advice=(["write_resolved_lessons"] if owed else []) + (["label_closed_alerts"] if bare else []) + (["tune_noisy_detections"] if noisy else []))  # fmt: skip


HANDLERS = {
    "A01": (read_a01, judge_a01),
    "A02": (read_a02, judge_a02),
    "A06": (read_a06, judge_a06),
    "A09": (read_a09, judge_a09),
    "G07": (read_g07, judge_g07),
    "G09": (read_g09, judge_g09),
    "G10": (read_g10, judge_g10),
}

# Taken in last, as grc_agents.py does: whichever of the two is imported first, both are whole when a handler runs.
from . import agent_handlers as base  # noqa: E402
