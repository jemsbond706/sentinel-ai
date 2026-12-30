"""What agents A01, A02, A06, A09, G07, G09 and G10 conclude from given records.

Fixtures, not a live system: the ordinary case, the empty one, the bad one and the old one of every judge, the words
of every code in three languages, and that every `read` only asks (SELECT) for the organization it was given.
"""

import inspect
import json
import re
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

# agent_handlers first: the new module takes it in at its own end, as grc_agents does.
import sentinel_api.agent_handlers as h
from sentinel_api import agent_handlers_ai as a
from sentinel_api import agent_words, agent_words_ai
from sentinel_api.agent_registry import AGENTS, OUTPUT_SCHEMA
from sentinel_api.agent_words import LANGS, output

END = datetime(2026, 12, 30, 12, tzinfo=UTC)
START = END - timedelta(hours=24)
MIN, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
KEYS = ("A01", "A02", "A06", "A09", "G07", "G09", "G10")
# Everything a reader can be shown once these agents are wired in.
WORDS = {**agent_words.W, **agent_words_ai.W}
PAGES = {**agent_words.PAGES, **agent_words_ai.PAGES}
# Kinds the built agents already name without a page of their own: a label, no link.
NO_PAGE = {"asset", "job"}
WRITES = re.compile(r"\b(INSERT|UPDATE|DELETE|TRUNCATE|ALTER|DROP|CREATE|GRANT|COPY|MERGE|CALL|DO|LOCK|SET)\b", re.I)  # fmt: skip


def say(code: str, lang: str, params: dict) -> str:
    shown = {k: agent_words._shown(v) for k, v in params.items()}
    return WORDS[code][LANGS.index(lang)].format_map(agent_words._Kept(shown))


class Case(unittest.TestCase):
    def judged(self, key: str, data: dict) -> dict:
        before = json.dumps(data, default=str, sort_keys=True)
        found = a.HANDLERS[key][1](data, START, END)
        self.assertEqual(json.dumps(data, default=str, sort_keys=True), before, key)  # fmt: skip
        self.sound(found)
        return found

    def sound(self, found: dict) -> None:
        """The contract test_agent_handlers.Case.sound holds, with these agents' words taken in."""
        self.assertEqual(set(found), set(OUTPUT_SCHEMA["required"]))
        self.assertIn(found["status"], ("ok", "evidence_insufficient"))
        self.assertIn(found["severity"], h.ORDER)
        self.assertTrue(0 <= found["confidence"] <= 1)
        self.assertEqual(found["proposed_actions"], [])
        self.assertFalse(found["approval_needed"])
        for line in (found["summary"], *found["facts"], *found["hypotheses"]):
            self.assertIn(line["code"], WORDS, line["code"])
            for lang in LANGS:
                self.assertNotIn("{", say(line["code"], lang, line["params"]), (line["code"], lang))  # fmt: skip
            for ref in line["refs"]:
                self.assertEqual(set(ref), {"kind", "id", "label"})
                self.assertIn(ref["kind"], set(PAGES) | NO_PAGE, ref["kind"])
        for code in (*found["missing_data"], *found["recommendations"]):
            self.assertIn(code, WORDS, code)
        if found["status"] == "evidence_insufficient":
            # Not knowing is never reported as a quiet day.
            self.assertTrue(found["missing_data"])
            self.assertLessEqual(found["confidence"], 0.5)
        if found["freshness"]["stale"]:
            self.assertTrue(found["missing_data"], "old data is said, not only flagged")
        self.assertEqual(set(output(found, "uz")), set(found))
        json.dumps(found)  # what is stored must be plain JSON

    def codes(self, found: dict) -> set[str]:
        return {line["code"] for line in (*found["facts"], *found["hypotheses"])}

    def fact(self, found: dict, code: str) -> dict:
        return next(line for line in (*found["facts"], *found["hypotheses"]) if line["code"] == code)  # fmt: skip

    def empty(self, found: dict, missing: list[str]) -> None:
        self.assertEqual((found["status"], found["missing_data"]), ("evidence_insufficient", missing))  # fmt: skip
        self.assertLessEqual(found["confidence"], 0.5)


# ---------- A01 ----------


def chosen(**changes) -> dict:
    return {"chat_model": "qwen2.5:7b", "embedding_model": "bge-m3", "updated_at": END - 40 * DAY, **changes}  # fmt: skip


def served(operation="chat", model="qwen2.5:7b", n=12, newest=END - 20 * MIN) -> dict:
    return {"operation": operation, "model": model, "n": n, "newest": newest}


class Models(Case):
    def test_a01_the_selected_model_answering_is_a_calm_answer(self):
        data = {"selected": chosen(), "served": [served(), served("embed", "bge-m3", 4)], "vectors": [{"model": "bge-m3", "n": 900}]}  # fmt: skip
        found = self.judged("A01", data)
        self.assertEqual((found["status"], found["severity"], found["missing_data"]), ("ok", "information", []))  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"n": 16, "models": 2, "off": 0})
        self.assertEqual(self.codes(found), {"a01.selected", "a01.served"})
        self.assertFalse(found["freshness"]["stale"])

    def test_a01_nothing_selected_and_nothing_asked_is_not_an_answer(self):
        found = self.judged("A01", {"selected": None, "served": [], "vectors": []})
        self.empty(found, ["model_not_selected"])
        self.assertEqual(found["facts"], [])

    def test_a01_a_model_nobody_selected_answering_is_named(self):
        data = {"selected": chosen(), "served": [served(n=3), served(model="llama3:8b", n=9)], "vectors": [{"model": "nomic-embed", "n": 40}, {"model": "bge-m3", "n": 5}]}  # fmt: skip
        found = self.judged("A01", data)
        self.assertEqual((found["severity"], found["recommendations"]), ("medium", ["check_model_routing", "reindex_knowledge"]))  # fmt: skip
        stray = self.fact(found, "a01.off_selection")
        self.assertEqual((stray["params"]["n"], stray["tag"], [r["id"] for r in stray["refs"]]), (9, "open", ["llama3:8b"]))  # fmt: skip
        self.assertEqual(self.fact(found, "a01.vectors_mixed")["params"]["n"], 40)
        self.assertEqual(found["summary"]["params"]["off"], 9)

    def test_a01_a_selection_changed_inside_the_period_explains_the_former_model(self):
        data = {"selected": chosen(updated_at=END - 2 * HOUR), "served": [served(n=3), served(model="llama3:8b", n=9)], "vectors": []}  # fmt: skip
        found = self.judged("A01", data)
        self.assertEqual((found["severity"], found["recommendations"], found["summary"]["params"]["off"]), ("information", [], 0))  # fmt: skip
        self.assertIn("a01.switched", self.codes(found))

    def test_a01_a_selection_nobody_used_proves_nothing_about_routing(self):
        found = self.judged("A01", {"selected": chosen(), "served": [], "vectors": []})  # fmt: skip
        self.empty(found, ["model_idle_in_period"])
        self.assertTrue(found["freshness"]["stale"])
        self.assertEqual(found["summary"]["code"], "a01.idle")

    def test_a01_usage_without_a_stored_selection_says_the_default_is_unseen(self):
        found = self.judged("A01", {"selected": None, "served": [served()], "vectors": []})  # fmt: skip
        self.assertEqual((found["status"], found["missing_data"], found["confidence"]), ("ok", ["model_selection_default"], 0.6))  # fmt: skip
        self.assertEqual(self.fact(found, "a01.default")["tag"], "blind")

    def test_a01_the_mock_model_is_a_drill_and_never_a_routing_fault(self):
        data = {"selected": chosen(), "served": [served(model="mock-chat"), served("embed", "mock-embed", 2)], "vectors": []}  # fmt: skip
        found = self.judged("A01", data)
        self.assertTrue(found["demo"])
        self.assertEqual(found["severity"], "information")
        self.assertNotIn("a01.off_selection", self.codes(found))


# ---------- A02 ----------


def state(status="indexed", n=10, chunks=400, added=1, newest=END - 3 * DAY) -> dict:
    return {"status": status, "n": n, "chunks": chunks, "added": added, "newest": newest}  # fmt: skip


def document(**changes) -> dict:
    return {"id": uuid4(), "category": "security_standards", "status": "indexed", "error": None, "chunk_count": 40, "flagged_chunks": 0, "uploaded_at": END - 3 * DAY, **changes}  # fmt: skip


class Knowledge(Case):
    def test_a02_an_indexed_library_is_a_calm_answer(self):
        found = self.judged("A02", {"states": [state()], "categories": 4, "trouble": []})  # fmt: skip
        self.assertEqual((found["status"], found["severity"], found["missing_data"]), ("ok", "information", []))  # fmt: skip
        self.assertEqual(found["facts"][0]["params"], {"n": 10, "chunks": 400, "categories": 4, "added": 1})  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"n": 10, "indexed": 10, "trouble": 0})  # fmt: skip

    def test_a02_an_empty_library_is_not_a_clean_one(self):
        found = self.judged("A02", {"states": [], "categories": 0, "trouble": []})
        self.empty(found, ["knowledge_base_empty"])

    def test_a02_stuck_wordy_and_flagged_documents_are_named_without_their_titles(self):
        stuck = document(status="processing", uploaded_at=END - 2 * HOUR)
        fresh = document(status="processing", uploaded_at=END - 5 * MIN)
        wordy = document(status="keyword_only", error="ai_disabled")
        marked = document(flagged_chunks=3)
        data = {"states": [state(n=8), state("processing", 2, 60), state("keyword_only", 1, 30)], "categories": 3, "trouble": [stuck, fresh, wordy, marked]}  # fmt: skip
        found = self.judged("A02", data)
        self.assertEqual((found["severity"], found["missing_data"]), ("medium", ["knowledge_without_vectors"]))  # fmt: skip
        self.assertEqual(found["recommendations"], ["reindex_knowledge", "review_flagged_documents"])  # fmt: skip
        self.assertEqual([r["id"] for r in self.fact(found, "a02.stuck")["refs"]], [str(stuck["id"])])  # fmt: skip
        self.assertEqual(self.fact(found, "a02.keyword_only")["params"], {"n": 1, "reasons": "ai_disabled 1"})  # fmt: skip
        self.assertEqual(self.fact(found, "a02.flagged")["params"], {"n": 1, "chunks": 3})  # fmt: skip
        self.assertEqual(found["summary"]["params"]["trouble"], 3)
        for line in found["facts"]:
            for ref in line["refs"]:
                self.assertRegex(ref["label"], r"^security_standards · [0-9a-f]{8}$")

    def test_a02_a_library_nobody_refreshed_for_half_a_year_is_old(self):
        found = self.judged("A02", {"states": [state(newest=END - 200 * DAY, added=0)], "categories": 2, "trouble": []})  # fmt: skip
        self.assertTrue(found["freshness"]["stale"])
        self.assertEqual(found["missing_data"], ["knowledge_not_refreshed"])


# ---------- A06 ----------


def agent(key="B01", n=20, failed=0, timed_out=0, answered=None, unsure=0, newest=END - 10 * MIN) -> dict:  # fmt: skip
    return {"agent_id": key, "n": n, "failed": failed, "timed_out": timed_out, "answered": n - failed - timed_out if answered is None else answered, "unsure": unsure, "newest": newest}  # fmt: skip


def behaviour(agents=(), **more) -> dict:
    keys = [x["agent_id"] for x in agents]
    return {"stopped": False, "timetable": dict.fromkeys(keys, 15), "agents": list(agents), "latest": [{"agent_id": k, "state": "SUCCEEDED"} for k in keys for _ in range(3)],
            "errors": [], "last": [{"agent_id": k, "at": END - 10 * MIN} for k in keys], **more}  # fmt: skip


class Behaviour(Case):
    def test_a06_agents_running_on_time_is_a_calm_answer(self):
        found = self.judged("A06", behaviour([agent("B01"), agent("S15")]))
        self.assertEqual((found["status"], found["severity"], found["missing_data"]), ("ok", "information", []))  # fmt: skip
        self.assertEqual(self.codes(found), {"a06.reviewed"})
        self.assertEqual(found["summary"]["params"], {"agents": 2, "failing": 0, "silent": 0})  # fmt: skip

    def test_a06_no_run_at_all_is_not_good_behaviour(self):
        found = self.judged("A06", behaviour())
        self.empty(found, ["no_agent_run_in_period"])
        self.assertTrue(found["freshness"]["stale"])
        halted = self.judged("A06", behaviour(stopped=True))
        self.empty(halted, ["agents_stopped"])
        self.assertEqual((self.codes(halted), halted["recommendations"]), ({"a06.stopped"}, []))  # fmt: skip

    def test_a06_a_streak_a_repeated_error_and_timeouts_are_told_apart(self):
        latest = [{"agent_id": "B06", "state": s} for s in ("FAILED", "TIMED_OUT", "FAILED")] + [{"agent_id": "B01", "state": s} for s in ("FAILED", "SUCCEEDED", "FAILED")]  # fmt: skip
        data = behaviour([agent("B01", failed=2), agent("B06", failed=5, timed_out=4)], latest=latest, errors=[{"agent_id": "B06", "error": "UndefinedColumn", "n": 5}])  # fmt: skip
        found = self.judged("A06", data)
        self.assertEqual((found["severity"], found["recommendations"]), ("high", ["inspect_failing_agent"]))  # fmt: skip
        self.assertEqual([r["id"] for r in self.fact(found, "a06.streak")["refs"]], ["B06"])  # fmt: skip
        self.assertEqual(self.fact(found, "a06.repeating")["refs"][0]["label"], "B06 · UndefinedColumn × 5")  # fmt: skip
        self.assertEqual(self.fact(found, "a06.timeouts")["params"], {"n": 1, "runs": 4})  # fmt: skip
        self.assertEqual(self.fact(found, "a06.reviewed")["params"]["failed"], 11)

    def test_a06_an_agent_that_left_the_timetable_is_silent_not_healthy(self):
        data = behaviour([agent("B01"), agent("B14", n=2)])
        data["timetable"] = {"B01": 15, "B14": 60, "R01": 60}
        data["last"] = [{"agent_id": "B01", "at": END - 50 * MIN}, {"agent_id": "B14", "at": END - 170 * MIN}]  # fmt: skip
        found = self.judged("A06", data)
        silent = self.fact(found, "a06.silent")
        # B01 missed three turns of 15 minutes; B14 is inside three of its hours; R01 never ran at all.
        self.assertEqual(([r["id"] for r in silent["refs"]], silent["tag"]), (["B01", "R01"], "blind"))  # fmt: skip
        self.assertEqual((found["severity"], found["missing_data"], found["recommendations"]), ("medium", ["agents_silent"], ["check_scheduler"]))  # fmt: skip

    def test_a06_stopped_agents_are_not_called_silent(self):
        data = behaviour([agent("B01")], stopped=True, last=[])
        found = self.judged("A06", data)
        self.assertNotIn("a06.silent", self.codes(found))
        self.assertEqual(found["missing_data"], ["agents_stopped"])

    def test_a06_an_agent_that_never_reaches_an_answer_is_seen(self):
        found = self.judged("A06", behaviour([agent("S04", n=6, unsure=6), agent("B01", n=6, unsure=1), agent("R01", n=2, unsure=2)]))  # fmt: skip
        self.assertEqual([r["id"] for r in self.fact(found, "a06.never_answers")["refs"]], ["S04"])  # fmt: skip
        self.assertEqual(found["severity"], "low")

    def test_a06_old_runs_are_stale(self):
        found = self.judged("A06", behaviour([agent("B01", newest=END - 5 * HOUR)], last=[{"agent_id": "B01", "at": END - 5 * HOUR}]))  # fmt: skip
        self.assertTrue(found["freshness"]["stale"])
        self.assertEqual(found["missing_data"], ["agents_silent"])


# ---------- A09 ----------


def policy(mode="block", **changes) -> dict:
    return {"mode": mode, "min_severity": "high", "demo_enabled": False, "updated_at": END - 10 * DAY, **changes}  # fmt: skip


def ai_asset(**changes) -> dict:
    return {"id": uuid4(), "kind": "local_model", "data_access": "internal", "approved": True, "unowned": False, "updated_at": END - 5 * DAY, **changes}  # fmt: skip


class Assessment(Case):
    def test_a09_an_acting_firewall_over_approved_assets_still_names_what_is_not_stored(
        self,
    ):
        found = self.judged("A09", {"policy": policy(), "assets": [ai_asset(), ai_asset(kind="rag")], "events": []})  # fmt: skip
        self.assertEqual((found["status"], found["severity"]), ("ok", "information"))
        # Evaluation results are half of this agent's contract and Nazar keeps none: never a clean bill.
        self.assertEqual(found["missing_data"], ["no_model_evaluation_stored"])
        self.assertEqual(self.codes(found), {"a09.firewall_acts", "a09.inventory"})
        self.assertEqual(found["recommendations"], [])

    def test_a09_no_policy_and_no_inventory_cannot_be_assessed(self):
        found = self.judged("A09", {"policy": None, "assets": [], "events": []})
        self.empty(found, ["ai_firewall_policy_not_set", "ai_inventory_empty", "no_model_evaluation_stored"])  # fmt: skip

    def test_a09_shadow_ai_reaching_personal_data_is_serious(self):
        shadow = ai_asset(kind="cloud_service", approved=False, data_access="personal", unowned=True)  # fmt: skip
        helper = ai_asset(kind="mcp_server", data_access="confidential")
        events = [{"category": "token_abuse", "n": 4, "open": 2}, {"category": "shadow_ai", "n": 1, "open": 1}]  # fmt: skip
        found = self.judged("A09", {"policy": policy("monitor"), "assets": [shadow, helper, ai_asset()], "events": events})  # fmt: skip
        self.assertEqual(found["severity"], "high")
        self.assertEqual(self.codes(found), {"a09.firewall_observes", "a09.inventory", "a09.shadow_sensitive", "a09.shadow", "a09.agents_sensitive", "a09.no_owner", "a09.token_abuse", "a09.shadow_events"})  # fmt: skip
        self.assertEqual([r["id"] for r in self.fact(found, "a09.shadow_sensitive")["refs"]], [str(shadow["id"])])  # fmt: skip
        self.assertEqual([r["id"] for r in self.fact(found, "a09.agents_sensitive")["refs"]], [str(helper["id"])])  # fmt: skip
        self.assertEqual(found["recommendations"], ["enforce_ai_firewall", "review_shadow_ai", "assign_ai_owner"])  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"assets": 3, "shadow": 1, "mode": "monitor"})  # fmt: skip

    def test_a09_a_policy_never_set_only_watches(self):
        found = self.judged("A09", {"policy": None, "assets": [ai_asset()], "events": []})  # fmt: skip
        self.assertEqual((found["status"], found["severity"], found["confidence"]), ("ok", "medium", 0.5))  # fmt: skip
        self.assertEqual(self.fact(found, "a09.policy_default")["tag"], "blind")
        self.assertIn("ai_firewall_policy_not_set", found["missing_data"])

    def test_a09_an_inventory_nobody_reviewed_for_a_quarter_is_old(self):
        found = self.judged("A09", {"policy": policy(updated_at=END - 200 * DAY), "assets": [ai_asset(updated_at=END - 120 * DAY)], "events": []})  # fmt: skip
        self.assertTrue(found["freshness"]["stale"])
        self.assertEqual(found["missing_data"], ["ai_inventory_not_reviewed", "no_model_evaluation_stored"])  # fmt: skip


# ---------- G07 ----------


def device(criticality=4, incidents=0, vulns=0, late=0, dependents=0, **changes) -> dict:  # fmt: skip
    return {"id": uuid4(), "kind": "server", "simulated": False, "criticality": criticality, "incidents": incidents, "vulns": vulns, "late": late, "dependents": dependents, **changes}  # fmt: skip


def risk(exposed=(), n=10, rated=10, critical=3, newest=END - 30 * DAY, unbound=0, services=(4, 4)) -> dict:  # fmt: skip
    return {"totals": {"n": n, "rated": rated, "critical": critical, "newest": newest}, "exposed": list(exposed), "unbound": unbound, "services": {"n": services[0], "rated": services[1]}}  # fmt: skip


class Risk(Case):
    def test_g07_the_score_is_importance_times_pressure_times_reach(self):
        self.assertEqual(a.impact(device(4, incidents=1)), 50)
        self.assertEqual(a.impact(device(4, incidents=1, dependents=5)), 75)
        self.assertEqual(a.impact(device(4, incidents=2, dependents=9)), 100)
        self.assertEqual(a.impact(device(1, incidents=2)), 25)
        self.assertEqual(a.impact(device(2, vulns=3, late=1)), 33)

    def test_g07_rated_devices_with_nothing_open_is_a_calm_answer(self):
        found = self.judged("G07", risk())
        self.assertEqual((found["status"], found["severity"], found["missing_data"]), ("ok", "information", []))  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"score": 0, "exposed": 0, "at_risk": 0})  # fmt: skip

    def test_g07_an_empty_or_unrated_inventory_has_no_score(self):
        self.empty(self.judged("G07", risk(n=0, rated=0, critical=0, newest=None)), ["risk_no_asset_registered"])  # fmt: skip
        loose = device(None, incidents=2)
        found = self.judged("G07", risk([loose], rated=0, critical=0, newest=None))
        self.empty(found, ["no_criticality_rating"])
        # Not scored, and not hidden either.
        self.assertEqual((found["severity"], self.codes(found)), ("medium", {"g07.unrated_exposed"}))  # fmt: skip

    def test_g07_the_most_important_device_under_pressure_leads(self):
        worst = device(4, incidents=2, vulns=2, late=1, dependents=3)
        minor = device(1, vulns=1)
        loose = device(None, vulns=2)
        found = self.judged("G07", risk([minor, worst, loose], rated=9, unbound=2, services=(0, 0)))  # fmt: skip
        self.assertEqual((found["severity"], found["summary"]["params"]), ("high", {"score": 100, "exposed": 3, "at_risk": 1}))  # fmt: skip
        top = self.fact(found, "g07.top")
        self.assertEqual([r["id"] for r in top["refs"]], [str(worst["id"]), str(minor["id"])])  # fmt: skip
        self.assertRegex(top["refs"][0]["label"], r"^server · C4 · 100 · [0-9a-f]{8}$")
        self.assertEqual(self.fact(found, "g07.unrated_exposed")["params"]["n"], 1)
        self.assertEqual(self.fact(found, "g07.unbound")["params"]["n"], 2)
        self.assertEqual(found["missing_data"], ["criticality_partly_set", "cases_not_tied_to_device", "no_service_dependencies"])  # fmt: skip
        self.assertEqual(found["recommendations"], ["treat_highest_risk_first", "set_asset_criticality"])  # fmt: skip
        self.assertEqual(found["confidence"], 0.6)

    def test_g07_ratings_nobody_reviewed_for_a_year_are_old_and_simulated_devices_are_a_drill(
        self,
    ):
        found = self.judged("G07", risk([device(3, incidents=1, simulated=True)], newest=END - 400 * DAY))  # fmt: skip
        self.assertTrue(found["freshness"]["stale"])
        self.assertEqual(found["missing_data"], ["risk_ratings_old"])
        self.assertTrue(found["demo"])


# ---------- G09 ----------


def reporting(**changes) -> dict:
    return {
        "reports": [{"kind": "daily", "state": "draft", "n": 1, "automatic": 1}, {"kind": "weekly", "state": "approved", "n": 1, "automatic": 0}],
        "last_report": END - 6 * HOUR, "drafts": [], "jobs": [{"key": "daily_report", "state": "done", "n": 1}], "jobs_off": [],
        "mail": {"enabled": True, "recipients": 2, "last_sent_at": END - 3 * HOUR, "failing": False}, "mail_sent": {"sent": 5, "cleared": 3},
        "mail_worker": {"heartbeat_at": END - MIN, "configured": True},
        "telegram": {"linked": 3, "notifying": 2, "oldest": END - MIN}, "bot": {"heartbeat_at": END - MIN},
        **changes,
    }  # fmt: skip


NOTHING = {"reports": [], "last_report": None, "drafts": [], "jobs": [], "jobs_off": [], "mail": None, "mail_sent": {}, "mail_worker": None, "telegram": {}, "bot": None}  # fmt: skip


class Reporting(Case):
    def test_g09_reports_drafted_and_channels_delivering_is_a_calm_answer(self):
        found = self.judged("G09", reporting())
        self.assertEqual((found["status"], found["severity"], found["missing_data"]), ("ok", "information", []))  # fmt: skip
        self.assertEqual(self.fact(found, "g09.reports")["params"], {"n": 2, "kinds": "daily 1, weekly 1", "approved": 1, "automatic": 1})  # fmt: skip
        self.assertEqual(self.fact(found, "g09.mail_sent")["params"], {"sent": 5, "cleared": 3, "recipients": 2})  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"reports": 2, "mail": 5, "trouble": 0})  # fmt: skip

    def test_g09_it_always_says_it_sends_nothing_and_proposes_nothing(self):
        for data in (reporting(), NOTHING):
            found = self.judged("G09", data)
            self.assertIn("g09.sends_nothing", self.codes(found))
            self.assertEqual((found["proposed_actions"], found["approval_needed"]), ([], False))  # fmt: skip

    def test_g09_no_report_and_no_channel_is_not_an_answer(self):
        found = self.judged("G09", NOTHING)
        self.empty(found, ["no_report_in_period", "no_notification_channel"])
        self.assertTrue(found["freshness"]["stale"])

    def test_g09_channels_that_stopped_delivering_are_named(self):
        data = reporting(
            jobs=[{"key": "daily_report", "state": "failed", "n": 2}, {"key": "weekly_report", "state": "done", "n": 1}],
            drafts=[{"id": uuid4(), "seq": 7, "kind": "daily"}],
            mail={"enabled": True, "recipients": 0, "last_sent_at": None, "failing": True}, mail_worker={"heartbeat_at": END - 2 * HOUR, "configured": True},
            bot={"heartbeat_at": END - 3 * HOUR},
        )  # fmt: skip
        found = self.judged("G09", data)
        self.assertEqual(found["severity"], "medium")
        self.assertLessEqual({"g09.jobs_failed", "g09.drafts_waiting", "g09.mail_no_recipients", "g09.mail_failing", "g09.mail_worker_down", "g09.telegram_bot_down"}, self.codes(found))  # fmt: skip
        self.assertEqual(self.fact(found, "g09.jobs_failed")["refs"], [{"kind": "job", "id": "daily_report", "label": "daily_report × 2"}])  # fmt: skip
        self.assertEqual(found["missing_data"], ["mail_not_delivering", "telegram_not_delivering"])  # fmt: skip
        self.assertEqual(found["recommendations"], ["check_report_jobs", "check_mail_delivery", "check_telegram_bot", "review_report_drafts"])  # fmt: skip
        self.assertEqual(found["summary"]["params"]["trouble"], 5)

    def test_g09_a_mail_service_that_was_never_configured_delivers_nothing(self):
        for worker in (None, {"heartbeat_at": END - MIN, "configured": False}):
            found = self.judged("G09", reporting(mail_worker=worker))
            self.assertIn("g09.mail_worker_down", self.codes(found))
            self.assertEqual(found["missing_data"], ["mail_not_delivering"])

    def test_g09_a_telegram_mark_that_stands_still_is_news_not_sent(self):
        found = self.judged("G09", reporting(telegram={"linked": 1, "notifying": 1, "oldest": END - 4 * HOUR}))  # fmt: skip
        self.assertEqual(self.fact(found, "g09.telegram_lag")["tag"], "blind")
        quiet = self.judged("G09", reporting(telegram={"linked": 1, "notifying": 0, "oldest": None}, bot=None))  # fmt: skip
        self.assertFalse({"g09.telegram_lag", "g09.telegram_bot_down"} & self.codes(quiet))  # fmt: skip

    def test_g09_a_missing_daily_report_is_stale_unless_the_job_is_switched_off(self):
        found = self.judged("G09", reporting(reports=[], jobs=[], last_report=END - 3 * DAY))  # fmt: skip
        self.assertTrue(found["freshness"]["stale"])
        self.assertEqual((found["severity"], found["missing_data"], found["recommendations"]), ("low", ["reports_stale"], ["check_report_jobs"]))  # fmt: skip
        off = self.judged("G09", reporting(reports=[], jobs=[], last_report=END - 3 * DAY, jobs_off=["daily_report"]))  # fmt: skip
        self.assertEqual((off["freshness"]["stale"], off["missing_data"]), (False, []))

    def test_g09_channels_switched_off_are_said_not_assumed(self):
        found = self.judged("G09", reporting(mail={"enabled": False, "recipients": 0, "last_sent_at": None, "failing": False}, telegram={}, bot=None))  # fmt: skip
        self.assertLessEqual({"g09.mail_off", "g09.telegram_off"}, self.codes(found))
        self.assertEqual(found["missing_data"], ["no_notification_channel"])


# ---------- G10 ----------


def label(classification="true_positive", n=6, synthetic=0, newest=END - 2 * HOUR) -> dict:  # fmt: skip
    return {"classification": classification, "n": n, "synthetic": synthetic, "newest": newest}  # fmt: skip


def feedback(labels=(), **changes) -> dict:
    return {"labels": list(labels), "ai": [], "vuln_false": 0, "lessons": {"n": 0, "newest": None}, "owed": [], **changes}  # fmt: skip


class Feedback(Case):
    def test_g10_labelled_alerts_and_written_lessons_is_a_calm_answer(self):
        data = feedback([label(), label("false_positive", 2), label("expected", 1)], lessons={"n": 2, "newest": END - HOUR}, ai=[{"status": "false_positive", "n": 1}], vuln_false=1)  # fmt: skip
        found = self.judged("G10", data)
        self.assertEqual((found["status"], found["severity"], found["missing_data"], found["hypotheses"]), ("ok", "information", [], []))  # fmt: skip
        self.assertEqual(self.fact(found, "g10.labels")["params"], {"n": 9, "real": 6, "wrong": 2, "expected": 1, "duplicate": 0})  # fmt: skip
        self.assertEqual(self.fact(found, "g10.ai_labels")["params"], {"resolved": 0, "wrong": 1})  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"labels": 9, "lessons": 2, "owed": 0})  # fmt: skip

    def test_g10_no_feedback_is_not_an_answer(self):
        found = self.judged("G10", feedback())
        self.empty(found, ["no_analyst_feedback_in_period"])
        self.assertTrue(found["freshness"]["stale"])

    def test_g10_noise_owed_lessons_and_bare_closures_are_named(self):
        owed = [{"id": uuid4(), "seq": 4, "severity": "critical"}, {"id": uuid4(), "seq": 9, "severity": "low"}]  # fmt: skip
        found = self.judged("G10", feedback([label(n=4), label("false_positive", 8), label(None, 3)], owed=owed))  # fmt: skip
        self.assertEqual(found["severity"], "medium")
        # A guess, kept apart from the facts.
        self.assertEqual(found["hypotheses"][0]["params"], {"n": 8, "percent": 67})
        self.assertNotIn("g10.noisy", {line["code"] for line in found["facts"]})
        self.assertEqual(self.fact(found, "g10.unlabeled")["params"]["n"], 3)
        self.assertEqual([r["label"] for r in self.fact(found, "g10.lessons_owed")["refs"]], ["#4 · critical", "#9 · low"])  # fmt: skip
        self.assertEqual(found["missing_data"], ["alerts_closed_without_label"])
        self.assertEqual(found["recommendations"], ["write_resolved_lessons", "label_closed_alerts", "tune_noisy_detections"])  # fmt: skip

    def test_g10_a_few_false_alerts_are_not_called_noise(self):
        found = self.judged("G10", feedback([label(n=1), label("false_positive", 5)]))
        self.assertEqual((found["hypotheses"], found["severity"]), ([], "information"))

    def test_g10_only_owed_lessons_is_old_feedback_and_synthetic_alerts_are_a_drill(
        self,
    ):
        found = self.judged("G10", feedback(owed=[{"id": uuid4(), "seq": 1, "severity": "medium"}]))  # fmt: skip
        self.assertTrue(found["freshness"]["stale"])
        self.assertEqual((found["severity"], found["missing_data"], found["confidence"]), ("low", ["feedback_stale"], 0.5))  # fmt: skip
        drill = self.judged("G10", feedback([label(n=3, synthetic=3)]))
        self.assertTrue(drill["demo"])
        self.assertFalse(self.judged("G10", feedback([label(n=3, synthetic=1)]))["demo"])  # fmt: skip


# ---------- the questions and the words ----------


class Row(dict):
    """A row of the fake connection: any column asked for is there and is 0."""

    def __missing__(self, key):
        return 0


class Fake:
    """Answers every question with one empty row and remembers what was asked."""

    def __init__(self):
        self.asked: list[tuple[str, object]] = []

    def execute(self, sql, args=()):
        self.asked.append((sql, args))
        return self

    def fetchall(self):
        return [Row()]

    def fetchone(self):
        return Row()


class Questions(unittest.TestCase):
    def test_every_read_only_asks_for_the_organization_it_was_given(self):
        org = uuid4()
        for key in KEYS:
            fake = Fake()
            a.HANDLERS[key][0](fake, org, START, END)
            self.assertTrue(fake.asked, key)
            for sql, args in fake.asked:
                self.assertTrue(sql.lstrip().startswith("SELECT"), key)
                self.assertIsNone(WRITES.search(sql), (key, sql))
                self.assertNotIn(";", sql, key)
                self.assertIsInstance(args, tuple, key)
                self.assertEqual(sql.count("%s"), len(args), (key, sql))
                self.assertEqual(sql.count("%"), len(args), (key, sql))
                if "org_id" in sql:
                    self.assertIn(org, args, (key, sql))
                    # Every table that has the column is narrowed to the organization: one condition per FROM/JOIN of such a table.
                    self.assertGreaterEqual(sql.count("org_id = %s") + sql.count("org_id = a.org_id") + sql.count("org_id = i.org_id"), 1, (key, sql))  # fmt: skip
                else:
                    # The two heartbeats of the installation itself: one row, no organization, no parameter.
                    self.assertRegex(sql, r"FROM (mail_worker_status|telegram_bot_status) WHERE id = 1$", (key, sql))  # fmt: skip
                    self.assertEqual(args, ())

    def test_lists_are_bounded(self):
        for key in KEYS:
            fake = Fake()
            a.HANDLERS[key][0](fake, uuid4(), START, END)
            for sql, _ in fake.asked:
                one_row = re.match(r"\s*SELECT (count|max|min|coalesce)\(", sql) and "GROUP BY" not in sql  # fmt: skip
                keyed = re.search(
                    r"WHERE (org_id|id) = (%s|1)$", sql
                )  # the one row of a primary key
                grouped = re.search(
                    r"GROUP BY (status|classification|category|1, 2 ORDER BY 1, 2)$",
                    sql,
                )  # a handful of fixed values
                self.assertTrue("LIMIT" in sql or one_row or keyed or grouped or "NOT enabled" in sql, (key, sql))  # fmt: skip

    def test_a_read_survives_empty_rows_and_its_judge_takes_what_it_returns(self):
        # Not a proof of the SQL (the live suite is), but of the shape handed from one half to the other.
        class Nothing(Fake):
            def fetchall(self):
                return []

            def fetchone(self):
                return None

        case = Case()
        for key in KEYS:
            read, judge = a.HANDLERS[key]
            found = judge(read(Nothing(), uuid4(), START, END), START, END)
            case.sound(found)
            self.assertEqual(found["status"], "evidence_insufficient", key)

    def test_the_source_writes_nothing_and_reaches_nothing_outside(self):
        source = inspect.getsource(a)
        for word in ("INSERT INTO", "UPDATE ", "DELETE FROM", "connect_postgres", "open("):  # fmt: skip
            self.assertNotIn(word, source, word)
        # No network, no model, no mail, no process: the module takes in nothing that could do any of it.
        taken = re.findall(r"^(?:from|import) .+$", source, re.M)
        self.assertEqual(taken, ["from __future__ import annotations", "from collections import Counter", "from datetime import timedelta", "from . import agent_handlers as base  # noqa: E402"])  # fmt: skip

    def test_no_question_selects_text_people_wrote(self):
        # Titles, names, addresses, prompts, notes and the wording of errors are never asked for at all.
        for key in KEYS:
            fake = Fake()
            a.HANDLERS[key][0](fake, uuid4(), START, END)
            for sql, _ in fake.asked:
                for column in ("title", "filename", "content", "excerpt", "username", "chat_id", "endpoint", "notes", "detail", "cause", "worked", "improve", "body", "reason", "headline", "description", "requester", "target", "name"):  # fmt: skip
                    self.assertIsNone(re.search(rf"\b{column}\b", sql), (key, column))
                # Counted or tested, never read.
                self.assertNotRegex(sql, r"SELECT[^()]*\brecipients\b(?!\))", key)
                self.assertNotRegex(sql, r"last_error(?! IS NOT NULL)", key)

    def test_each_agent_is_in_the_catalogue_and_none_replaces_a_built_one(self):
        for key in KEYS:
            self.assertIn(key, AGENTS)
            self.assertEqual(AGENTS[key]["group"], "ai" if key[0] == "A" else "command")
            self.assertTrue(callable(a.HANDLERS[key][0]) and callable(a.HANDLERS[key][1]))  # fmt: skip
        for key in ("A04", "A05", "A07", "G01", "G02", "G03", "G04", "G05", "G06", "G08", "G11"):  # fmt: skip
            self.assertNotIn(key, a.HANDLERS)
        self.assertEqual(set(a.HANDLERS), set(KEYS))


class Words(unittest.TestCase):
    def emitted(self) -> set[str]:
        """Every code the source can emit: the first argument of L(...) and every item of a missing or advice list."""
        source = inspect.getsource(a)
        return set(re.findall(r"\bL\(\s*\"([a-z0-9_.]+)\"", source)) | {x for x in re.findall(r"\"([a-z][a-z0-9_]+)\"", source) if x in agent_words_ai.W}  # fmt: skip

    def test_every_code_has_words_in_three_languages(self):
        codes = self.emitted()
        self.assertGreater(len(codes), 100)
        for code in codes:
            self.assertIn(code, agent_words_ai.W, code)
        for code, texts in agent_words_ai.W.items():
            self.assertEqual(len(texts), 3, code)
            self.assertTrue(all(isinstance(t, str) and t.strip() for t in texts), code)
            # One sentence in three languages names the same numbers.
            names = [set(re.findall(r"\{(\w+)\}", t)) for t in texts]
            self.assertTrue(names[0] == names[1] == names[2], code)

    def test_no_word_is_left_without_a_use(self):
        self.assertEqual(set(agent_words_ai.W) - self.emitted(), set())

    def test_missing_and_advice_codes_take_no_parameter(self):
        # They are shown as say(code, lang) with nothing to fill in.
        for code, texts in agent_words_ai.W.items():
            if "." not in code:
                self.assertFalse(any("{" in t for t in texts), code)

    def test_no_code_collides_with_the_words_already_there(self):
        # agent_words refuses at import to take one code from two modules; here the other modules are named.
        from sentinel_api import agent_words_blue, agent_words_ops, grc_words

        for other in (agent_words_blue.W, agent_words_ops.W, grc_words.GRC):
            self.assertEqual(set(agent_words_ai.W) & set(other), set())
        for code, words in agent_words_ai.W.items():
            self.assertIs(agent_words.W[code], words, code)

    def test_every_new_page_exists_in_the_web_application(self):
        pages = Path(__file__).resolve().parents[2] / "web" / "app" / "[locale]" / "(app)"  # fmt: skip
        self.assertTrue(pages.is_dir(), pages)
        for kind, path in agent_words_ai.PAGES.items():
            self.assertTrue((pages / path.strip("/") / "page.tsx").is_file(), (kind, path))  # fmt: skip


if __name__ == "__main__":
    unittest.main()
