"""What agents S02, S08, S09, S10, S14, R03, R04, R10 and R12 conclude from given records.

Fixtures, not a live system: for every agent the ordinary case, the empty one, the bad one and the stale one. What is
proved is the judgement and its honesty: nothing recorded is never a calm answer, an old picture is marked old, and a
`read` only asks. The SQL itself needs a database and is proved by the live tests.
"""

import copy
import inspect
import re
import string
import unittest
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

# agent_handlers first: the module under test takes it in at its own end, as grc_agents does.
from sentinel_api import agent_handlers, agent_words, grc_words
from sentinel_api import agent_handlers_ops as ops
from sentinel_api import agent_words_ops as words
from sentinel_api.agent_registry import AGENTS

try:  # `discover -s tests` puts this directory on the path; `-m unittest tests.test_agent_handlers_ops` does not.
    from test_agent_handlers import END, START, Case
except ImportError:  # pragma: no cover
    from tests.test_agent_handlers import END, START, Case

MIN, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
KEYS = ("S02", "S08", "S09", "S10", "S14", "R03", "R04", "R10", "R12")
WRITES = re.compile(r"\b(INSERT|UPDATE|DELETE|ALTER|DROP|TRUNCATE|CREATE|GRANT|MERGE|COPY)\b")  # fmt: skip
# The words as they were before this module's were added, to see that none of them takes another's place.
BEFORE = dict(agent_words.W)
PAGES_BEFORE = dict(agent_words.PAGES)
ADDED: list[str] = []


def setUpModule():
    """Until the integrator wires the words in, they are lent to agent_words so `Case.sound` itself can check them."""
    for code, text in words.W.items():
        if code not in agent_words.W:
            agent_words.W[code] = text
            ADDED.append(code)


def tearDownModule():
    for code in ADDED:
        agent_words.W.pop(code, None)
    ADDED.clear()


# ---------- records ----------


def node(kind="service", criticality=2, **changes) -> dict:
    return {"id": uuid4(), "name": "billing", "kind": kind, "criticality": criticality, "updated_at": END - DAY, **changes}  # fmt: skip


def link(source, alternative="pair-a", confidence=100, **changes) -> dict:
    return {"id": uuid4(), "source_id": source["id"], "target_id": uuid4(), "alternative": alternative, "confidence": confidence, "valid_from": END - DAY, **changes}  # fmt: skip


def source(status="connected", **changes) -> dict:
    return {"id": uuid4(), "name": "pg-main", "kind": "postgresql", "status": status, "checked_at": END - HOUR, "last_ok_at": END - HOUR, "latency_ms": 12, "errors": 0, **changes}  # fmt: skip


def probed(n=100, up=100, p95=20.0, **changes) -> dict:
    return {"id": uuid4(), "name": "api-1", "simulated": False, "n": n, "up": up, "p95": p95, "newest": END - 5 * MIN, **changes}  # fmt: skip


def server(ok=True, age=DAY, **changes) -> dict:
    return {"id": uuid4(), "name": "srv-1", "kind": "server", "simulated": False, "backup_required": True, "last_backup_at": END - age if age else None, "last_backup_ok": ok, "backup_source": "manual", **changes}  # fmt: skip


def forecast(
    state="no_trend", limit=None, origin="production", age=30 * MIN, **body
) -> dict:
    return {"kind": "datacenter", "subject": str(uuid4()), "metric": "load", "made_at": END - age, "origin": origin,
            "body": {"state": state, "name": "UPS-1", "confidence": 60, **({"limit": limit} if limit else {}), **body}}  # fmt: skip


def limit(days=2.0, key="high_critical") -> dict:
    return {"key": key, "value": 90, "days": days, "earliest": 1.0, "latest": 4.0}


def report(age=DAY, synthetic=False, findings=0, **changes) -> dict:
    return {"id": uuid4(), "format": "nmap", "name": "perimeter Q4", "synthetic": synthetic, "hosts": 4, "services": 11, "findings": findings, "at": END - age, **changes}  # fmt: skip


def profiles(n=0, with_ports=0, newest=None) -> dict:
    return {"n": n, "with_ports": with_ports, "newest": newest}


def scan(high=0, medium=0, low=0, info=3, age=DAY) -> dict:
    return {"id": uuid4(), "target_url": "https://portal.example.test", "finished_at": END - age, "high": high, "medium": medium, "low": low, "info": info}  # fmt: skip


def replay(passed=True, fn=0, no_telemetry=0, age=DAY) -> dict:
    return {"id": uuid4(), "scenario": "sqli", "passed": passed, "tp": 4, "fn": fn, "no_telemetry": no_telemetry, "at": END - age}  # fmt: skip


def lab(coverage=1.0, retest=None, skipped=0, age=DAY) -> dict:
    return {"id": uuid4(), "scenario": "ransomware-lab", "coverage": coverage, "recall": coverage, "retest": retest, "skipped": skipped, "at": END - age}  # fmt: skip


def engagement(state="closed", ends=30 * DAY, **changes) -> dict:
    return {"id": uuid4(), "seq": 1, "title": "Perimeter 2026", "state": state, "ends_at": END - ends, "created_at": END - 60 * DAY, **changes}  # fmt: skip


def finding(
    e, status="confirmed", severity="high", register=None, due=30 * DAY, **changes
) -> dict:
    return {"id": uuid4(), "seq": 7, "engagement_id": e["id"], "title": "Weak TLS", "severity": severity, "status": status, "vulnerability_id": uuid4() if register else None,
            "updated_at": END - 2 * DAY, "register_status": register, "due_at": END + due if register else None, **changes}  # fmt: skip


def cases() -> dict[str, dict[str, dict]]:
    """agent -> case -> records. Every agent has `ordinary`, `empty`, `bad` and `stale`; the rest reach the other lines."""
    app, db, core = node(), node("database", 4, name="ledger"), node("service", 4, name="payments")  # fmt: skip
    done, late = engagement(), engagement("reporting", ends=3 * DAY)
    return {
        "S02": {
            "ordinary": {"nodes": [app], "links": [link(app)], "drawn": []},
            "empty": {"nodes": [], "links": [], "drawn": []},
            "bad": {"nodes": [app, db, core], "links": [link(app), link(core, None), link(core, confidence=40)], "drawn": [{"kind": "manual", "n": 2, "newest": END - DAY}, {"kind": "hidden", "n": 1, "newest": END - DAY}]},
            "stale": {"nodes": [node(updated_at=END - 400 * DAY)], "links": [], "drawn": []},
        },
        "S08": {
            "ordinary": {"sources": [source(), source(name="es-logs", kind="elasticsearch")]},
            "empty": {"sources": []},
            "bad": {"sources": [source("disconnected", errors=5), source("auth_failed", name="mongo"), source(latency_ms=2400, name="slow-pg"), source("untested", checked_at=None, name="new")]},
            "stale": {"sources": [source(checked_at=END - 3 * DAY)]},
            "untested": {"sources": [source("untested", checked_at=None)]},
            "all_down": {"sources": [source("disconnected")]},
        },
        "S09": {
            "ordinary": {"assets": [probed(), probed(name="api-2", n=288, up=288)]},
            "empty": {"assets": []},
            "bad": {"assets": [probed(up=80, name="portal"), probed(up=98, name="mail"), probed(p95=900.0, name="erp"), probed(n=2, up=2, name="new")]},
            "stale": {"assets": [probed(newest=END - 5 * HOUR)]},
            "thin": {"assets": [probed(n=2, up=1)]},
            "demo": {"assets": [probed(simulated=True)]},
        },
        "S10": {
            "ordinary": {"assets": [server(), server(name="srv-2", kind="vm")]},
            "empty": {"assets": []},
            "bad": {"assets": [server(False), server(age=20 * DAY, name="old"), server(None, age=None, name="nobody-knows"), server(backup_required=False, name="lab"), server(name="fine")]},
            "stale": {"assets": [server(age=30 * DAY)]},
            "unrecorded": {"assets": [server(None, age=None), server(None, age=None, backup_required=None)]},
            "not_required": {"assets": [server(backup_required=False)]},
        },
        "S14": {
            "ordinary": {"forecasts": [forecast(), forecast("trend")]},
            "empty": {"forecasts": []},
            "bad": {"forecasts": [forecast("trend", limit()), forecast("trend", limit(9.0, "high_warning")), forecast("little_data"), forecast("trend", limit(1.0), origin="synthetic")]},
            "stale": {"forecasts": [forecast(age=2 * DAY)]},
            "short": {"forecasts": [forecast("little_data"), forecast("little_data")]},
            "warning": {"forecasts": [forecast("trend", limit(9.0, "high_warning"))]},
            "demo": {"forecasts": [forecast("trend", limit(), origin="synthetic")]},
        },
        "R03": {
            "ordinary": {"reports": [report()], "profiles": profiles(5, 2, END - 3 * DAY)},
            "empty": {"reports": [], "profiles": profiles()},
            "bad": {"reports": [report(format="metasploit", findings=3), report(synthetic=True, findings=9)], "profiles": profiles()},
            "stale": {"reports": [report(age=200 * DAY)], "profiles": profiles()},
            "demo": {"reports": [report(synthetic=True)], "profiles": profiles()},
            "profiles_only": {"reports": [], "profiles": profiles(4, 1, END - DAY)},
        },
        "R04": {
            "ordinary": {"scans": [scan()], "top": [], "unfinished": []},
            "empty": {"scans": [], "top": [], "unfinished": [{"state": "refused", "n": 1}]},
            "bad": {"scans": [scan(2, 1), scan(0, 4, 2)], "top": [{"name": "Content Security Policy header not set", "risk": "medium", "n": 2}], "unfinished": [{"state": "failed", "n": 1}]},
            "stale": {"scans": [scan(age=90 * DAY)], "top": [], "unfinished": []},
            "medium": {"scans": [scan(0, 1)], "top": [], "unfinished": []},
            "low": {"scans": [scan(0, 0, 2)], "top": [], "unfinished": []},
        },
        "R10": {
            "ordinary": {"replays": [replay()], "labs": [lab()]},
            "empty": {"replays": [], "labs": []},
            "bad": {"replays": [replay(False, fn=3), replay(no_telemetry=2)], "labs": [lab(0.5), lab(0.9, "regressed"), lab(None, skipped=1)]},
            "stale": {"replays": [replay(age=90 * DAY)], "labs": []},
            "low": {"replays": [], "labs": [lab(0.6)]},
        },
        "R12": {
            "ordinary": {"engagements": [done], "findings": [finding(done, register="false_positive"), finding(done, "false_positive")]},
            "empty": {"engagements": [], "findings": []},
            "bad": {"engagements": [done, late], "findings": [finding(done, severity="critical"), finding(done, register="open", due=-DAY), finding(done, register="fixed"), finding(late, "draft", "info"), finding(late, register="in_progress", severity="info")]},
            "stale": {"engagements": [engagement(created_at=END - 800 * DAY)], "findings": [finding(done, register="accepted", updated_at=END - 700 * DAY)]},
        },
    }  # fmt: skip


class Ops(Case):
    def judged(self, key: str, data: dict) -> dict:
        before = copy.deepcopy(data)
        found = ops.HANDLERS[key][1](data, START, END)
        self.sound(found)  # the contract check of the 26 first agents, unchanged
        self.assertEqual(data, before, key)  # a judgement changes nothing it was given
        return found

    def case(self, key: str, name: str) -> dict:
        return self.judged(key, cases()[key][name])


class Table(Ops):
    def test_every_agent_has_the_four_cases_and_each_is_sound(self):
        table = cases()
        self.assertEqual(tuple(table), KEYS)
        self.assertEqual(set(ops.HANDLERS), set(KEYS))
        for key, found in table.items():
            self.assertLessEqual({"ordinary", "empty", "bad", "stale"}, set(found), key)
            for name, data in found.items():
                with self.subTest(agent=key, case=name):
                    self.judged(key, data)

    def test_nothing_recorded_is_never_a_calm_answer(self):
        for key in KEYS:
            found = self.case(key, "empty")
            self.assertEqual(found["status"], "evidence_insufficient", key)
            self.assertTrue(found["missing_data"], key)
            self.assertLessEqual(found["confidence"], 0.3, key)
            self.assertEqual(found["severity"], "information", key)
            self.assertTrue(found["recommendations"], key)

    def test_the_ordinary_case_is_an_answer_and_not_an_alarm(self):
        for key in KEYS:
            found = self.case(key, "ordinary")
            self.assertEqual(found["status"], "ok", key)
            self.assertEqual(found["severity"], "information", key)
            self.assertFalse(found["freshness"]["stale"], key)
            self.assertFalse(found["demo"], key)
            self.assertFalse([f for f in found["facts"] if f.get("tag") == "open"], key)

    def test_the_bad_case_is_serious_and_names_its_records(self):
        expected = {"S02": "medium", "S08": "medium", "S09": "high", "S10": "high", "S14": "high", "R03": "low", "R04": "high", "R10": "high", "R12": "critical"}  # fmt: skip
        for key in KEYS:
            found = self.case(key, "bad")
            self.assertEqual((found["status"], found["severity"]), ("ok", expected[key]), key)  # fmt: skip
            lines = [*found["facts"], *found["hypotheses"]]
            self.assertTrue(any(line["refs"] for line in lines), key)

    def test_an_old_picture_is_marked_old(self):
        for key in KEYS:
            found = self.case(key, "stale")
            self.assertTrue(found["freshness"]["stale"], key)
            self.assertGreater(found["freshness"]["age_seconds"], 3600, key)

    def test_agents_only_observe(self):
        for key, found in cases().items():
            for name, data in found.items():
                got = self.judged(key, data)
                self.assertEqual((got["proposed_actions"], got["approval_needed"]), ([], False), (key, name))  # fmt: skip


class System(Ops):
    def test_s02_always_says_the_graph_is_declared_not_discovered(self):
        for name in ("ordinary", "empty", "bad", "stale"):
            self.assertIn("lldp_fdb_not_collected", self.case("S02", name)["missing_data"])  # fmt: skip

    def test_s02_important_node_without_a_fallback_and_services_without_dependencies(
        self,
    ):
        found = self.case("S02", "bad")
        self.assertEqual(found["summary"]["params"], {"nodes": 3, "links": 3, "single": 1, "undeclared": 1})  # fmt: skip
        self.assertEqual(self.codes(found), {"s02.graph", "s02.single", "s02.undeclared", "s02.weak", "s02.drawn"})  # fmt: skip
        by = {f["code"]: f for f in found["facts"]}
        self.assertEqual(by["s02.single"]["refs"][0]["label"], "payments · service")
        self.assertEqual(by["s02.undeclared"]["refs"][0]["label"], "ledger · database")
        self.assertEqual(by["s02.weak"]["params"], {"n": 1, "of": 3})
        self.assertEqual(found["recommendations"], ["add_alternative_path"])

    def test_s02_an_ordinary_node_with_one_dependency_is_not_a_single_point(self):
        only = node(criticality=2)
        found = self.judged("S02", {"nodes": [only], "links": [link(only, None)], "drawn": []})  # fmt: skip
        self.assertEqual(found["severity"], "information")

    def test_s08_counts_by_status_and_names_the_failing(self):
        found = self.case("S08", "bad")
        self.assertEqual(found["summary"]["params"], {"n": 4, "connected": 1, "failing": 2, "untested": 1})  # fmt: skip
        self.assertEqual(self.codes(found), {"s08.statuses", "s08.untested", "s08.failing", "s08.slow"})  # fmt: skip
        self.assertEqual(found["recommendations"], ["check_data_sources"])

    def test_s08_registered_is_not_connected(self):
        found = self.case("S08", "untested")
        self.assertEqual((found["status"], found["missing_data"][0]), ("evidence_insufficient", "data_sources_untested"))  # fmt: skip
        self.assertEqual(self.case("S08", "all_down")["severity"], "high")

    def test_s08_a_check_of_three_days_ago_is_not_today_s_health(self):
        found = self.case("S08", "stale")
        self.assertIn("s08.unchecked", self.codes(found))
        self.assertIn("data_sources_not_rechecked", found["missing_data"])
        self.assertEqual((found["severity"], found["confidence"]), ("low", 0.6))

    def test_s08_never_claims_what_a_connection_check_cannot_see(self):
        for name in ("ordinary", "empty", "bad", "stale", "untested"):
            self.assertIn("database_internals_not_collected", self.case("S08", name)["missing_data"])  # fmt: skip

    def test_s09_availability_against_the_target(self):
        found = self.case("S09", "bad")
        self.assertEqual(found["summary"]["params"], {"assets": 3, "percent": 92.67, "breaches": 2, "slow": 1})  # fmt: skip
        by = {f["code"]: f for f in found["facts"]}
        self.assertEqual([r["label"] for r in by["s09.breaches"]["refs"]], ["portal · 80.0%", "mail · 98.0%"])  # fmt: skip
        self.assertEqual(by["s09.slow"]["refs"][0]["label"], "erp · 900 ms")
        self.assertEqual(by["s09.thin"]["params"]["n"], 1)
        self.assertEqual(found["recommendations"], ["investigate_availability"])

    def test_s09_one_breach_under_the_target_is_medium_and_slowness_alone_is_low(self):
        self.assertEqual(self.judged("S09", {"assets": [probed(up=98)]})["severity"], "medium")  # fmt: skip
        self.assertEqual(self.judged("S09", {"assets": [probed(p95=700.0)]})["severity"], "low")  # fmt: skip
        self.assertEqual(self.judged("S09", {"assets": [probed(p95=None)]})["severity"], "information")  # fmt: skip

    def test_s09_two_samples_prove_nothing(self):
        found = self.case("S09", "thin")
        self.assertEqual((found["status"], found["missing_data"][0]), ("evidence_insufficient", "too_few_probe_samples"))  # fmt: skip

    def test_s09_simulated_devices_are_demo_and_never_mixed_into_real_ones(self):
        self.assertTrue(self.case("S09", "demo")["demo"])
        mixed = self.judged("S09", {"assets": [probed(), probed(simulated=True, up=10, name="drill")]})  # fmt: skip
        self.assertEqual((mixed["demo"], mixed["severity"], mixed["summary"]["params"]["assets"]), (False, "information", 1))  # fmt: skip

    def test_s10_coverage_failed_old_and_unknown(self):
        found = self.case("S10", "bad")
        self.assertEqual(found["summary"]["params"], {"need": 4, "good": 1, "failed": 1, "unknown": 1})  # fmt: skip
        self.assertEqual(self.codes(found), {"s10.coverage", "s10.failed", "s10.old", "s10.unrecorded", "s10.excluded"})  # fmt: skip
        self.assertEqual(found["facts"][0]["params"]["percent"], 25.0)
        self.assertIn("backup_results_not_recorded", found["missing_data"])

    def test_s10_no_record_is_not_a_good_backup(self):
        found = self.case("S10", "unrecorded")
        self.assertEqual((found["status"], found["missing_data"][0], found["recommendations"]), ("evidence_insufficient", "backup_results_not_recorded", ["record_backup_results"]))  # fmt: skip
        nothing = self.case("S10", "not_required")
        self.assertEqual((nothing["status"], nothing["missing_data"][0]), ("evidence_insufficient", "no_backup_scope"))  # fmt: skip

    def test_s10_an_old_success_is_work_owed(self):
        found = self.case("S10", "stale")
        self.assertEqual((found["severity"], found["summary"]["params"]["good"]), ("medium", 0))  # fmt: skip
        self.assertIn("restore_tests_not_recorded", found["missing_data"])

    def test_s14_a_projection_is_a_hypothesis_with_its_range(self):
        found = self.case("S14", "bad")
        self.assertEqual(
            [h["code"] for h in found["hypotheses"]], ["s14.limit_expected"]
        )
        refs = found["hypotheses"][0]["refs"]
        # The synthetic line is left out when real ones exist; the nearer limit comes first.
        self.assertEqual(len(refs), 2)
        self.assertIn("high_critical ~2.0d (1.0–4.0)", refs[0]["label"])
        self.assertFalse(found["demo"])
        self.assertEqual(found["confidence"], 0.6)
        self.assertEqual(found["recommendations"], ["plan_capacity_before_limit"])
        self.assertNotIn("s14.limit_expected", {f["code"] for f in found["facts"]})

    def test_s14_a_warning_far_ahead_is_medium_and_too_little_history_is_not_an_answer(
        self,
    ):
        self.assertEqual(self.case("S14", "warning")["severity"], "medium")
        short = self.case("S14", "short")
        self.assertEqual((short["status"], short["missing_data"][0]), ("evidence_insufficient", "history_too_short"))  # fmt: skip

    def test_s14_synthetic_forecasts_are_demo_and_the_gap_is_always_named(self):
        self.assertTrue(self.case("S14", "demo")["demo"])
        for name in ("ordinary", "empty", "bad", "stale", "short"):
            self.assertIn("only_datacenter_readings_forecast", self.case("S14", name)["missing_data"])  # fmt: skip


class Red(Ops):
    def test_r03_counts_what_the_reports_hold_and_says_nothing_was_scanned(self):
        found = self.case("R03", "ordinary")
        self.assertEqual(found["summary"]["params"], {"n": 1, "services": 11, "profiles": 2})  # fmt: skip
        self.assertEqual(self.codes(found), {"r03.reports", "r03.profiles", "r03.nothing_scanned"})  # fmt: skip
        for name in cases()["R03"]:
            self.assertIn("r03.nothing_scanned", self.codes(self.case("R03", name)), name)  # fmt: skip

    def test_r03_synthetic_reports_never_join_real_ones(self):
        found = self.case("R03", "bad")
        self.assertEqual((found["demo"], found["summary"]["params"]["n"]), (False, 1))
        self.assertEqual({f["code"]: f for f in found["facts"]}["r03.findings"]["params"], {"n": 3})  # fmt: skip
        self.assertTrue(self.case("R03", "demo")["demo"])

    def test_r03_an_old_report_is_an_old_picture(self):
        found = self.case("R03", "stale")
        self.assertIn("r03.old", self.codes(found))
        self.assertEqual((found["missing_data"], found["recommendations"]), (["scanner_reports_outdated"], ["import_authorized_report"]))  # fmt: skip

    def test_r03_profiles_alone_are_an_answer_that_asks_for_a_report(self):
        found = self.case("R03", "profiles_only")
        self.assertEqual((found["status"], found["recommendations"]), ("ok", ["import_authorized_report"]))  # fmt: skip

    def test_r04_findings_by_risk_and_the_systems_that_hold_them(self):
        found = self.case("R04", "bad")
        self.assertEqual(found["summary"]["params"], {"n": 2, "high": 2, "medium": 5, "old": 0})  # fmt: skip
        self.assertEqual(self.codes(found), {"r04.risks", "r04.targets", "r04.top", "r04.unfinished"})  # fmt: skip
        self.assertEqual(found["recommendations"], ["fix_web_findings"])
        self.assertEqual((self.case("R04", "medium")["severity"], self.case("R04", "low")["severity"]), ("medium", "low"))  # fmt: skip

    def test_r04_a_refused_check_is_shown_and_proves_nothing(self):
        found = self.case("R04", "empty")
        self.assertEqual((found["missing_data"], self.codes(found)), (["no_passive_web_check"], {"r04.unfinished"}))  # fmt: skip

    def test_r04_an_old_check_asks_for_a_new_one_inside_the_scope(self):
        found = self.case("R04", "stale")
        self.assertEqual((found["missing_data"], found["recommendations"]), (["web_checks_outdated"], ["request_passive_check_in_scope"]))  # fmt: skip

    def test_r10_failed_replays_low_coverage_and_regressions(self):
        found = self.case("R10", "bad")
        self.assertEqual(found["summary"]["params"], {"scenarios": 5, "failed": 1, "low": 1, "regressed": 1})  # fmt: skip
        self.assertEqual(self.codes(found), {"r10.replays", "r10.failed", "r10.labs", "r10.low", "r10.regressed", "r10.no_telemetry", "r10.synthetic_basis"})  # fmt: skip
        by = {f["code"]: f for f in found["facts"]}
        self.assertEqual(by["r10.labs"]["params"], {"n": 3, "percent": 70.0})
        self.assertEqual(by["r10.no_telemetry"]["params"]["n"], 2)
        self.assertIn("telemetry_missing_in_replay", found["missing_data"])
        self.assertEqual(self.case("R10", "low")["severity"], "medium")

    def test_r10_a_pass_on_synthetic_records_is_never_called_proof_on_a_sensor(self):
        for name in ("ordinary", "bad", "stale", "low"):
            found = self.case("R10", name)
            self.assertIn("not_proven_on_live_sensor", found["missing_data"], name)
            self.assertIn("r10.synthetic_basis", self.codes(found), name)
        self.assertIn("replays_outdated", self.case("R10", "stale")["missing_data"])

    def test_r12_what_is_still_owed_after_an_assessment(self):
        found = self.case("R12", "bad")
        self.assertEqual(found["summary"]["params"], {"confirmed": 4, "unresolved": 3, "retest": 1, "drafts": 1})  # fmt: skip
        self.assertEqual(self.codes(found), {"r12.engagements", "r12.confirmed", "r12.untracked", "r12.unresolved", "r12.overdue", "r12.retest", "r12.drafts", "r12.report_owed"})  # fmt: skip
        self.assertEqual(found["recommendations"], ["promote_confirmed_findings", "retest_fixed_findings", "triage_draft_findings"])  # fmt: skip
        for line in found["facts"][2:]:
            self.assertEqual(line["tag"], "open", line["code"])
            self.assertTrue(all(r["kind"] == "pentest_engagement" for r in line["refs"]))  # fmt: skip

    def test_r12_severity_follows_what_is_unresolved_not_what_was_ever_found(self):
        e = engagement()
        fixed = self.judged("R12", {"engagements": [e], "findings": [finding(e, severity="critical", register="fixed")]})  # fmt: skip
        self.assertEqual((fixed["severity"], fixed["recommendations"]), ("information", ["retest_fixed_findings"]))  # fmt: skip
        low = self.judged("R12", {"engagements": [e], "findings": [finding(e, severity="info")]})  # fmt: skip
        self.assertEqual(low["severity"], "information")

    def test_r12_never_claims_a_join_with_detections_that_is_stored_nowhere(self):
        for name in ("ordinary", "empty", "bad", "stale"):
            self.assertIn("detections_not_linked_to_findings", self.case("R12", name)["missing_data"])  # fmt: skip


class Words(Ops):
    def emitted(self) -> set[str]:
        found = set()
        for key, table in cases().items():
            for data in table.values():
                got = ops.HANDLERS[key][1](data, START, END)
                found |= {line["code"] for line in (got["summary"], *got["facts"], *got["hypotheses"])}  # fmt: skip
                found |= {*got["missing_data"], *got["recommendations"]}
        return found

    def test_every_code_an_agent_can_give_has_words_and_every_word_is_reached(self):
        # Both ways: no sentence is missing, and no sentence is left that nothing says.
        self.assertEqual(self.emitted(), set(words.W))
        quoted = set(re.findall(r'"([a-z0-9_]+(?:\.[a-z0-9_]+)?)"', inspect.getsource(ops)))  # fmt: skip
        self.assertLessEqual(set(words.W), quoted)

    def test_three_languages_with_the_same_placeholders(self):
        for code, texts in words.W.items():
            self.assertEqual(len(texts), 3, code)
            self.assertTrue(all(t.strip() for t in texts), code)
            names = [{name for _, name, _, _ in string.Formatter().parse(t) if name} for t in texts]  # fmt: skip
            self.assertEqual(names[0], names[1], code)
            self.assertEqual(names[0], names[2], code)

    def test_every_placeholder_is_filled_in_every_language(self):
        for key, table in cases().items():
            for name, data in table.items():
                got = ops.HANDLERS[key][1](data, START, END)
                for line in (got["summary"], *got["facts"], *got["hypotheses"]):
                    wanted = {n for _, n, _, _ in string.Formatter().parse(words.W[line["code"]][2]) if n}  # fmt: skip
                    self.assertEqual(wanted, set(line["params"]), (key, name, line["code"]))  # fmt: skip
                    for index in range(3):
                        text = words.W[line["code"]][index].format(**line["params"])
                        self.assertNotIn("{", text, (key, name, line["code"], index))

    def test_no_word_takes_the_place_of_an_existing_one(self):
        for code, texts in words.W.items():
            self.assertIn(BEFORE.get(code, texts), (texts,), code)
            self.assertIn(grc_words.GRC.get(code, texts), (texts,), code)

    def test_every_page_of_a_reference_exists(self):
        app = Path(__file__).resolve().parents[2] / "web" / "app" / "[locale]" / "(app)"
        self.assertTrue(app.is_dir(), app)
        for kind, path in words.PAGES.items():
            self.assertIn(PAGES_BEFORE.get(kind, path), (path,), kind)
            self.assertIn(grc_words.PAGES.get(kind, path), (path,), kind)
            parts = [p if p != "{id}" else "[id]" for p in path.strip("/").split("/")]
            self.assertTrue((app.joinpath(*parts) / "page.tsx").is_file(), path)

    def test_every_reference_kind_is_one_a_reader_can_follow_or_a_plain_label(self):
        known = {*PAGES_BEFORE, *grc_words.PAGES, *words.PAGES, "asset", "forecast"}
        for key, table in cases().items():
            for data in table.values():
                got = ops.HANDLERS[key][1](data, START, END)
                for line in (*got["facts"], *got["hypotheses"]):
                    self.assertLessEqual({r["kind"] for r in line["refs"]}, known, key)


class Row(dict):
    """A row of the fake connection: any column asked for is there and is 0."""

    def __missing__(self, key):
        return 0


class Fake:
    """Answers every question with one empty row and remembers what was asked."""

    def __init__(self):
        self.asked: list[tuple[str, tuple]] = []

    def execute(self, sql, args=()):
        self.asked.append((sql, args))
        return self

    def fetchall(self):
        return [Row()]

    def fetchone(self):
        return Row()


class Reads(unittest.TestCase):
    def test_every_read_only_asks_about_one_organization(self):
        org = uuid4()
        for key in KEYS:
            fake = Fake()
            found = ops.HANDLERS[key][0](fake, org, START, END)
            self.assertIsInstance(found, dict, key)
            self.assertTrue(fake.asked, key)
            for sql, args in fake.asked:
                self.assertTrue(sql.lstrip().startswith("SELECT"), key)
                self.assertIsNone(WRITES.search(sql), key)
                self.assertNotIn(";", sql, key)
                # A list is cut; only a count over a handful of groups goes without a limit.
                self.assertTrue("LIMIT" in sql or "count(*)" in sql, key)
                self.assertEqual(sql.count("%s"), len(args), key)
                self.assertNotIn("%(", sql, key)
                # The organization is handed over, never written into the text, and every table is held to it.
                self.assertIn(org, args, key)
                self.assertNotIn(str(org), sql, key)
                self.assertGreaterEqual(sql.count("org_id = %s"), 1, key)
                self.assertEqual(args.count(org), sql.count("org_id = %s"), key)

    def test_the_questions_about_a_period_are_bounded_by_it(self):
        fake = Fake()
        ops.read_s09(fake, uuid4(), START, END)
        self.assertEqual(fake.asked[0][1][1:], (START, END))
        fake = Fake()
        ops.read_r04(fake, uuid4(), START, END)
        self.assertEqual(fake.asked[-1][1][1:], (START, END))

    def test_the_module_writes_nothing_and_reaches_nothing(self):
        text = inspect.getsource(ops)
        self.assertIsNone(WRITES.search(text))
        for name in ("requests", "httpx", "socket", "urllib", "subprocess", "open("):
            self.assertNotIn(name, text, name)
        self.assertEqual({line.strip() for line in text.splitlines() if line.startswith(("import ", "from "))},
                         {"from __future__ import annotations", "from collections import Counter", "from datetime import timedelta", "from . import agent_handlers as base  # noqa: E402"})  # fmt: skip

    def test_the_agents_exist_in_the_catalogue_and_take_nobody_s_place(self):
        for key, pair in ops.HANDLERS.items():
            self.assertIn(key, AGENTS)
            self.assertIn(agent_handlers.HANDLERS.get(key, pair), (pair,), key)
            self.assertEqual(len(pair), 2, key)


if __name__ == "__main__":
    unittest.main()
