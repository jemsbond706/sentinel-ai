"""What agents C01-C12 conclude from given records: the ordinary case, the empty one and the bad one.

Fixtures, not a live system. The agents never judge a control themselves, so what is proved here is that they repeat
the engine's verdicts without softening them: nothing unknown, stale or manual is counted as passed, an accepted risk
is still a deviation, and "nothing assigned" or "nothing proven" is never a calm answer.
"""

import inspect
import re
import unittest
from datetime import timedelta
from uuid import uuid4

# agent_handlers first: it takes grc_agents in at its own end, and the other way round the import is a circle.
from sentinel_api import agent_handlers, grc_agents, grc_policy
from sentinel_api.agent_words import LANGS, W, say

try:  # `discover -s tests` puts this directory on the path; `-m unittest tests.test_grc_agents` does not.
    from test_agent_handlers import END, Case
except ImportError:  # pragma: no cover
    from tests.test_agent_handlers import END, Case

MIN, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
KEYS = ("C01", "C02", "C03", "C04", "C05", "C06", "C07", "C08", "C09", "C10", "C11", "C12")  # fmt: skip
AREAS = ("C04", "C05", "C06", "C07", "C08", "C09", "C10")
UNDECIDED = ("PARTIAL", "UNKNOWN", "STALE", "NOT_ASSESSED", "ERROR", "MANUAL_REVIEW_REQUIRED")  # fmt: skip


def unit(**changes) -> dict:
    return {"id": uuid4(), "code": "SOC-A", "kind": "soc", "state": "active", "mode": "local", "link": "CONNECTED", "gaps": [], "mapped": True, "newest": END - 10 * MIN, "demo": False, **changes}  # fmt: skip


def profile(**changes) -> dict:
    return {"id": uuid4(), "key": "baseline", "version": 1, "state": "active", "demo": False, "assigned": 2, "domains": list(range(1, 27)), "intact": True, "sealed": True, **changes}  # fmt: skip


def row(verdict="PASS", domain=1, **changes) -> dict:
    return {"assignment_id": uuid4(), "unit": "SOC-A", "id": f"D{domain:02}-01", "domain": domain, "check": "asset_assignment", "method": "AUTOMATED", "severity": "medium",
            "verdict": verdict, "checked_at": END - 20 * MIN, "demo": False, **changes}  # fmt: skip


def rows(*verdicts, **changes) -> list[dict]:
    return [row(v, **changes) for v in verdicts]


def assessed(found: list[dict], last_run=END - 20 * MIN, **more) -> dict:
    return {"rows": found, "last_run": last_run, **more}


def finding(**changes) -> dict:
    return {"id": uuid4(), "seq": 3, "unit": "SOC-A", "control": "AST-01", "kind": "deviation", "state": "OPEN", "severity": "medium", "owner": "N. Karimov", "due_at": END + 20 * DAY,
            "disposition": "NONE", "lapsed": False, "overdue": False, "recurrence": 0, "expires": [], **changes}  # fmt: skip


NOBODY = {"attestations": 0, "applicability": 0, "exceptions": 0, "profiles": 0}


class Grc(Case):
    def empty(self, found: dict, missing: list[str]) -> None:
        self.assertEqual((found["status"], found["missing_data"]), ("evidence_insufficient", missing))  # fmt: skip
        self.assertLessEqual(found["confidence"], 0.5)
        self.assertEqual(found["facts"], [])

    def fact(self, found: dict, code: str) -> dict:
        return next(line for line in found["facts"] if line["code"] == code)

    def text(self, found: dict) -> str:
        return " ".join(say(line["code"], "en", line["params"]) for line in (found["summary"], *found["facts"]))  # fmt: skip


class Scope(Grc):
    def test_c01_nothing_registered_is_not_a_clean_scope(self):
        for units in ([], [unit(state="offboarded", link="OFFBOARDED")]):
            found = self.judged("C01", {"units": units})
            self.empty(found, ["no_unit_registered"])
            self.assertEqual(found["summary"]["code"], "c01.none")
            self.assertEqual(found["recommendations"], ["register_units"])

    def test_c01_units_that_report_are_counted_as_they_are(self):
        units = [unit(), unit(code="SOC-B", mode="federated", mapped=False), unit(code="OLD", state="offboarded", link="OFFBOARDED"), unit(code="ZONE-1", state="suspended")]  # fmt: skip
        found = self.judged("C01", {"units": units})
        self.assertEqual((found["status"], found["severity"]), ("ok", "information"))
        self.assertEqual(found["summary"]["params"], {"n": 3, "connected": 2, "stale": 0, "never": 0})  # fmt: skip
        self.assertEqual(self.codes(found), {"c01.states"})
        self.assertEqual(found["facts"][0]["params"], {"active": 2, "onboarding": 0, "suspended": 1, "offboarded": 1})  # fmt: skip
        self.assertEqual(found["missing_data"], [])
        self.assertFalse(found["freshness"]["stale"])
        self.assertFalse(found["demo"])

    def test_c01_a_stale_or_never_reporting_unit_is_never_fine(self):
        silent, never = unit(code="SOC-B", link="STALE", newest=END - 3 * DAY), unit(code="SOC-C", link="NOT_CONNECTED", newest=None)  # fmt: skip
        found = self.judged("C01", {"units": [unit(), silent, never]})
        self.assertEqual(found["severity"], "high")
        self.assertEqual(found["summary"]["params"], {"n": 3, "connected": 1, "stale": 1, "never": 1})  # fmt: skip
        self.assertEqual(self.fact(found, "c01.stale")["refs"], [{"kind": "grc_unit", "id": str(silent["id"]), "label": "SOC-B"}])  # fmt: skip
        self.assertEqual(self.fact(found, "c01.never")["refs"], [{"kind": "grc_unit", "id": str(never["id"]), "label": "SOC-C"}])  # fmt: skip
        self.assertEqual({self.fact(found, c).get("tag") for c in ("c01.stale", "c01.never")}, {"blind"})  # fmt: skip
        self.assertEqual(found["missing_data"], ["units_silent"])
        # Each of them alone is enough, and neither is ever among the units that report.
        for bad, level in ((silent, "high"), (never, "medium")):
            found = self.judged("C01", {"units": [unit(), bad]})
            self.assertEqual((found["severity"], found["summary"]["params"]["connected"]), (level, 1))  # fmt: skip
            self.assertEqual(found["missing_data"], ["units_silent"])
            found = self.judged("C01", {"units": [bad]})
            self.assertEqual((found["severity"], found["summary"]["params"]["connected"]), (level, 0))  # fmt: skip
            self.assertNotEqual((found["status"], found["missing_data"]), ("ok", []))

    def test_c01_when_no_unit_reports_the_picture_is_old(self):
        found = self.judged("C01", {"units": [unit(link="STALE", newest=END - 3 * DAY)]})  # fmt: skip
        self.assertTrue(found["freshness"]["stale"])
        found = self.judged("C01", {"units": [unit(link="NOT_CONNECTED", newest=None)]})
        self.assertTrue(found["freshness"]["stale"])
        # Not one working unit reports: that is not knowing, whatever the last picture said.
        self.assertEqual(
            (found["status"], found["missing_data"]),
            ("evidence_insufficient", ["units_silent"]),
        )
        mixed = self.judged(
            "C01",
            {"units": [unit(), unit(code="SOC-B", link="STALE", newest=END - 3 * DAY)]},
        )
        self.assertEqual(
            (mixed["status"], mixed["severity"], mixed["missing_data"]),
            ("ok", "high", ["units_silent"]),
        )

    def test_c01_registered_but_nothing_working_is_not_an_answer(self):
        for units in ([unit(state="onboarding", link="NOT_CONNECTED", newest=None)], [unit(state="suspended")]):  # fmt: skip
            found = self.judged("C01", {"units": units})
            self.assertEqual(found["status"], "evidence_insufficient")
            self.assertEqual(found["summary"]["params"]["connected"], 0)

    def test_c01_unmapped_local_units_and_unfinished_onboarding_are_open(self):
        loose = unit(code="SOC-B", mapped=False)
        joining = unit(code="SOC-C", state="onboarding", link="NOT_CONNECTED", newest=None, gaps=["owner_missing"])  # fmt: skip
        found = self.judged("C01", {"units": [unit(), loose, joining]})
        self.assertEqual(found["severity"], "medium")
        self.assertEqual((self.fact(found, "c01.unmapped")["tag"], self.fact(found, "c01.unmapped")["refs"][0]["label"]), ("blind", "SOC-B"))  # fmt: skip
        self.assertEqual((self.fact(found, "c01.gaps")["tag"], self.fact(found, "c01.gaps")["refs"][0]["label"]), ("open", "SOC-C"))  # fmt: skip
        self.assertEqual(found["missing_data"], ["unit_scope_not_mapped"])
        self.assertEqual(found["recommendations"], ["finish_onboarding"])
        # A unit that is only being attached is not yet one that "never reported".
        self.assertNotIn("c01.never", self.codes(found))

    def test_c01_a_demo_unit_is_flagged(self):
        found = self.judged("C01", {"units": [unit(), unit(code="DEMO-1", demo=True)]})
        self.assertEqual(self.fact(found, "c01.demo")["params"], {"n": 1})
        self.assertFalse(found["demo"])
        found = self.judged("C01", {"units": [unit(code="DEMO-1", demo=True)]})
        self.assertIn("c01.demo", self.codes(found))
        self.assertTrue(found["demo"])

    def test_c02_no_profile_means_nothing_is_defined(self):
        for profiles in ([], [profile(state="retired")]):
            found = self.judged("C02", {"profiles": profiles, "units_without": 0})
            self.empty(found, ["no_profile_in_force"])
            self.assertEqual(found["recommendations"], ["draft_profile"])

    def test_c02_a_sealed_assigned_profile_over_every_domain(self):
        found = self.judged("C02", {"profiles": [profile(), profile(state="retired", version=0)], "units_without": 0})  # fmt: skip
        self.assertEqual((found["status"], found["severity"], found["missing_data"]), ("ok", "information", []))  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"active": 1, "waiting": 0, "n": 1})  # fmt: skip
        self.assertEqual(self.codes(found), {"c02.domains"})
        self.assertEqual(found["facts"][0]["params"], {"covered": 26, "total": 26})

    def test_c02_only_assigned_profiles_in_force_cover_a_domain(self):
        profiles = [profile(domains=[1, 2, 3]), profile(key="extra", domains=[3, 4], assigned=0), profile(key="next", state="draft", domains=[5], sealed=False, intact=None)]  # fmt: skip
        found = self.judged("C02", {"profiles": profiles, "units_without": 2})
        self.assertEqual(self.fact(found, "c02.domains")["params"], {"covered": 3, "total": 26})  # fmt: skip
        self.assertEqual(found["missing_data"], ["domains_not_covered"])
        self.assertEqual(found["severity"], "medium")
        self.assertEqual({c: self.fact(found, c)["params"]["n"] for c in ("c02.waiting", "c02.unassigned", "c02.units_without")}, {"c02.waiting": 1, "c02.unassigned": 1, "c02.units_without": 2})  # fmt: skip
        self.assertEqual(self.fact(found, "c02.unassigned")["refs"][0]["label"], "extra v1")  # fmt: skip

    def test_c02_a_broken_seal_is_critical_and_an_unchecked_one_is_said(self):
        broken, unchecked = profile(intact=False), profile(key="other", intact=None)
        found = self.judged("C02", {"profiles": [broken, unchecked], "units_without": 0})  # fmt: skip
        self.assertEqual((found["severity"], found["recommendations"]), ("critical", ["restore_profile"]))  # fmt: skip
        self.assertEqual(self.fact(found, "c02.seal_broken")["refs"], [{"kind": "grc_profile", "id": str(broken["id"]), "label": "baseline v1"}])  # fmt: skip
        self.assertEqual(self.fact(found, "c02.seal_unchecked")["tag"], "blind")
        self.assertEqual(self.fact(found, "c02.seal_unchecked")["refs"][0]["id"], str(unchecked["id"]))  # fmt: skip

    def test_c02_drafts_alone_are_not_a_catalogue_in_force(self):
        drafts = [profile(state="draft", sealed=False, intact=None, assigned=0), profile(state="approved", key="b", assigned=0)]  # fmt: skip
        found = self.judged("C02", {"profiles": drafts, "units_without": 3})
        self.assertEqual(found["status"], "evidence_insufficient")
        self.assertIn("no_profile_in_force", found["missing_data"])
        self.assertEqual(found["summary"]["params"]["active"], 0)
        self.assertEqual(self.fact(found, "c02.domains")["params"]["covered"], 0)
        self.assertNotEqual(found["severity"], "information")

    def test_c02_a_demo_profile_is_flagged(self):
        found = self.judged("C02", {"profiles": [profile(demo=True), profile(key="real")], "units_without": 0})  # fmt: skip
        self.assertEqual(self.fact(found, "c02.demo")["params"], {"n": 1})
        self.assertFalse(found["demo"])
        found = self.judged("C02", {"profiles": [profile(demo=True)], "units_without": 0})  # fmt: skip
        self.assertIn("c02.demo", self.codes(found))
        self.assertTrue(found["demo"])


class Assessment(Grc):
    def test_c03_nothing_assigned(self):
        found = self.judged("C03", assessed([], None))
        self.empty(found, ["no_control_assigned"])
        self.assertEqual(found["recommendations"], ["assign_profile"])

    def test_c03_numbers_follow_a_f_u(self):
        failed = row("FAIL", severity="high")
        data = assessed([*rows("PASS", "PASS", "PASS"), failed, row("UNKNOWN"), row("NOT_APPLICABLE")])  # fmt: skip
        found = self.judged("C03", data)
        self.assertEqual((found["status"], found["severity"], found["confidence"]), ("ok", "high", 0.9))  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"a": 5, "f": 4, "passed": 3, "failed": 1, "u": 1, "coverage": "80.0%"})  # fmt: skip
        self.assertEqual(self.fact(found, "c03.counts")["params"], {"partial": 0, "unknown": 1, "stale": 0, "never": 0, "error": 0, "manual": 0, "na": 1})  # fmt: skip
        self.assertEqual(self.fact(found, "c03.failed")["refs"], [{"kind": "grc_control", "id": f"{failed['assignment_id']}/D01-01", "label": "SOC-A · D01-01"}])  # fmt: skip
        self.assertEqual((self.fact(found, "c03.failed")["tag"], self.fact(found, "c03.unknown")["tag"]), ("open", "blind"))  # fmt: skip
        self.assertEqual(found["missing_data"], ["controls_unknown"])
        self.assertFalse(found["freshness"]["stale"])
        self.assertEqual(found["summary"]["params"], {**{k: v for k, v in found["summary"]["params"].items()}, "coverage": f"{grc_policy.ratio(4, 5)}%"})  # fmt: skip

    def test_c03_everything_passed_is_said_only_when_everything_was_decided(self):
        found = self.judged("C03", assessed(rows("PASS", "PASS", "NOT_APPLICABLE")))
        self.assertEqual((found["severity"], found["missing_data"]), ("information", []))  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"a": 2, "f": 2, "passed": 2, "failed": 0, "u": 0, "coverage": "100.0%"})  # fmt: skip
        self.assertEqual(self.codes(found), {"c03.counts", "c03.last_run"})

    def test_c03_unknown_stale_and_manual_are_never_counted_as_passed(self):
        found = self.judged("C03", assessed(rows("PASS", *UNDECIDED)))
        self.assertEqual(found["summary"]["params"], {"a": 7, "f": 1, "passed": 1, "failed": 0, "u": 6, "coverage": "14.3%"})  # fmt: skip
        self.assertEqual(found["severity"], "medium")
        self.assertEqual(self.fact(found, "c03.unknown")["params"], {"n": 4})
        self.assertEqual(self.fact(found, "c03.manual")["params"], {"n": 1})
        self.assertEqual(self.fact(found, "c03.counts")["params"], {"partial": 1, "unknown": 1, "stale": 1, "never": 1, "error": 1, "manual": 1, "na": 0})  # fmt: skip

    def test_c03_nothing_applicable_is_n_a_and_never_a_hundred_percent(self):
        self.assertEqual(grc_agents.share(None), "N/A")
        for verdicts in (("NOT_APPLICABLE", "NOT_APPLICABLE"), UNDECIDED, ("PARTIAL",), ("MANUAL_REVIEW_REQUIRED",), ("NOT_ASSESSED",)):  # fmt: skip
            found = self.judged("C03", assessed(rows(*verdicts)))
            self.assertEqual((found["status"], found["summary"]["code"]), ("evidence_insufficient", "c03.nothing_proven"), verdicts)  # fmt: skip
            self.assertEqual(found["summary"]["params"], {"a": sum(v != "NOT_APPLICABLE" for v in verdicts)})  # fmt: skip
            self.assertNotIn("100", self.text(found))
            self.assertNotEqual(found["severity"], "critical")

    def test_c03_never_run_and_run_long_ago(self):
        found = self.judged("C03", assessed(rows("NOT_ASSESSED", "NOT_ASSESSED"), None))
        self.assertEqual(found["status"], "evidence_insufficient")
        self.assertEqual(found["missing_data"], ["never_assessed", "controls_unknown"])
        self.assertEqual(found["recommendations"], ["run_assessment"])
        self.assertEqual(self.fact(found, "c03.no_run")["tag"], "blind")
        self.assertTrue(found["freshness"]["stale"])
        found = self.judged("C03", assessed(rows("PASS"), END - 4 * HOUR))
        self.assertTrue(found["freshness"]["stale"])
        self.assertEqual(self.fact(found, "c03.last_run")["params"], {"at": (END - 4 * HOUR).isoformat()})  # fmt: skip

    def test_c03_the_worst_failed_control_sets_the_severity_and_demo_is_all_or_nothing(
        self,
    ):
        data = assessed([row("FAIL", severity="low"), row("FAIL", severity="critical", demo=True), row("PASS", severity="critical")])  # fmt: skip
        found = self.judged("C03", data)
        self.assertEqual((found["severity"], found["demo"]), ("critical", False))
        self.assertEqual(self.judged("C03", assessed([row("FAIL", severity="low")]))["severity"], "low")  # fmt: skip
        self.assertTrue(self.judged("C03", assessed(rows("PASS", demo=True)))["demo"])
        many = self.judged("C03", assessed(rows(*["FAIL"] * 9)))
        self.assertEqual((self.fact(many, "c03.failed")["params"], len(self.fact(many, "c03.failed")["refs"])), ({"n": 9}, 6))  # fmt: skip


class Areas(Grc):
    def domain(self, key: str) -> int:
        return min(grc_agents.AREAS[key])

    def elsewhere(self, key: str) -> int:
        return min(set(range(1, 27)) - grc_agents.AREAS[key])

    def nothing(self, key: str) -> None:
        # Controls of other areas, even failed ones, are not this agent's to speak of.
        for found in ([], rows("FAIL", "PASS", domain=self.elsewhere(key))):
            answer = self.judged(key, assessed(found, drift=[]))
            self.empty(answer, ["no_control_assigned"])
            self.assertEqual(answer["summary"]["code"], f"{key.lower()}.none")

    def ordinary(self, key: str) -> None:
        domain = self.domain(key)
        attested = row("PASS", domain, method="MANUAL")
        found = [*rows("PASS", "PASS", "NOT_APPLICABLE", domain=domain), attested, *rows("FAIL", "UNKNOWN", domain=self.elsewhere(key))]  # fmt: skip
        answer = self.judged(key, assessed(found, drift=[]))
        self.assertEqual((answer["status"], answer["severity"], answer["missing_data"]), ("ok", "information", []))  # fmt: skip
        self.assertEqual(answer["summary"], {"code": f"{key.lower()}.summary", "params": {"n": 4, "passed": 3, "failed": 0, "undecided": 0}, "refs": []})  # fmt: skip
        # What stands on a person's word is said apart from what was measured.
        self.assertEqual(self.codes(answer), {"grc.area.attested"})
        self.assertEqual(answer["facts"][0]["refs"][0]["id"], f"{attested['assignment_id']}/{attested['id']}")  # fmt: skip
        self.assertFalse(answer["freshness"]["stale"])

    def bad(self, key: str) -> None:
        domain = self.domain(key)
        failed = row("FAIL", domain, severity="critical")
        found = [failed, row("FAIL", domain, severity="low"), row("PASS", domain), *rows(*UNDECIDED, domain=domain), row("PASS", self.elsewhere(key))]  # fmt: skip
        answer = self.judged(key, assessed(found, drift=[]))
        self.assertEqual((answer["status"], answer["severity"]), ("ok", "critical"))
        self.assertEqual(answer["summary"]["params"], {"n": 9, "passed": 1, "failed": 2, "undecided": 6})  # fmt: skip
        self.assertEqual({c: (self.fact(answer, c)["params"]["n"], self.fact(answer, c)["tag"]) for c in self.codes(answer)},
                         {"grc.area.failed": (2, "open"), "grc.area.partial": (1, "open"), "grc.area.unknown": (4, "blind"), "grc.area.manual": (1, "open")})  # fmt: skip
        self.assertEqual(self.fact(answer, "grc.area.failed")["refs"][0]["id"], f"{failed['assignment_id']}/{failed['id']}")  # fmt: skip
        self.assertEqual(answer["missing_data"], ["controls_unknown", "manual_review_owed"])  # fmt: skip

    def unproven(self, key: str) -> None:
        domain = self.domain(key)
        for verdicts in (UNDECIDED, ("STALE",), ("PARTIAL", "PARTIAL"), ("MANUAL_REVIEW_REQUIRED",), ("NOT_APPLICABLE",)):  # fmt: skip
            answer = self.judged(key, assessed(rows(*verdicts, domain=domain), drift=[]))  # fmt: skip
            self.assertEqual((answer["status"], answer["summary"]), ("evidence_insufficient", {"code": f"{key.lower()}.nothing_proven", "params": {"n": len(verdicts)}, "refs": []}), verdicts)  # fmt: skip
        old = self.judged(key, assessed(rows("PASS", domain=domain, checked_at=END - 2 * DAY), drift=[]))  # fmt: skip
        self.assertTrue(old["freshness"]["stale"])

    def whole(self, key: str) -> None:
        self.nothing(key)
        self.ordinary(key)
        self.bad(key)
        self.unproven(key)

    def test_c04_configuration_controls(self):
        self.whole("C04")

    def test_c04_drift_is_a_control_that_passed_and_fails_now(self):
        domain = self.domain("C04")
        turned, steady, mended = row("FAIL", domain), row("FAIL", domain), row("PASS", domain)  # fmt: skip
        name = lambda r: f"{r['assignment_id']}/{r['id']}"  # noqa: E731
        found = self.judged("C04", assessed([turned, steady, mended], drift=[name(turned), name(mended), "gone/X-1"]))  # fmt: skip
        self.assertEqual(self.fact(found, "c04.drift")["params"], {"n": 1})
        self.assertEqual([r["id"] for r in self.fact(found, "c04.drift")["refs"]], [name(turned)])  # fmt: skip
        self.assertEqual(self.fact(found, "c04.drift")["tag"], "open")
        self.assertNotIn("c04.drift", self.codes(self.judged("C04", assessed([steady, mended], drift=[]))))  # fmt: skip
        # Only C04 speaks of drift.
        other = row("FAIL", self.domain("C05"))
        self.assertNotIn("c04.drift", self.codes(self.judged("C05", assessed([other], drift=[name(other)]))))  # fmt: skip

    def test_c05_identity_controls(self):
        self.whole("C05")

    def test_c06_data_and_key_controls(self):
        self.whole("C06")

    def test_c07_soc_and_detection_controls(self):
        self.whole("C07")

    def test_c08_asset_and_vulnerability_controls(self):
        self.whole("C08")

    def test_c09_resilience_controls(self):
        self.whole("C09")

    def test_c10_supplier_controls(self):
        self.whole("C10")

    def test_areas_share_no_domain_and_leave_out_only_the_three_named(self):
        self.assertEqual(tuple(grc_agents.AREAS), AREAS)
        every = [d for domains in grc_agents.AREAS.values() for d in domains]
        self.assertEqual(len(every), len(set(every)))
        self.assertEqual(set(range(1, grc_policy.DOMAINS + 1)) - set(every), {22, 23, 26})  # fmt: skip


class Treatment(Grc):
    def test_c11_never_assessed_is_not_nothing_to_correct(self):
        found = self.judged("C11", {"findings": [], "assessed": False})
        self.empty(found, ["never_assessed"])
        self.assertEqual(found["recommendations"], ["run_assessment"])

    def test_c11_nothing_open_after_an_assessment(self):
        found = self.judged("C11", {"findings": [], "assessed": True})
        self.assertEqual((found["status"], found["severity"], found["summary"]), ("ok", "information", {"code": "c11.clean", "params": {"closed": 0}, "refs": []}))  # fmt: skip
        closed = [finding(state="CLOSED_VERIFIED", disposition="CLOSED_VERIFIED", overdue=False) for _ in range(3)]  # fmt: skip
        found = self.judged("C11", {"findings": closed, "assessed": True})
        self.assertEqual(found["summary"]["params"], {"closed": 3})
        self.assertEqual(self.codes(found), {"c11.closed"})

    def test_c11_open_actions_in_order(self):
        found = self.judged("C11", {"findings": [finding(severity="low"), finding(kind="evidence", state="IN_PROGRESS"), finding(state="CLOSED_VERIFIED")], "assessed": True})  # fmt: skip
        self.assertEqual((found["status"], found["severity"]), ("ok", "low"))
        self.assertEqual(found["summary"]["params"], {"open": 2, "overdue": 0, "accepted": 0})  # fmt: skip
        self.assertEqual(self.fact(found, "c11.kinds")["params"], {"deviations": 1, "evidence": 1})  # fmt: skip
        self.assertEqual(self.codes(found), {"c11.kinds", "c11.closed"})
        only = self.judged("C11", {"findings": [finding(kind="evidence", severity="critical")], "assessed": True})  # fmt: skip
        self.assertEqual(only["severity"], "medium")

    def test_c11_overdue_unowned_lapsed_and_recurring_actions_are_named(self):
        late, loose = finding(seq=7, overdue=True, due_at=END - DAY), finding(seq=8, owner="")  # fmt: skip
        lapsed, again = finding(seq=9, lapsed=True), finding(seq=10, recurrence=2)
        found = self.judged("C11", {"findings": [late, loose, lapsed, again], "assessed": True})  # fmt: skip
        self.assertEqual((found["severity"], found["recommendations"]), ("high", ["assign_owners"]))  # fmt: skip
        self.assertEqual(found["summary"]["params"], {"open": 4, "overdue": 1, "accepted": 0})  # fmt: skip
        self.assertEqual(self.fact(found, "c11.overdue")["refs"], [{"kind": "grc_finding", "id": str(late["id"]), "label": "#7 SOC-A · AST-01"}])  # fmt: skip
        for code, which in (("c11.no_owner", loose), ("c11.lapsed", lapsed), ("c11.recurring", again)):  # fmt: skip
            self.assertEqual((self.fact(found, code)["params"], self.fact(found, code)["refs"][0]["id"]), ({"n": 1}, str(which["id"])), code)  # fmt: skip
        for code in ("c11.overdue", "c11.no_owner", "c11.lapsed"):
            self.assertEqual(self.fact(found, code)["tag"], "open")
        for one in (late, lapsed):
            self.assertEqual(self.judged("C11", {"findings": [{**one, "severity": "low"}], "assessed": True})["severity"], "high")  # fmt: skip

    def test_c11_an_accepted_exception_never_reduces_the_deviations(self):
        plain = [finding(severity="critical"), finding(severity="low")]
        accepted = [finding(severity="critical", disposition="ACCEPTED_UNTIL", expires=[END + 100 * DAY]), finding(severity="low", disposition="COMPENSATING_CONTROL", expires=[END + 5 * DAY])]  # fmt: skip
        before = self.judged("C11", {"findings": plain, "assessed": True})
        after = self.judged("C11", {"findings": accepted, "assessed": True})
        for found in (before, after):
            self.assertEqual(self.fact(found, "c11.kinds")["params"], {"deviations": 2, "evidence": 0})  # fmt: skip
            self.assertEqual((found["severity"], found["summary"]["params"]["open"]), ("critical", 2))  # fmt: skip
        self.assertEqual(after["summary"]["params"], {"open": 2, "overdue": 0, "accepted": 2})  # fmt: skip
        self.assertEqual(self.fact(after, "c11.accepted")["params"], {"n": 2})
        self.assertIn("still counts as failed", say("c11.accepted", "en", {"n": 2}))
        # Only the one that ends within two weeks is about to run out.
        self.assertEqual([r["id"] for r in self.fact(after, "c11.expiring")["refs"]], [str(accepted[1]["id"])])  # fmt: skip
        self.assertNotIn("c11.accepted", self.codes(before))


class Audit(Grc):
    def data(self, found: list[dict], last_run=END - 20 * MIN, **waiting) -> dict:
        return assessed(found, last_run, waiting={**NOBODY, **waiting})

    def test_c12_nothing_assigned_is_nothing_to_conclude_from(self):
        found = self.judged("C12", self.data([], None))
        self.empty(found, ["no_control_assigned"])
        self.assertEqual(found["summary"]["code"], "c12.none")

    def test_c12_the_conclusion_is_worded_by_a_f_u(self):
        outside = row("UNKNOWN")
        found = [*rows("PASS", "PASS", "PASS"), row("PASS", method="MANUAL"), row("FAIL", severity="low"), outside, row("NOT_APPLICABLE")]  # fmt: skip
        answer = self.judged("C12", self.data(found))
        self.assertEqual((answer["status"], answer["severity"], answer["confidence"]), ("ok", "high", 0.9))  # fmt: skip
        self.assertEqual(answer["summary"]["params"], {"f": 5, "a": 6, "failed": 1, "u": 1})  # fmt: skip
        self.assertEqual(self.fact(answer, "c12.wording")["params"], {"f": 5, "a": 6, "failed": 1, "u": 1})  # fmt: skip
        self.assertEqual(self.fact(answer, "c12.attested")["params"], {"n": 1, "measured": 3})  # fmt: skip
        self.assertEqual(self.fact(answer, "c12.undecided")["params"], {"n": 1})
        self.assertEqual((self.fact(answer, "c12.undecided")["tag"], self.fact(answer, "c12.undecided")["refs"][0]["id"]), ("blind", f"{outside['assignment_id']}/{outside['id']}"))  # fmt: skip
        self.assertEqual(answer["missing_data"], ["controls_unknown"])
        self.assertNotIn("c12.waiting", self.codes(answer))
        self.assertNotIn("%", self.text(answer))

    def test_c12_always_says_it_is_not_a_certificate(self):
        cases = (rows("PASS", "PASS"), rows("PASS", "FAIL"), rows(*UNDECIDED), rows("NOT_APPLICABLE"), rows("PASS", demo=True))  # fmt: skip
        for found in cases:
            answer = self.judged("C12", self.data(found))
            self.assertIn("c12.not_certificate", self.codes(answer))
            for lang in LANGS:
                self.assertTrue(say("c12.not_certificate", lang).strip())
        clean = self.judged("C12", self.data(rows("PASS", "PASS")))
        self.assertEqual((clean["status"], clean["severity"], clean["missing_data"]), ("ok", "information", []))  # fmt: skip
        self.assertEqual(clean["summary"]["params"], {"f": 2, "a": 2, "failed": 0, "u": 0})  # fmt: skip
        self.assertTrue(self.judged("C12", self.data(rows("PASS", demo=True)))["demo"])

    def test_c12_unknown_stale_and_manual_are_outside_the_conclusion_never_passed(self):
        answer = self.judged("C12", self.data(rows("PASS", *UNDECIDED)))
        self.assertEqual(answer["summary"]["params"], {"f": 1, "a": 7, "failed": 0, "u": 6})  # fmt: skip
        self.assertEqual(self.fact(answer, "c12.attested")["params"], {"n": 0, "measured": 1})  # fmt: skip
        self.assertEqual((self.fact(answer, "c12.undecided")["params"], len(self.fact(answer, "c12.undecided")["refs"])), ({"n": 6}, 6))  # fmt: skip
        self.assertEqual(answer["severity"], "medium")

    def test_c12_nothing_decided_is_not_a_conclusion(self):
        for verdicts in (UNDECIDED, ("NOT_APPLICABLE", "NOT_APPLICABLE"), ("PARTIAL",)):
            answer = self.judged("C12", self.data(rows(*verdicts)))
            self.assertEqual((answer["status"], answer["confidence"]), ("evidence_insufficient", 0.3), verdicts)  # fmt: skip
            self.assertEqual(answer["summary"]["params"]["f"], 0)
            self.assertNotIn("100", self.text(answer))

    def test_c12_an_accepted_exception_never_reduces_the_failed_count(self):
        found = [*rows("PASS", "PASS"), *rows("FAIL", "FAIL", "FAIL")]
        plain = self.judged("C12", self.data(found))
        # Exceptions asked for, and whatever was accepted on the findings, change nothing in what failed.
        waiting = self.judged("C12", self.data(found, exceptions=3, attestations=1, applicability=2))  # fmt: skip
        for answer in (plain, waiting):
            self.assertEqual(answer["summary"]["params"], {"f": 5, "a": 5, "failed": 3, "u": 0})  # fmt: skip
            self.assertEqual(answer["severity"], "high")
        self.assertEqual(self.fact(waiting, "c12.waiting")["params"], {"attestations": 1, "applicability": 2, "exceptions": 3})  # fmt: skip
        self.assertEqual(self.fact(waiting, "c12.waiting")["tag"], "open")
        self.assertNotIn("disposition", inspect.getsource(grc_agents.judge_c12))
        self.assertNotIn("ACCEPTED", inspect.getsource(grc_agents.judge_c12))
        self.assertNotIn("ACCEPTED", inspect.getsource(grc_policy.score))

    def test_c12_work_waiting_for_a_second_person_is_not_a_clean_report(self):
        answer = self.judged("C12", self.data(rows("PASS", "PASS"), attestations=2))
        self.assertEqual((answer["status"], answer["severity"]), ("ok", "medium"))
        # Drafts of profiles are C02's to report.
        self.assertNotIn("c12.waiting", self.codes(self.judged("C12", self.data(rows("PASS"), profiles=4))))  # fmt: skip
        old = self.judged("C12", self.data(rows("PASS"), END - 4 * HOUR))
        self.assertTrue(old["freshness"]["stale"])


class Whole(unittest.TestCase):
    def test_the_twelve_agents_and_what_the_head_is_told(self):
        self.assertEqual(tuple(sorted(grc_agents.HANDLERS)), KEYS)
        self.assertLessEqual(set(grc_agents.BRIEFING), set(KEYS))
        self.assertEqual({key: agent_handlers.HANDLERS[key] for key in KEYS}, grc_agents.HANDLERS)  # fmt: skip
        for read, judge in grc_agents.HANDLERS.values():
            self.assertTrue(callable(read) and callable(judge))

    def test_every_code_these_agents_can_say_has_words_in_three_languages(self):
        text = inspect.getsource(grc_agents)
        codes = set(re.findall(r'L\(\s*"([a-z0-9.]+\.[a-z0-9_]+)"', text))
        for stem in re.findall(r'L\(\s*f"\{code\}\.([a-z_]+)"', text):
            codes |= {f"{key.lower()}.{stem}" for key in AREAS}
        plain = set(
            re.findall(r'(?<![\w\])])\["([a-z_]+)"\]', text)
        )  # every one-word list: missing=[...], advice=[...]
        self.assertGreater(len(codes), 60)
        self.assertGreater(len(plain), 12)
        self.assertEqual(sorted((codes | plain) - set(W)), [])
        for code in codes | plain:
            self.assertEqual(len(W[code]), 3, code)
            self.assertTrue(all(w.strip() for w in W[code]), code)
            names = [set(re.findall(r"\{(\w+)\}", w)) for w in W[code]]
            self.assertTrue(names[0] == names[1] == names[2], code)

    def test_no_agent_writes(self):
        self.assertIsNone(re.search(r"\b(INSERT|UPDATE|DELETE|ALTER|DROP|TRUNCATE|CREATE)\b", inspect.getsource(grc_agents)))  # fmt: skip


if __name__ == "__main__":
    unittest.main()
