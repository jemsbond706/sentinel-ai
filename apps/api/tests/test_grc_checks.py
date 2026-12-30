"""What each built-in check decides from given records: the pass, the deviation and, above all, the lack of evidence.

Fixtures only, no database: the SQL of every `read` is proved by tests/test_grc_live.py. Here a fake connection only
shows that a `read` asks (SELECT) and never writes, and that its placeholders match what it hands over.
"""

import inspect
import re
import unittest
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sentinel_api import grc_checks as k
from sentinel_api import grc_policy
from sentinel_api.grc_words import GRC

AT = datetime(2026, 12, 30, 12, tzinfo=UTC)
MIN, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
MISSING = ("UNKNOWN", "STALE")
WRITES = re.compile(r"\b(INSERT|UPDATE|DELETE|ALTER|DROP|TRUNCATE|CREATE|GRANT|MERGE|COPY)\b")  # fmt: skip


def defaults(key: str) -> dict:
    return {name: spec[0] for name, spec in k.CHECKS[key]["params"].items()}


def decide(key: str, data: dict, **params) -> dict:
    return k.CHECKS[key]["decide"](data, {**defaults(key), **params}, AT)


def asset(unit=True, seen=None, name="srv") -> dict:
    return {"id": uuid4(), "name": name, "unit_id": uuid4() if unit else None, "seen": seen}  # fmt: skip


def vuln(seq=1) -> dict:
    return {"id": uuid4(), "seq": seq, "title": "OpenSSH", "severity": "high", "due_at": AT - DAY}  # fmt: skip


def incident(seq=1) -> dict:
    return {"id": uuid4(), "seq": seq, "title": "Ransomware"}


def chain(ok=True, checked=10, broken_at=None) -> dict:
    return {"verdict": {"ok": ok, "checked": checked, "broken_at": broken_at}, "newest": AT - MIN}  # fmt: skip


def source(last_seen=AT - MIN, name="fw") -> dict:
    return {"id": uuid4(), "name": name, "last_seen": last_seen}


def alarm() -> dict:
    return {"id": uuid4(), "metric": "battery_charge", "name": "UPS-1"}


def rule(version=3, tested=3, ok=True) -> dict:
    return {"id": uuid4(), "title": "Brute force", "version": version, "tested_version": tested, "test_ok": ok}  # fmt: skip


def wall(verdict="solid", age=DAY, name="fw-1") -> dict:
    audited = verdict is not None
    return {"id": uuid4(), "name": name, "verdict": verdict, "created_at": AT - age if audited else None, "audit": uuid4() if audited else None}  # fmt: skip


def finding() -> dict:
    return {"id": uuid4(), "code": "ssh.root_login", "subject_key": "srv-1"}


def replay(passed=True, age=DAY, scenario="sqli", fn=0) -> dict:
    return {"id": uuid4(), "scenario": scenario, "passed": passed, "tp": 5, "fn": fn, "at": AT - age}  # fmt: skip


FRESH, OLD = AT - 5 * MIN, AT - 2 * HOUR

# check -> [(data, verdict, reason)]. Every check must show a PASS, a FAIL and what it says when it cannot know.
CASES: dict[str, list[tuple[dict, str, str]]] = {
    "asset_assignment": [
        ({"assets": [asset(), asset()]}, "PASS", "all_assigned"),
        ({"assets": [asset(), asset(unit=False)]}, "FAIL", "devices_without_unit"),
        ({"assets": []}, "UNKNOWN", "no_population"),
    ],
    "monitoring_coverage": [
        ({"assets": [asset(seen=FRESH), asset(seen=AT - 60 * MIN)]}, "PASS", "all_watched"),
        ({"assets": [asset(seen=FRESH), asset(seen=None)]}, "FAIL", "devices_not_watched"),
        ({"assets": [asset(seen=FRESH), asset(seen=OLD)]}, "FAIL", "devices_not_watched"),
        ({"assets": []}, "UNKNOWN", "no_population"),
        ({"assets": [asset(seen=None), asset(seen=None)]}, "UNKNOWN", "source_silent"),
        ({"assets": [asset(seen=OLD), asset(seen=None)]}, "STALE", "source_stale"),
    ],
    "vulnerability_deadlines": [
        ({"total": 5, "overdue": []}, "PASS", "none_overdue"),
        ({"total": 5, "overdue": [vuln()]}, "FAIL", "overdue_vulnerabilities"),
        ({"total": 0, "overdue": []}, "UNKNOWN", "no_population"),
    ],
    "exploited_vulnerabilities": [
        ({"catalogue": 1200, "total": 3, "hits": []}, "PASS", "none_exploited"),
        ({"catalogue": 1200, "total": 3, "hits": [vuln()]}, "FAIL", "exploited_open"),
        ({"catalogue": 0, "total": 3, "hits": []}, "UNKNOWN", "feed_missing"),
        ({"catalogue": 1200, "total": 0, "hits": []}, "UNKNOWN", "no_population"),
    ],
    "incident_ownership": [
        ({"total": 4, "loose": []}, "PASS", "all_owned"),
        ({"total": 4, "loose": [incident()]}, "FAIL", "incidents_without_owner"),
        ({"total": 0, "loose": []}, "UNKNOWN", "no_population"),
    ],
    "admin_second_factor": [
        ({"admins": 3, "without": 0}, "PASS", "all_enrolled"),
        ({"admins": 3, "without": 1}, "FAIL", "administrators_without_second_factor"),
        ({"admins": 0, "without": 0}, "UNKNOWN", "no_population"),
    ],
    "expired_accounts": [
        ({"accounts": 9, "lapsed": 0}, "PASS", "none_expired"),
        ({"accounts": 9, "lapsed": 2}, "FAIL", "expired_accounts_enabled"),
        ({"accounts": 0, "lapsed": 0}, "UNKNOWN", "no_population"),
    ],
    "audit_chain": [
        (chain(), "PASS", "audit_chain_whole"),
        (chain(ok=False, checked=4, broken_at=5), "FAIL", "audit_chain_broken"),
        (chain(ok=False, checked=0, broken_at=1), "FAIL", "audit_chain_broken"),
        (chain(checked=0), "UNKNOWN", "no_population"),
    ],
    "scheduler_health": [
        ({"runs": [{"key": "backup", "n": 24, "failed": 0}, {"key": "feeds", "n": 2, "failed": 0}]}, "PASS", "jobs_finish"),
        ({"runs": [{"key": "backup", "n": 24, "failed": 0}, {"key": "feeds", "n": 2, "failed": 1}]}, "FAIL", "jobs_failed"),
        ({"runs": []}, "UNKNOWN", "source_silent"),
    ],
    "log_sources": [
        ({"sources": [source(), source(AT - 60 * MIN)]}, "PASS", "log_sources_send"),
        ({"sources": [source(), source(OLD)]}, "FAIL", "log_sources_silent"),
        ({"sources": [source(), source(None)]}, "FAIL", "log_sources_silent"),
        ({"sources": []}, "UNKNOWN", "source_not_configured"),
        ({"sources": [source(None), source(None)]}, "UNKNOWN", "source_silent"),
    ],
    "datacenter_alarms": [
        ({"sources": {"n": 2, "newest": FRESH}, "alarms": []}, "PASS", "alarms_attended"),
        ({"sources": {"n": 2, "newest": FRESH}, "alarms": [alarm()]}, "FAIL", "alarms_unattended"),
        ({"sources": {"n": 0, "newest": None}, "alarms": []}, "UNKNOWN", "source_not_configured"),
        ({"sources": {"n": 2, "newest": None}, "alarms": []}, "UNKNOWN", "source_silent"),
        # The sources stopped answering a month ago: no alarm on record is not "no alarm".
        ({"sources": {"n": 2, "newest": AT - 30 * DAY}, "alarms": []}, "STALE", "source_stale"),
    ],
    "detection_rules_tested": [
        ({"rules": [rule(), rule()]}, "PASS", "rules_tested"),
        ({"rules": [rule(), rule(ok=False)]}, "FAIL", "rules_untested"),
        ({"rules": [rule(), rule(ok=None, tested=None)]}, "FAIL", "rules_untested"),
        ({"rules": [rule(version=4, tested=3)]}, "FAIL", "rules_untested"),
        ({"rules": []}, "UNKNOWN", "no_population"),
    ],
    "firewall_configuration": [
        ({"firewalls": [wall(), wall(age=90 * DAY)]}, "PASS", "configuration_solid"),
        ({"firewalls": [wall(), wall("critical")]}, "FAIL", "configuration_critical"),
        ({"firewalls": [wall(), wall("weak")]}, "PARTIAL", "configuration_weak"),
        ({"firewalls": [wall(), wall(None)]}, "PARTIAL", "not_all_audited"),
        ({"firewalls": [wall(), wall(age=91 * DAY)]}, "PARTIAL", "not_all_audited"),
        ({"firewalls": []}, "UNKNOWN", "no_population"),
        ({"firewalls": [wall(None), wall(None)]}, "UNKNOWN", "no_evidence"),
        ({"firewalls": [wall(age=200 * DAY), wall(None)]}, "STALE", "audit_outdated"),
    ],
    "hardening_findings": [
        ({"subjects": 6, "open": []}, "PASS", "no_critical_findings"),
        ({"subjects": 6, "open": [finding()]}, "FAIL", "critical_findings_open"),
        ({"subjects": 0, "open": []}, "UNKNOWN", "no_population"),
    ],
    "detection_replays": [
        ({"runs": [replay(), replay(age=30 * DAY, scenario="xss")]}, "PASS", "replays_passed"),
        ({"runs": [replay(), replay(False, scenario="xss", fn=2)]}, "FAIL", "replays_failed"),
        ({"runs": [replay(), replay(age=31 * DAY, scenario="xss")]}, "PARTIAL", "some_replays_outdated"),
        ({"runs": []}, "UNKNOWN", "no_evidence"),
        ({"runs": [replay(age=40 * DAY), replay(False, age=60 * DAY, scenario="xss")]}, "STALE", "replays_outdated"),
    ],
}  # fmt: skip
PARTIAL = {"firewall_configuration", "detection_replays"}
# Counts only by design (who the people are is not for this page), or the proof is a number in `observed`.
NO_RECORDS = {"admin_second_factor": "without_second_factor", "expired_accounts": "expired_but_enabled", "audit_chain": "broken_at", "scheduler_health": "keys"}  # fmt: skip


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


class Table(unittest.TestCase):
    def test_every_check_is_shown_passing_failing_and_not_knowing(self):
        self.assertEqual(set(CASES), set(k.CHECKS))
        self.assertEqual(len(k.CHECKS), 15)
        for key, cases in CASES.items():
            seen = {verdict for _, verdict, _ in cases}
            self.assertLessEqual({"PASS", "FAIL"}, seen, key)
            self.assertTrue(seen & set(MISSING), key)
            self.assertEqual("PARTIAL" in seen, key in PARTIAL, key)

    def test_every_case_decides_as_written(self):
        for key, cases in CASES.items():
            for data, verdict, reason in cases:
                with self.subTest(check=key, reason=reason):
                    found = decide(key, data)
                    self.assertEqual((found["verdict"], found["reason"]), (verdict, reason))  # fmt: skip

    def test_every_answer_has_the_whole_shape(self):
        for key, cases in CASES.items():
            for data, _, reason in cases:
                with self.subTest(check=key, reason=reason):
                    found = decide(key, data)
                    self.assertEqual(set(found), {"verdict", "reason", "expected", "observed", "evidence", "population", "sample"})  # fmt: skip
                    self.assertIn(found["verdict"], grc_policy.VERDICTS)
                    self.assertLessEqual(len(found["evidence"]), 12)
                    for ref in found["evidence"]:
                        self.assertEqual(set(ref), {"kind", "id", "label"})
                        self.assertTrue(isinstance(ref["id"], str) and ref["label"])

    def test_a_pass_always_stands_on_something_that_was_looked_at(self):
        for key, cases in CASES.items():
            for data, verdict, reason in cases:
                found = decide(key, data)
                with self.subTest(check=key, reason=reason):
                    if verdict == "PASS":
                        self.assertGreater(found["population"], 0)
                        self.assertGreater(found["sample"], 0)
                        self.assertTrue(found["expected"] and found["observed"])
                    if verdict == "UNKNOWN":
                        # Nothing was measured, so nothing is claimed as sampled.
                        self.assertFalse(found["sample"])

    def test_a_fail_says_what_proves_it(self):
        for key, cases in CASES.items():
            for data, verdict, reason in cases:
                if verdict != "FAIL":
                    continue
                found = decide(key, data)
                with self.subTest(check=key, reason=reason):
                    if key in NO_RECORDS:
                        self.assertTrue(found["observed"][NO_RECORDS[key]])
                    else:
                        self.assertTrue(found["evidence"])

    def test_no_decision_changes_what_it_was_given(self):
        for key, cases in CASES.items():
            for data, _, reason in cases:
                before = repr(data)
                decide(key, data)
                self.assertEqual(repr(data), before, (key, reason))


class Each(unittest.TestCase):
    def test_asset_assignment_names_the_loose_devices_and_keeps_the_count_whole(self):
        loose = [asset(unit=False, name=f"pc-{n:02}") for n in range(30)]
        found = decide("asset_assignment", {"assets": [asset(), *loose]})
        self.assertEqual(found["verdict"], "FAIL")
        self.assertEqual(found["observed"], {"unassigned": 30, "devices": 31})
        self.assertEqual((found["population"], found["sample"]), (31, 31))
        # The list is cut, the number is not.
        self.assertEqual([e["label"] for e in found["evidence"]], [a["name"] for a in loose[:12]])  # fmt: skip
        self.assertEqual(found["evidence"][0], {"kind": "asset", "id": str(loose[0]["id"]), "label": "pc-00"})  # fmt: skip

    def test_monitoring_coverage_follows_the_profile_s_own_limit(self):
        assets = {"assets": [asset(seen=AT - 61 * MIN), asset(seen=FRESH)]}
        self.assertEqual(decide("monitoring_coverage", assets)["verdict"], "FAIL")
        self.assertEqual(decide("monitoring_coverage", assets, max_age_minutes=120)["verdict"], "PASS")  # fmt: skip
        found = decide("monitoring_coverage", assets)
        self.assertEqual(found["observed"]["unwatched"], 1)
        self.assertEqual([e["id"] for e in found["evidence"]], [str(assets["assets"][0]["id"])])  # fmt: skip

    def test_monitoring_coverage_a_feed_that_stopped_is_stale_not_a_deviation_of_every_device(
        self,
    ):
        found = decide("monitoring_coverage", {"assets": [asset(seen=OLD), asset(seen=OLD)]})  # fmt: skip
        self.assertEqual((found["verdict"], found["sample"]), ("STALE", 2))
        self.assertEqual(found["evidence"], [])
        self.assertEqual(found["observed"], {"newest": OLD.isoformat()})

    def test_vulnerability_deadlines(self):
        late = [vuln(7), vuln(9)]
        found = decide("vulnerability_deadlines", {"total": 40, "overdue": late})
        self.assertEqual(found["observed"], {"recorded": 40, "overdue": 2})
        self.assertEqual(found["expected"], {"overdue": 0, "grace_days": 0})
        self.assertEqual([e["label"] for e in found["evidence"]], ["#7 OpenSSH", "#9 OpenSSH"])  # fmt: skip
        self.assertEqual(found["evidence"][0]["kind"], "vulnerability")

    def test_exploited_vulnerabilities_without_the_catalogue_nothing_is_known(self):
        # Even with open vulnerabilities on record: there is nothing to compare them with.
        found = decide("exploited_vulnerabilities", {"catalogue": 0, "total": 50, "hits": []})  # fmt: skip
        self.assertEqual((found["verdict"], found["reason"]), ("UNKNOWN", "feed_missing"))  # fmt: skip
        self.assertEqual(found["observed"], {"catalogue": 0, "open": 50, "open_exploited": 0})  # fmt: skip

    def test_incident_ownership(self):
        found = decide("incident_ownership", {"total": 4, "loose": [incident(12)]})
        self.assertEqual(found["observed"], {"serious": 4, "unowned": 1})
        self.assertEqual(found["expected"], {"unowned": 0, "max_hours": 4})
        self.assertEqual(found["evidence"][0]["label"], "#12 Ransomware")

    def test_admin_second_factor_gives_counts_and_no_names(self):
        found = decide("admin_second_factor", {"admins": 5, "without": 2})
        self.assertEqual(found["observed"], {"administrators": 5, "without_second_factor": 2})  # fmt: skip
        self.assertEqual(found["evidence"], [])
        self.assertEqual((found["population"], found["sample"]), (5, 5))

    def test_expired_accounts(self):
        found = decide("expired_accounts", {"accounts": 9, "lapsed": 2})
        self.assertEqual(found["observed"], {"accounts": 9, "expired_but_enabled": 2})
        self.assertEqual(found["evidence"], [])

    def test_audit_chain_a_break_is_a_fail_even_at_the_first_entry_and_an_empty_log_proves_nothing(
        self,
    ):
        found = decide("audit_chain", chain(ok=False, checked=0, broken_at=1))
        self.assertEqual((found["verdict"], found["observed"]), ("FAIL", {"checked": 0, "broken_at": 1}))  # fmt: skip
        self.assertEqual(decide("audit_chain", chain(checked=0))["verdict"], "UNKNOWN")
        self.assertEqual(decide("audit_chain", chain(checked=812))["population"], 812)

    def test_scheduler_health_names_the_jobs_that_failed(self):
        runs = [{"key": "backup", "n": 24, "failed": 3}, {"key": "feeds", "n": 2, "failed": 0}, {"key": "reports", "n": 1, "failed": 1}]  # fmt: skip
        found = decide("scheduler_health", {"runs": runs})
        self.assertEqual(found["observed"], {"runs": 27, "failed_jobs": 2, "keys": ["backup", "reports"]})  # fmt: skip
        self.assertEqual(found["expected"], {"failed_jobs": 0, "hours": 24})

    def test_log_sources(self):
        quiet, never = source(OLD, "core-sw"), source(None, "edge")
        found = decide("log_sources", {"sources": [source(), quiet, never]})
        self.assertEqual(found["observed"], {"sources": 3, "silent": 2})
        self.assertEqual([e["label"] for e in found["evidence"]], ["core-sw", "edge"])
        self.assertEqual(decide("log_sources", {"sources": [source(), quiet]}, max_age_minutes=180)["verdict"], "PASS")  # fmt: skip

    def test_datacenter_alarms(self):
        waiting = alarm()
        found = decide("datacenter_alarms", {"sources": {"n": 2, "newest": FRESH}, "alarms": [waiting]})  # fmt: skip
        self.assertEqual(found["observed"], {"sources": 2, "unattended_critical": 1})
        self.assertEqual(found["evidence"], [{"kind": "dc_alarm", "id": str(waiting["id"]), "label": "UPS-1 · battery_charge"}])  # fmt: skip

    def test_datacenter_alarms_a_source_that_fell_silent_never_passes(self):
        for age in (5 * HOUR, 30 * DAY):
            found = decide("datacenter_alarms", {"sources": {"n": 2, "newest": AT - age}, "alarms": []})  # fmt: skip
            self.assertIn(found["verdict"], MISSING, age)
        # An alarm on record is proof whatever the source did afterwards.
        found = decide("datacenter_alarms", {"sources": {"n": 2, "newest": AT - 30 * DAY}, "alarms": [alarm()]})  # fmt: skip
        self.assertEqual(found["verdict"], "FAIL")
        # Within the time an alarm may wait, nothing unseen can be a deviation yet.
        found = decide("datacenter_alarms", {"sources": {"n": 2, "newest": AT - 4 * HOUR}, "alarms": []})  # fmt: skip
        self.assertEqual(found["verdict"], "PASS")

    def test_detection_rules_tested_a_rule_changed_after_its_test_is_untested(self):
        changed, good = rule(version=4, tested=3), rule()
        found = decide("detection_rules_tested", {"rules": [good, changed]})
        self.assertEqual(found["observed"], {"active_rules": 2, "untested": 1})
        self.assertEqual([e["id"] for e in found["evidence"]], [str(changed["id"])])

    def test_firewall_configuration_counts_only_fresh_audits(self):
        bad, good, old = wall("critical", name="edge"), wall(), wall("weak", age=120 * DAY)  # fmt: skip
        found = decide("firewall_configuration", {"firewalls": [good, bad, old, wall(None)]})  # fmt: skip
        self.assertEqual(found["verdict"], "FAIL")
        self.assertEqual(found["observed"], {"firewalls": 4, "audited": 3, "fresh": 2, "solid": 1, "weak": 0, "critical": 1})  # fmt: skip
        self.assertEqual(found["evidence"], [{"kind": "control_audit", "id": str(bad["audit"]), "label": "edge"}])  # fmt: skip
        self.assertEqual((found["population"], found["sample"]), (4, 2))

    def test_firewall_configuration_an_old_audit_never_passes(self):
        # A critical verdict that went out of date is no longer proof either way, and never a pass.
        for verdict in ("solid", "weak", "critical"):
            found = decide("firewall_configuration", {"firewalls": [wall(verdict, age=91 * DAY)]})  # fmt: skip
            self.assertEqual((found["verdict"], found["sample"]), ("STALE", 0), verdict)
            found = decide("firewall_configuration", {"firewalls": [wall(), wall(verdict, age=91 * DAY)]})  # fmt: skip
            self.assertEqual(found["verdict"], "PARTIAL", verdict)
        found = decide("firewall_configuration", {"firewalls": [wall(age=91 * DAY)]}, max_age_days=120)  # fmt: skip
        self.assertEqual(found["verdict"], "PASS")

    def test_hardening_findings(self):
        found = decide("hardening_findings", {"subjects": 6, "open": [finding()]})
        self.assertEqual(found["observed"], {"subjects": 6, "open_critical": 1})
        self.assertEqual(found["evidence"][0]["label"], "ssh.root_login · srv-1")

    def test_detection_replays(self):
        missed, seen = replay(False, scenario="xss", fn=2), replay()
        found = decide("detection_replays", {"runs": [seen, missed, replay(age=45 * DAY, scenario="rce")]})  # fmt: skip
        self.assertEqual(found["verdict"], "FAIL")
        self.assertEqual(found["observed"], {"scenarios": 3, "fresh": 2, "failed_scenarios": 1, "missed_samples": 2})  # fmt: skip
        self.assertEqual([e["label"] for e in found["evidence"]], ["xss"])
        self.assertEqual((found["population"], found["sample"]), (3, 2))

    def test_detection_replays_an_old_failure_is_stale_not_a_fail_and_not_a_pass(self):
        found = decide("detection_replays", {"runs": [replay(False, age=45 * DAY)]})
        self.assertEqual((found["verdict"], found["observed"]["failed_scenarios"]), ("STALE", 0))  # fmt: skip
        self.assertEqual(decide("detection_replays", {"runs": [replay(age=45 * DAY)]}, max_age_days=60)["verdict"], "PASS")  # fmt: skip


class Engine(unittest.TestCase):
    def test_an_unknown_check_is_an_error_and_an_unmapped_scope_is_unknown(self):
        # Neither touches the database: there is no connection here at all.
        found = k.run(None, uuid4(), {"whole": True}, {"check": "rm -rf /", "params": {}}, AT)  # fmt: skip
        self.assertEqual((found["verdict"], found["reason"]), ("ERROR", "unknown_check"))  # fmt: skip
        for key in k.CHECKS:
            found = k.run(None, uuid4(), None, {"check": key, "params": defaults(key)}, AT)  # fmt: skip
            self.assertEqual((found["verdict"], found["reason"]), ("UNKNOWN", "scope_not_mapped"), key)  # fmt: skip
            self.assertEqual((found["evidence"], found["population"]), ([], None))

    def test_run_reads_then_decides(self):
        fake = Fake()
        found = k.run(fake, uuid4(), {"whole": True}, {"check": "scheduler_health", "params": {"hours": 24}}, AT)  # fmt: skip
        # One empty row: no job ran, so nothing is known.
        self.assertEqual((found["verdict"], found["reason"]), ("UNKNOWN", "source_silent"))  # fmt: skip
        self.assertEqual(len(fake.asked), 1)
        self.assertEqual(fake.asked[0][1][1], AT - 24 * HOUR)

    def test_every_read_only_asks_and_hands_over_what_its_question_names(self):
        org = uuid4()
        for scope in ({"whole": True}, {"whole": False, "units": [uuid4()]}):
            for key, spec in k.CHECKS.items():
                fake = Fake()
                spec["read"](fake, org, scope, defaults(key), AT)
                self.assertTrue(fake.asked, key)
                for sql, args in fake.asked:
                    self.assertTrue(sql.lstrip().startswith("SELECT"), key)
                    self.assertIsNone(WRITES.search(sql), key)
                    self.assertNotIn(";", sql, key)
                    named = set(re.findall(r"%\((\w+)\)s", sql))
                    if isinstance(args, dict):
                        self.assertLessEqual(named, set(args), key)
                        self.assertEqual(sql.count("%s"), 0, key)
                        self.assertEqual(args["o"], org)
                    else:
                        self.assertFalse(named, key)
                        self.assertEqual(sql.count("%s"), len(args), key)
                        if args:
                            self.assertIn(org, args, key)

    def test_the_source_holds_no_statement_that_writes(self):
        self.assertIsNone(WRITES.search(inspect.getsource(k)))

    def test_a_unit_s_check_is_narrowed_to_the_unit(self):
        # A check offered at unit level must use the scope it is given, or it would report the organization's
        # state under the unit's name.
        scope = {"whole": False, "units": [uuid4()]}
        for key, spec in k.CHECKS.items():
            fake = Fake()
            spec["read"](fake, uuid4(), scope, defaults(key), AT)
            narrowed = any(isinstance(args, dict) and args["units"] == scope["units"] and "%(units)s" in sql for sql, args in fake.asked)  # fmt: skip
            self.assertEqual(narrowed, "unit" in spec["levels"], key)

    def test_what_a_profile_may_set(self):
        for key, spec in k.CHECKS.items():
            self.assertEqual(set(spec), {"levels", "params", "read", "decide"}, key)
            self.assertIn("root", spec["levels"], key)
            self.assertLessEqual(set(spec["levels"]), {"root", "unit"}, key)
            for name, (default, least, most) in spec["params"].items():
                for value in (default, least, most):
                    self.assertTrue(isinstance(value, int) and not isinstance(value, bool), (key, name))  # fmt: skip
                self.assertTrue(0 <= least <= default <= most, (key, name))
            # The defaults and both ends are accepted by the rule that stores a profile, and one step past is not.
            control = {"id": "X-01", "domain": 1, "title": {"uz": "a", "ru": "b", "en": "c"}, "method": "AUTOMATED", "check": key, "level": "root"}  # fmt: skip
            self.assertEqual(grc_policy.clean_controls([control], k.CHECKS)[0]["params"], defaults(key))  # fmt: skip
            for name, (_, least, most) in spec["params"].items():
                for value in (least, most):
                    grc_policy.clean_controls([{**control, "params": {name: value}}], k.CHECKS)  # fmt: skip
                for value in (least - 1, most + 1):
                    with self.assertRaises(grc_policy.Refused):
                        grc_policy.clean_controls([{**control, "params": {name: value}}], k.CHECKS)  # fmt: skip

    def test_the_ends_of_every_number_still_decide(self):
        for key, spec in k.CHECKS.items():
            for name, (_, least, most) in spec["params"].items():
                for value in (least, most):
                    for data, _, reason in CASES[key]:
                        found = decide(key, data, **{name: value})
                        self.assertIn(found["verdict"], grc_policy.VERDICTS, (key, name, reason))  # fmt: skip


class Words(unittest.TestCase):
    def reasons(self) -> set[str]:
        text = inspect.getsource(k)
        verdicts = "|".join(grc_policy.VERDICTS)
        found = set(re.findall(rf'"(?:{verdicts})",\s*"([a-z_]+)"', text))
        # Reasons chosen by a condition inside the call.
        found |= set(re.findall(r'"([a-z_]+)" if [^,]+ else "([a-z_]+)"', text)[0])
        return found | {reason for cases in CASES.values() for _, _, reason in cases}

    def test_every_reason_a_check_can_give_has_words_in_three_languages(self):
        reasons = self.reasons()
        self.assertGreater(len(reasons), 40)
        self.assertLessEqual({"unknown_check", "scope_not_mapped", "not_all_audited", "configuration_weak"}, reasons)  # fmt: skip
        for reason in sorted(reasons):
            words = GRC.get(f"reason.{reason}")
            self.assertIsNotNone(words, reason)
            self.assertEqual(len(words), 3, reason)
            self.assertTrue(all(w.strip() for w in words), reason)
            self.assertNotIn("{", "".join(words), reason)

    def test_the_fixtures_reach_every_reason_in_the_source(self):
        shown = {reason for cases in CASES.values() for _, _, reason in cases}
        self.assertEqual(self.reasons() - shown, {"unknown_check", "scope_not_mapped"})

    def test_every_check_has_a_name_in_three_languages(self):
        for key in k.CHECKS:
            words = GRC.get(f"check.{key}")
            self.assertIsNotNone(words, key)
            self.assertEqual(len(words), 3, key)
            self.assertTrue(all(w.strip() for w in words), key)
        named = {code.removeprefix("check.") for code in GRC if code.startswith("check.")}  # fmt: skip
        self.assertEqual(named, set(k.CHECKS))


if __name__ == "__main__":
    unittest.main()
