"""The rules of control assessment, each on its own: verdicts, the score, corrective actions, exceptions, profiles,
the registry of units and the signed summaries. No database: tests/test_grc_live.py proves the rest."""

import copy
import unittest
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sentinel_api import grc_checks
from sentinel_api import grc_policy as p
from sentinel_api.grc_policy import Refused

AT = datetime(2026, 12, 30, 12, tzinfo=UTC)
HOUR, DAY = timedelta(hours=1), timedelta(days=1)
KEY = b"k" * 32
CHECKS = {
    name: {"params": spec["params"], "levels": spec["levels"]}
    for name, spec in grc_checks.CHECKS.items()
}
TITLE = {"uz": "Nazorat", "ru": "Контроль", "en": "Control"}


def control(**over) -> dict:
    return {
        "id": "AST-01",
        "domain": 1,
        "title": TITLE,
        "method": "AUTOMATED",
        "check": "monitoring_coverage",
        **over,
    }


def stored(verdict: str, expires=AT + HOUR) -> dict:
    return {"verdict": verdict, "expires_at": expires}


class Verdicts(unittest.TestCase):
    def test_nothing_stored_is_not_assessed(self):
        self.assertEqual(p.current(None, AT), "NOT_ASSESSED")

    def test_a_fresh_result_stands_and_an_old_one_is_stale_whatever_it_said(self):
        for verdict in p.VERDICTS:
            self.assertEqual(p.current(stored(verdict), AT), verdict)
        for verdict in (
            "PASS",
            "FAIL",
            "PARTIAL",
            "UNKNOWN",
            "ERROR",
            "MANUAL_REVIEW_REQUIRED",
        ):
            self.assertEqual(p.current(stored(verdict, AT), AT), "STALE", verdict)
            self.assertEqual(p.current(stored(verdict, AT - DAY), AT), "STALE", verdict)

    def test_an_approved_not_applicable_does_not_go_stale(self):
        self.assertEqual(
            p.current(stored("NOT_APPLICABLE", AT - DAY), AT), "NOT_APPLICABLE"
        )

    def test_a_result_is_one_of_the_nine_verdicts_and_keeps_at_most_twelve_references(
        self,
    ):
        self.assertEqual(len(p.VERDICTS), 9)
        with self.assertRaises(AssertionError):
            p.result("COMPLIANT", "x")
        found = p.result(
            "FAIL",
            "x",
            evidence=[{"kind": "asset", "id": str(n), "label": ""} for n in range(40)],
        )
        self.assertEqual(len(found["evidence"]), 12)


class Manual(unittest.TestCase):
    def one(self, state, valid=AT + DAY) -> dict:
        return {
            "id": uuid4(),
            "state": state,
            "valid_until": valid,
            "submitter": "a",
            "reviewer": "b",
        }

    def test_no_statement_needs_a_manual_review(self):
        self.assertEqual(p.manual_verdict([], AT)["verdict"], "MANUAL_REVIEW_REQUIRED")
        self.assertEqual(p.manual_verdict([], AT)["reason"], "no_attestation")

    def test_a_statement_nobody_verified_never_passes(self):
        found = p.manual_verdict([self.one("submitted")], AT)
        self.assertEqual(
            (found["verdict"], found["reason"]),
            ("MANUAL_REVIEW_REQUIRED", "awaiting_review"),
        )

    def test_a_rejected_statement_does_not_pass_even_if_an_older_one_was_verified(self):
        found = p.manual_verdict([self.one("rejected"), self.one("verified")], AT)
        self.assertEqual(
            (found["verdict"], found["reason"]),
            ("MANUAL_REVIEW_REQUIRED", "attestation_rejected"),
        )

    def test_a_verified_statement_passes_only_while_it_is_valid(self):
        self.assertEqual(
            p.manual_verdict([self.one("verified")], AT)["verdict"], "PASS"
        )
        gone = p.manual_verdict([self.one("verified", AT)], AT)
        self.assertEqual(
            (gone["verdict"], gone["reason"]), ("STALE", "attestation_expired")
        )


class Score(unittest.TestCase):
    def test_the_formulas(self):
        found = p.score(
            ["PASS"] * 6
            + ["FAIL"] * 2
            + [
                "UNKNOWN",
                "STALE",
                "PARTIAL",
                "ERROR",
                "NOT_ASSESSED",
                "MANUAL_REVIEW_REQUIRED",
            ]
            + ["NOT_APPLICABLE"] * 3
        )
        # A = 14 (the three verified N/A are out), F = 8, U = 6.
        self.assertEqual(
            (found["applicable"], found["decisive"], found["undecided"]), (14, 8, 6)
        )
        self.assertEqual(found["coverage"], 57.1)  # F / A
        self.assertEqual(found["pass_of_decisive"], 75.0)  # PASS / F
        self.assertEqual(found["verified_pass"], 42.9)  # PASS / A
        self.assertEqual(found["counts"]["NOT_APPLICABLE"], 3)
        self.assertEqual(sum(found["counts"].values()), 17)

    def test_nothing_applicable_is_not_a_hundred_per_cent(self):
        for verdicts in ([], ["NOT_APPLICABLE"] * 4):
            found = p.score(verdicts)
            self.assertEqual(found["applicable"], 0)
            self.assertIsNone(found["coverage"])
            self.assertIsNone(found["pass_of_decisive"])
            self.assertIsNone(found["verified_pass"])

    def test_nothing_decided_gives_no_pass_rate(self):
        found = p.score(["UNKNOWN", "STALE", "MANUAL_REVIEW_REQUIRED"])
        self.assertEqual((found["applicable"], found["decisive"]), (3, 0))
        self.assertEqual(found["coverage"], 0.0)
        self.assertIsNone(found["pass_of_decisive"])
        self.assertEqual(found["verified_pass"], 0.0)

    def test_unknown_stale_and_manual_never_count_as_passed(self):
        self.assertEqual(
            p.score(["PASS", "UNKNOWN", "STALE", "MANUAL_REVIEW_REQUIRED", "PARTIAL"])[
                "verified_pass"
            ],
            20.0,
        )

    def test_a_ratio_of_nothing_is_none(self):
        self.assertIsNone(p.ratio(0, 0))
        self.assertEqual(p.ratio(1, 3), 33.3)


class Findings(unittest.TestCase):
    def after(self, existing, verdict, severity="high"):
        return p.finding_after(existing, verdict, severity, AT)

    def test_a_failure_opens_a_deviation_with_a_deadline_by_severity(self):
        for severity, days in p.SLA_DAYS.items():
            found = self.after(None, "FAIL", severity)
            self.assertEqual(
                (found["state"], found["kind"], found["due_at"]),
                ("OPEN", "deviation", AT + timedelta(days=days)),
            )

    def test_missing_evidence_opens_a_request_for_evidence_not_a_deviation(self):
        for verdict in ("UNKNOWN", "STALE", "ERROR"):
            self.assertEqual(self.after(None, verdict)["kind"], "evidence", verdict)

    def test_not_applicable_is_a_decision_and_closes_nothing(self):
        opened = {**self.after(None, "FAIL"), "id": 1}
        self.assertIsNone(self.after(opened, "NOT_APPLICABLE"))
        self.assertEqual(self.after(opened, "PASS")["state"], "CLOSED_VERIFIED")

    def test_a_pass_with_nothing_open_writes_nothing(self):
        for verdict in (
            "PASS",
            "NOT_APPLICABLE",
            "PARTIAL",
            "MANUAL_REVIEW_REQUIRED",
            "NOT_ASSESSED",
        ):
            self.assertIsNone(self.after(None, verdict), verdict)

    def test_the_same_failure_seen_again_is_the_same_ticket(self):
        opened = self.after(None, "FAIL")
        self.assertIsNone(self.after(opened, "FAIL"))

    def test_only_a_fresh_pass_closes_and_a_new_failure_reopens_and_counts(self):
        opened = self.after(None, "FAIL")
        for verdict in (
            "UNKNOWN",
            "STALE",
            "PARTIAL",
            "MANUAL_REVIEW_REQUIRED",
            "ERROR",
        ):
            changed = self.after(opened, verdict)
            self.assertTrue(
                changed is None or changed["state"] != "CLOSED_VERIFIED", verdict
            )
        closed = self.after({**opened, "state": "READY_FOR_RETEST"}, "PASS")
        self.assertEqual(
            (closed["state"], closed["closed_at"]), ("CLOSED_VERIFIED", AT)
        )
        again = self.after(closed, "FAIL")
        self.assertEqual(
            (again["state"], again["recurrence"], again["closed_at"]), ("OPEN", 1, None)
        )
        self.assertIsNone(self.after(closed, "PASS"))

    def test_evidence_that_turns_into_a_proven_deviation_keeps_the_ticket(self):
        waiting = {**self.after(None, "UNKNOWN"), "state": "IN_PROGRESS"}
        proven = self.after(waiting, "FAIL")
        self.assertEqual(
            (proven["kind"], proven["state"], proven["recurrence"]),
            ("deviation", "IN_PROGRESS", 0),
        )

    def test_a_person_cannot_close_by_hand(self):
        for state, moves in p.FINDING_MOVES.items():
            self.assertNotIn("CLOSED_VERIFIED", moves, state)
        self.assertFalse(p.may_move(p.FINDING_MOVES, "OPEN", "CLOSED_VERIFIED"))
        self.assertFalse(p.may_move(p.FINDING_MOVES, "CLOSED_VERIFIED", "OPEN"))


class Exceptions(unittest.TestCase):
    FINDING = {"state": "OPEN", "kind": "deviation"}

    def test_only_an_open_deviation_can_be_accepted_and_only_for_a_bounded_time(self):
        p.exception_request(self.FINDING, AT + DAY, AT)
        for finding, expires, code in (
            (
                {"state": "CLOSED_VERIFIED", "kind": "deviation"},
                AT + DAY,
                "finding_closed",
            ),
            ({"state": "OPEN", "kind": "evidence"}, AT + DAY, "nothing_to_accept"),
            (self.FINDING, AT, "bad_expiry"),
            (self.FINDING, AT - DAY, "bad_expiry"),
            (self.FINDING, AT + p.EXCEPTION_MAX + DAY, "bad_expiry"),
        ):
            with self.assertRaises(Refused) as caught:
                p.exception_request(finding, expires, AT)
            self.assertEqual(caught.exception.code, code)

    def test_nobody_approves_their_own_request_and_a_decision_is_taken_once(self):
        me, other = uuid4(), uuid4()
        asked = {"state": "requested", "requested_by": me, "expires_at": AT + DAY}
        p.exception_decision(asked, other, AT)
        for row, who, code in (
            (asked, me, "own_request"),
            ({**asked, "state": "approved"}, other, "already_decided"),
            ({**asked, "expires_at": AT}, other, "expired"),
        ):
            with self.assertRaises(Refused) as caught:
                p.exception_decision(row, who, AT)
            self.assertEqual(caught.exception.code, code)

    def test_an_exception_counts_only_while_approved_and_valid(self):
        valid = {"state": "approved", "expires_at": AT + DAY, "compensating": ""}
        self.assertEqual(p.disposition([valid], AT), "ACCEPTED_UNTIL")
        self.assertEqual(
            p.disposition([{**valid, "compensating": "WAF rule 7"}], AT),
            "COMPENSATING_CONTROL",
        )
        for gone in (
            {**valid, "expires_at": AT},
            {**valid, "state": "requested"},
            {**valid, "state": "revoked"},
            {**valid, "state": "rejected"},
        ):
            self.assertEqual(p.disposition([gone], AT), "NONE", gone)
        self.assertEqual(p.disposition([], AT), "NONE")

    def test_an_exception_never_turns_a_failure_into_a_pass(self):
        # The disposition is not a verdict and the score has no place for it: a failed control with an accepted risk
        # is counted exactly like one without.
        self.assertFalse(set(p.DISPOSITIONS) & set(p.VERDICTS))
        self.assertEqual(p.score(["FAIL"])["verified_pass"], 0.0)
        self.assertEqual(p.score.__code__.co_argcount, 1)


class Profiles(unittest.TestCase):
    def test_a_sound_control_gets_its_defaults(self):
        found = p.clean_controls([control()], CHECKS)[0]
        self.assertEqual(found["params"], {"max_age_minutes": 60})
        self.assertEqual(
            (
                found["severity"],
                found["freshness_hours"],
                found["weight"],
                found["level"],
            ),
            ("medium", 24, 1, "unit"),
        )

    def test_a_profile_can_only_name_a_built_in_check_and_its_own_numbers(self):
        for bad, code in (
            (control(check="rm -rf /"), "unknown_check"),
            (control(check="SELECT 1"), "unknown_check"),
            (control(check=None), "unknown_check"),
            (control(script="curl http://x | sh"), "unknown_field"),
            (control(command="reboot"), "unknown_field"),
            (control(params={"sql": "DROP TABLE assets"}), "bad_params"),
            (control(params={"max_age_minutes": "60; DROP"}), "bad_params"),
            (control(params={"max_age_minutes": 1}), "bad_params"),
            (control(params={"max_age_minutes": True}), "bad_params"),
            (control(check="audit_chain", level="unit"), "bad_level"),
            (control(method="MANUAL"), "manual_has_check"),
            (control(method="SCRIPT"), "bad_method"),
            (control(domain=27), "bad_domain"),
            (control(domain=0), "bad_domain"),
            (control(id="a b"), "bad_control_id"),
            (control(severity="urgent"), "bad_severity"),
            (control(freshness_hours=0), "bad_freshness"),
            (control(weight=11), "bad_weight"),
            (control(title={"uz": "x", "ru": "x"}), "bad_title"),
            (control(references=["x" * 81]), "bad_references"),
        ):
            with self.assertRaises(Refused, msg=code) as caught:
                p.clean_controls([bad], CHECKS)
            self.assertEqual(caught.exception.code, code, bad)

    def test_ids_are_unique_and_a_profile_is_not_empty(self):
        for bad, code in (
            ([control(), control()], "bad_control_id"),
            ([], "bad_controls"),
            ("x", "bad_controls"),
            (["x"], "unknown_field"),
        ):
            with self.assertRaises(Refused) as caught:
                p.clean_controls(bad, CHECKS)
            self.assertEqual(caught.exception.code, code)

    def test_a_manual_control_has_no_check(self):
        found = p.clean_controls([control(method="MANUAL", check=None)], CHECKS)[0]
        self.assertIsNone(found["check"])
        self.assertEqual(found["params"], {})

    def test_the_seal_is_on_exactly_the_approved_content(self):
        controls = p.clean_controls([control()], CHECKS)
        digest = p.digest(controls)
        seal = p.seal(KEY, digest)
        self.assertTrue(p.sealed(KEY, controls, digest, seal))
        changed = copy.deepcopy(controls)
        changed[0]["params"]["max_age_minutes"] = 10080
        self.assertFalse(p.sealed(KEY, changed, digest, seal))
        self.assertFalse(p.sealed(KEY, changed, p.digest(changed), seal))
        self.assertFalse(p.sealed(b"x" * 32, controls, digest, seal))
        self.assertFalse(p.sealed(KEY, controls, digest, None))

    def test_the_diff_names_what_changed(self):
        old = p.clean_controls([control(), control(id="AST-02")], CHECKS)
        new = p.clean_controls([control(severity="high"), control(id="AST-03")], CHECKS)
        self.assertEqual(
            p.diff(old, new),
            {"added": ["AST-03"], "removed": ["AST-02"], "changed": ["AST-01"]},
        )

    def test_a_profile_is_assigned_only_after_approval_and_a_retired_one_stays_retired(
        self,
    ):
        self.assertEqual(p.ASSIGNABLE, ("approved", "active"))
        self.assertFalse(p.may_move(p.PROFILE_MOVES, "draft", "approved"))
        self.assertFalse(p.may_move(p.PROFILE_MOVES, "draft", "active"))
        self.assertFalse(p.may_move(p.PROFILE_MOVES, "reviewed", "active"))
        self.assertTrue(p.may_move(p.PROFILE_MOVES, "approved", "active"))
        self.assertEqual(p.PROFILE_MOVES["retired"], ())
        self.assertEqual(set(p.PROFILE_MOVES), set(p.PROFILE_STATES))


class Units(unittest.TestCase):
    def test_a_silent_unit_is_stale_never_connected(self):
        self.assertEqual(p.link(None, 60, AT), "NOT_CONNECTED")
        self.assertEqual(p.link(AT - timedelta(minutes=59), 60, AT), "CONNECTED")
        self.assertEqual(p.link(AT - timedelta(minutes=61), 60, AT), "STALE")

    def test_onboarding_names_every_gap(self):
        self.assertEqual(
            p.onboarding_gaps({}, 0),
            [
                "owner_missing",
                "authorization_missing",
                "lead_missing",
                "no_profile_assigned",
            ],
        )
        self.assertEqual(
            p.onboarding_gaps(
                {"owner": "CISO", "authorization": "Order 12", "lead": "Head of SOC"}, 1
            ),
            [],
        )
        self.assertEqual(
            p.onboarding_gaps(
                {"owner": " ", "authorization": "Order 12", "lead": "x"}, 1
            ),
            ["owner_missing"],
        )

    def test_an_offboarded_unit_does_not_come_back(self):
        self.assertEqual(p.UNIT_MOVES["offboarded"], ())
        self.assertFalse(p.may_move(p.UNIT_MOVES, "onboarding", "suspended"))
        self.assertTrue(p.may_move(p.UNIT_MOVES, "suspended", "active"))


class Summaries(unittest.TestCase):
    PROFILE = {"key": "base", "version": 1, "digest": "d" * 64}

    def made(self, sequence=1, unit="SOC-A", key=KEY, at=AT) -> dict:
        rows = [
            {
                "control": "AST-01",
                "verdict": "PASS",
                "checked_at": AT.isoformat(),
                "expires_at": (AT + DAY).isoformat(),
                "evidence": ["10.0.0.5"],
                "observed": {"host": "fw-1"},
            },
            {
                "control": "IAM-01",
                "verdict": "FAIL",
                "checked_at": AT.isoformat(),
                "expires_at": (AT + DAY).isoformat(),
            },
        ]
        return p.sign(key, p.package(unit, sequence, at, self.PROFILE, rows))

    def refused(self, body, code, unit="SOC-A", last=None, key=KEY):
        with self.assertRaises(Refused) as caught:
            p.accept(key, body, unit, last, AT)
        self.assertEqual(caught.exception.code, code)

    def test_a_summary_carries_verdicts_and_times_only(self):
        body = self.made()
        self.assertEqual(set(body), p.PACKAGE_FIELDS)
        for row in body["results"]:
            self.assertEqual(set(row), p.RESULT_FIELDS)
        self.assertNotIn("10.0.0.5", str(body))
        self.assertNotIn("fw-1", str(body))
        self.assertEqual(body["counts"]["PASS"], 1)

    def test_a_sound_summary_is_accepted_and_the_same_one_again_is_a_duplicate(self):
        body = self.made()
        self.assertEqual(p.accept(KEY, body, "SOC-A", None, AT), "accepted")
        self.assertEqual(
            p.accept(KEY, body, "SOC-A", (1, body["digest"]), AT), "duplicate"
        )
        self.assertEqual(
            p.accept(KEY, self.made(2), "SOC-A", (1, body["digest"]), AT), "accepted"
        )

    def test_a_changed_summary_is_refused(self):
        for change in (
            lambda b: b["results"][1].update(verdict="PASS"),
            lambda b: b["counts"].update(PASS=2),
            lambda b: b.update(sequence=9),
            lambda b: b["profile"].update(version=2),
        ):
            body = copy.deepcopy(self.made())
            change(body)
            self.refused(body, "bad_signature")

    def test_another_unit_another_key_an_older_number_and_the_future_are_refused(self):
        body = self.made()
        self.refused(body, "wrong_scope", unit="SOC-B")
        self.refused(body, "bad_signature", key=b"z" * 32)
        self.refused(self.made(3), "stale_sequence", last=(5, "0" * 64))
        self.refused(self.made(5), "stale_sequence", last=(5, "0" * 64))
        self.refused(self.made(at=AT + HOUR), "from_future")

    def test_anything_beyond_the_agreed_fields_is_refused_even_when_signed(self):
        # Extra data would cross the boundary unseen, so it is refused before the signature is even looked at.
        extra = {**self.made(), "raw_logs": ["..."]}
        self.refused(
            p.sign(
                KEY,
                {k: v for k, v in extra.items() if k not in ("digest", "signature")},
            ),
            "unknown_field",
        )
        body = self.made()
        body["results"][0]["evidence"] = ["10.0.0.5"]
        self.refused(body, "unknown_field")
        self.refused({**self.made(), "format": "other/1"}, "bad_format")
        self.refused("not a package", "bad_format")
        self.refused([], "bad_format")
        bad = self.made()
        bad["results"][0]["verdict"] = "COMPLIANT"
        self.refused(bad, "unknown_field")


if __name__ == "__main__":
    unittest.main()
