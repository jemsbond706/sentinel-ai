"""Standards catalogue, requirement records, offline replays and the ATT&CK layer on a real database."""

import json
import unittest
from datetime import UTC, datetime, timedelta

from tests import test_live
from tests.test_live import LIVE

if LIVE:
    from sentinel_api.storage import connect_owner as connect_postgres

MINE = ("control_history", "control_records", "exercise_runs", "scope_events", "scope_targets", "scope_authorizations", "detection_rules", "evidence_log", "evidence_items")  # fmt: skip


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class Assurance(unittest.TestCase):
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.auditor = cls.people["red_team"]
        cls.blue = cls.people["soc_l1"]

    @classmethod
    def tearDownClass(cls):
        with connect_postgres() as c:
            for t in MINE:
                c.execute(
                    f"DELETE FROM {t} WHERE org_id = ANY(%s)", ([cls.org, cls.other],)
                )
        test_live.Live.tearDownClass.__func__(cls)

    def setUp(self):
        with connect_postgres() as c:
            for t in MINE:
                c.execute(f"DELETE FROM {t} WHERE org_id = %s", (self.org,))

    def authorization(self, include=("192.0.2.0/24",)):
        at = datetime.now(UTC)
        body = {"title": "Internal assessment", "target_owner": "Us", "legal_basis": "own_assets", "valid_from": (at + timedelta(days=-1)).isoformat(), "valid_to": (at + timedelta(days=30)).isoformat(),
            "max_rps": 10, "include": list(include), "attestation": True}  # fmt: skip
        new = self.call(self.admin, "POST", "/scope/authorizations", body, 201).json()[
            "id"
        ]
        # Approval needs a different person than the creator.
        approver = next(p for r, p in self.people.items() if r != "red_team" and p is not self.admin and self.can(p, "redteam", "approve"))  # fmt: skip
        self.call(approver, "POST", f"/scope/authorizations/{new}/approve", {"attestation": True}, 200)  # fmt: skip
        return new

    def can(self, who, module, action):
        return action in self.call(who, "GET", "/iam/me").json()["permissions"].get(module, [])  # fmt: skip

    def evidence(self):
        body = {"name": "screenshot", "source": "assessment", "content": "aGVsbG8=", "collected_at": datetime.now(UTC).isoformat()}  # fmt: skip
        return self.call(self.admin, "POST", "/evidence", body, 201).json()["id"]

    # ---------- catalogue ----------

    def test_the_catalogues_are_served_with_their_license_and_source(self):
        got = self.call(self.auditor, "GET", "/assurance", expect=200).json()
        keys = {s["key"]: s for s in got["standards"]}
        self.assertIn("owasp-top10", keys)
        self.assertEqual(keys["owasp-top10"]["total"], 10)
        self.assertEqual(keys["owasp-api"]["total"], 10)
        self.assertTrue(all(s["license"] and s["source"] for s in got["standards"]))
        self.assertTrue(any(r["name"] == "CVSS" for r in got["references"]))
        full = self.call(self.auditor, "GET", "/assurance/standards/asvs", expect=200).json()  # fmt: skip
        self.assertGreater(len(full["controls"]), 300)
        self.assertEqual(full["summary"]["not_assessed"], len(full["controls"]))
        self.assertTrue(full["choose"]["assets"])
        reader = self.call(self.people["auditor"], "GET", "/assurance/standards/asvs", expect=200).json()  # fmt: skip
        self.assertIsNone(reader["choose"], "a reader gets no form data")
        self.call(self.blue, "GET", "/assurance", expect=403)

    def test_priority_queue_filters_and_paginates_stored_assessments(self):
        auth = self.authorization()
        for i, risk in enumerate(("low", "critical", "high")):
            self.call(
                self.auditor,
                "POST",
                "/assurance/records",
                {
                    "standard": "owasp-top10",
                    "control_id": "A01",
                    "authorization_id": auth,
                    "subject": f"Queue fixture {i}",
                    "status": "not_met",
                    "risk": risk,
                },
                201,
            )
        first = self.call(self.auditor, "GET", "/assurance/queue?size=1", expect=200).json()  # fmt: skip
        self.assertEqual((first["items"][0]["risk"], first["total"]), ("critical", 3))
        next_page = self.call(self.auditor, "GET", "/assurance/queue?size=1&page=2", expect=200).json()  # fmt: skip
        self.assertEqual(next_page["items"][0]["risk"], "high")
        filtered = self.call(self.auditor, "GET", "/assurance/queue?risk=low&q=fixture", expect=200).json()  # fmt: skip
        self.assertEqual([r["subject"] for r in filtered["items"]], ["Queue fixture 0"])
        self.assertEqual(self.call(self.foreign, "GET", "/assurance/queue", expect=200).json()["total"], 0)  # fmt: skip
        self.call(self.blue, "GET", "/assurance/queue", expect=403)
        self.call(self.auditor, "GET", "/assurance/queue?size=51", expect=422)

    def test_the_learning_list_is_names_only(self):
        got = self.call(self.auditor, "GET", "/assurance/practice", expect=200).json()
        self.assertEqual(sum(len(lv["projects"]) for lv in got["levels"]), got["total"])
        self.assertEqual({k for lv in got["levels"] for p in lv["projects"] for k in p}, {"id", "name", "level", "offensive"})  # fmt: skip

    # ---------- a requirement is met only with evidence and approval ----------

    def test_met_needs_evidence_a_valid_authorization_and_another_persons_approval(
        self,
    ):
        auth = self.authorization()
        self.assertEqual(self.call(self.auditor, "POST", "/assurance/records", {"standard": "owasp-top10", "control_id": "A01", "authorization_id": auth, "status": "met", "risk": "high"}, 422).json()["detail"]["code"], "evidence_needed")  # fmt: skip
        ev = self.evidence()
        rid = self.call(self.auditor, "POST", "/assurance/records", {"standard": "owasp-top10", "control_id": "A01", "authorization_id": auth, "status": "met", "risk": "high", "evidence": [ev], "subject": "Login"}, 201).json()["id"]  # fmt: skip
        page = self.call(self.auditor, "GET", "/assurance/standards/owasp-top10").json()
        a01 = next(c for c in page["controls"] if c["id"] == "A01")
        self.assertEqual(
            a01["standing"], "waiting_approval", "met is not final until approved"
        )
        self.assertEqual(page["summary"]["met"], 0)
        self.call(self.auditor, "POST", f"/assurance/records/{rid}/approve", {}, 403)
        # Even a person with both rights does not approve their own work.
        own = self.call(self.admin, "POST", "/assurance/records", {"standard": "owasp-top10", "control_id": "A02", "authorization_id": auth, "status": "partly", "risk": "low"}, 201).json()["id"]  # fmt: skip
        self.assertEqual(self.call(self.admin, "POST", f"/assurance/records/{own}/approve", {}, 409).json()["detail"]["code"], "own_work")  # fmt: skip
        approver = next(p for r, p in self.people.items() if p is not self.auditor and self.can(p, "redteam", "approve"))  # fmt: skip
        self.call(approver, "POST", f"/assurance/records/{rid}/approve", {}, 204)
        page = self.call(self.auditor, "GET", "/assurance/standards/owasp-top10").json()
        self.assertEqual(next(c for c in page["controls"] if c["id"] == "A01")["standing"], "met")  # fmt: skip
        self.assertEqual(page["summary"]["met"], 1)
        # Any change drops the approval.
        self.call(self.auditor, "PUT", f"/assurance/records/{rid}", {"standard": "owasp-top10", "control_id": "A01", "authorization_id": auth, "status": "met", "risk": "medium", "evidence": [ev], "subject": "Login"}, 200)  # fmt: skip
        self.assertEqual(next(c for c in self.call(self.auditor, "GET", "/assurance/standards/owasp-top10").json()["controls"] if c["id"] == "A01")["standing"], "waiting_approval")  # fmt: skip

    def test_an_expired_or_out_of_scope_authorization_is_refused(self):
        gone = self.authorization()
        with connect_postgres() as c:
            c.execute("UPDATE scope_authorizations SET valid_from = now() - interval '10 days', valid_to = now() - interval '1 day' WHERE id = %s", (gone,))  # fmt: skip
        self.assertEqual(self.call(self.auditor, "POST", "/assurance/records", {"standard": "nist-csf", "control_id": "GV.OC", "authorization_id": gone, "status": "partly", "risk": "low"}, 409).json()["detail"]["code"], "authorization_inactive")  # fmt: skip
        auth = self.authorization(include=["198.51.100.0/24"])
        outside = self.call(self.auditor, "POST", "/assurance/records", {"standard": "nist-csf", "control_id": "GV.OC", "authorization_id": auth, "status": "partly", "risk": "low", "asset_id": str(self.assets["bukhara-fw"])}, 422).json()  # fmt: skip
        self.assertEqual(outside["detail"]["code"], "out_of_scope")  # fmt: skip

    def test_an_exception_needs_a_reason_and_an_unknown_control_is_refused(self):
        auth = self.authorization()
        self.assertEqual(self.call(self.auditor, "POST", "/assurance/records", {"standard": "owasp-top10", "control_id": "A01", "authorization_id": auth, "status": "exception", "risk": "low", "impact": "x"}, 422).json()["detail"]["code"], "reason_needed")  # fmt: skip
        self.assertEqual(self.call(self.auditor, "POST", "/assurance/records", {"standard": "owasp-top10", "control_id": "A99", "authorization_id": auth, "status": "partly", "risk": "low"}, 422).json()["detail"]["code"], "unknown_control")  # fmt: skip

    # ---------- offline replays ----------

    def test_a_scenario_is_installed_run_and_judged_on_its_own_samples(self):
        board = self.call(self.blue, "GET", "/exercises", expect=200).json()
        self.assertTrue(board["synthetic"])
        self.assertGreaterEqual(len(board["scenarios"]), 10)
        bf = next(s for s in board["scenarios"] if s["id"] == "password-guessing")
        self.assertEqual(bf["state"], "no_rule")
        self.assertTrue(bf["read"], "the scenario's own rule parses")
        installer = next(p for r, p in self.people.items() if self.can(p, "automation", "configure"))  # fmt: skip
        self.call(installer, "POST", "/exercises/scenarios/password-guessing/rule", expect=201)  # fmt: skip
        self.call(installer, "POST", "/exercises/scenarios/password-guessing/rule", expect=409)  # fmt: skip
        runner = next(
            p for r, p in self.people.items() if self.can(p, "siem", "execute")
        )
        got = self.call(runner, "POST", "/exercises/scenarios/password-guessing/run", expect=200).json()  # fmt: skip
        self.assertEqual((got["tp"], got["fp"], got["fn"], got["tn"], got["no_telemetry"]), (2, 0, 0, 2, 0))  # fmt: skip
        self.assertTrue(got["passed"])
        self.assertIsNotNone(got["delay_seconds"])
        board = self.call(self.blue, "GET", "/exercises").json()
        done = next(s for s in board["scenarios"] if s["id"] == "password-guessing")
        self.assertEqual(done["state"], "passed")
        self.assertEqual((board["quality"]["precision"], board["quality"]["recall"]), (100.0, 100.0))  # fmt: skip

    def test_a_missing_field_is_not_a_miss_and_a_changed_rule_makes_the_run_outdated(
        self,
    ):
        installer = next(p for r, p in self.people.items() if self.can(p, "automation", "configure"))  # fmt: skip
        runner = next(
            p for r, p in self.people.items() if self.can(p, "siem", "execute")
        )
        # A scenario whose samples need process logs Nazar does not store: no telemetry, not a failure.
        self.call(installer, "POST", "/exercises/scenarios/admin-command-line/rule", expect=201)  # fmt: skip
        got = self.call(runner, "POST", "/exercises/scenarios/admin-command-line/run", expect=200).json()  # fmt: skip
        self.assertEqual(got["no_telemetry"], len(got["results"]))
        self.assertFalse(got["passed"])
        self.assertTrue(got["missing_fields"])
        # Approve a passing run, then change the rule: the approval and the pass no longer stand.
        self.call(installer, "POST", "/exercises/scenarios/port-scan/rule", expect=201)
        run = self.call(runner, "POST", "/exercises/scenarios/port-scan/run").json()
        approver = next(
            p for r, p in self.people.items() if self.can(p, "incidents", "resolve")
        )
        self.call(approver, "POST", f"/exercises/runs/{run['id']}/approve", {}, 204)
        self.call(approver, "POST", f"/exercises/runs/{run['id']}/approve", {}, 409)
        with connect_postgres() as c:
            c.execute("UPDATE detection_rules SET version = version + 1 WHERE org_id = %s AND scenario = 'port-scan'", (self.org,))  # fmt: skip
        state = next(s for s in self.call(self.blue, "GET", "/exercises").json()["scenarios"] if s["id"] == "port-scan")  # fmt: skip
        self.assertEqual(state["state"], "outdated")
        self.assertEqual(self.call(approver, "POST", f"/exercises/runs/{run['id']}/approve", {}, 409).json()["detail"]["code"], "run_not_valid")  # fmt: skip

    def test_a_passed_replay_can_prove_a_requirement_until_the_rule_changes(self):
        auth = self.authorization()
        installer = next(p for r, p in self.people.items() if self.can(p, "automation", "configure"))  # fmt: skip
        runner = next(
            p for r, p in self.people.items() if self.can(p, "siem", "execute")
        )
        self.call(installer, "POST", "/exercises/scenarios/public-service-exploit/rule", expect=201)  # fmt: skip
        run = self.call(runner, "POST", "/exercises/scenarios/public-service-exploit/run").json()  # fmt: skip
        self.assertTrue(run["passed"])
        rid = self.call(self.auditor, "POST", "/assurance/records", {"standard": "owasp-top10", "control_id": "A05", "authorization_id": auth, "status": "met", "risk": "high", "runs": [run["id"]], "subject": "Edge IPS"}, 201).json()["id"]  # fmt: skip
        approver = next(p for r, p in self.people.items() if p is not self.auditor and self.can(p, "redteam", "approve"))  # fmt: skip
        self.call(approver, "POST", f"/assurance/records/{rid}/approve", {}, 204)
        self.assertEqual(next(c for c in self.call(self.auditor, "GET", "/assurance/standards/owasp-top10").json()["controls"] if c["id"] == "A05")["standing"], "met")  # fmt: skip
        # The rule changes: the replay no longer speaks for it, so the requirement is outdated.
        with connect_postgres() as c:
            c.execute("UPDATE detection_rules SET version = version + 1 WHERE org_id = %s AND scenario = 'public-service-exploit'", (self.org,))  # fmt: skip
        self.assertEqual(next(c for c in self.call(self.auditor, "GET", "/assurance/standards/owasp-top10").json()["controls"] if c["id"] == "A05")["standing"], "outdated")  # fmt: skip

    # ---------- ATT&CK coverage ----------

    def test_only_a_proven_rule_counts_towards_attack_coverage(self):
        installer = next(p for r, p in self.people.items() if self.can(p, "automation", "configure"))  # fmt: skip
        runner = next(
            p for r, p in self.people.items() if self.can(p, "siem", "execute")
        )
        self.call(installer, "POST", "/exercises/scenarios/password-guessing/rule", expect=201)  # fmt: skip
        self.assertEqual(self.call(runner, "GET", "/exercises/attack").json()["techniques"], [], "a draft is no defence")  # fmt: skip
        with connect_postgres() as c:
            c.execute("UPDATE detection_rules SET state = 'active' WHERE org_id = %s", (self.org,))  # fmt: skip
        got = self.call(runner, "GET", "/exercises/attack", expect=200).json()
        t1110 = next((x for x in got["techniques"] if x["id"] == "T1110"), None)
        self.assertEqual(
            t1110["state"], "untested", "installed but not tested proves nothing"
        )
        self.assertEqual(got["proven"], 0)
        rule = self.call(runner, "GET", "/detections").json()["rules"][0]["id"]
        self.call(runner, "POST", f"/detections/{rule}/test", expect=200)
        self.assertEqual(self.call(runner, "GET", "/exercises/attack").json()["proven"], 1)  # fmt: skip
        layer = self.call(self.admin, "GET", "/exercises/navigator", expect=200)
        body = json.loads(layer.content)
        self.assertEqual(body["versions"]["layer"], "4.5")
        self.assertIn("domain", body)
        self.assertTrue(any(t["techniqueID"] == "T1110" for t in body["techniques"]))

    # ---------- borders ----------

    def test_another_organization_sees_none_of_the_records(self):
        auth = self.authorization()
        ev = self.evidence()
        self.call(self.auditor, "POST", "/assurance/records", {"standard": "owasp-top10", "control_id": "A01", "authorization_id": auth, "status": "met", "risk": "high", "evidence": [ev]}, 201)  # fmt: skip
        theirs = self.call(
            self.foreign, "GET", "/assurance/standards/owasp-top10"
        ).json()
        self.assertEqual(theirs["summary"]["met"], 0)
        self.assertTrue(all(not c["records"] for c in theirs["controls"]))


if __name__ == "__main__":
    unittest.main()
