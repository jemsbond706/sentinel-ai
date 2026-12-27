"""Purple Team Labs, the Detection Engineering Center and the IOC catalogue against the real database: roles, the
second-person approval, regression before publishing, rollback, the audit chain, retests, Red Team imports, STIX and
File Intelligence on upload. Every record is synthetic; nothing is sent to a sensor or the internet."""

import json
import unittest

from tests import test_live
from tests.test_live import LIVE
from tests.test_purple_lab import CALDERA, NMAP, SCRIPT

if LIVE:
    from sentinel_api.storage import connect_postgres

TABLES = (
    "rule_library_events",
    "rule_library_versions",
    "rule_library",
    "purple_runs",
    "purple_imports",
    "ioc_catalog",
    "malware_analyses",
)
SIGMA = """title: Lab scanner user agent (live test)
id: 4a7f0f3e-0c3e-4f61-9d0c-6f1f5b7a0001
status: experimental
logsource:
  category: webserver
detection:
  selection:
    http.user_agent|contains: Nazar-Lab-Scanner
  condition: selection
level: medium
tags:
  - attack.t1595.002
"""
NOISY = SIGMA.replace("Lab scanner user agent (live test)", "Any web request (live test)").replace("0001", "0002").replace("    http.user_agent|contains: Nazar-Lab-Scanner", "    http.method: GET")  # fmt: skip


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class PurpleLab(unittest.TestCase):
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.blue, cls.lead, cls.red = (
            cls.people["blue_team"],
            cls.people["soc_manager"],
            cls.people["red_team"],
        )
        cls.l1, cls.viewer = cls.people["soc_l1"], cls.people["viewer"]

    @classmethod
    def tearDownClass(cls):
        with connect_postgres() as c:
            for table in TABLES:
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s)", ([cls.org, cls.other],))  # fmt: skip
        test_live.Live.tearDownClass.__func__(cls)

    def setUp(self):
        with connect_postgres() as c:
            for table in TABLES:
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s)", ([self.org, self.other],))  # fmt: skip

    def draft(self, who=None, body=SIGMA, fmt="sigma"):
        return self.call(
            who or self.blue,
            "POST",
            "/rule-center/rules",
            {"format": fmt, "body": body},
            201,
        ).json()

    # ---------- rule centre ----------

    def test_rule_lifecycle_needs_a_second_person_and_a_passed_regression(self):
        self.call(
            self.l1,
            "POST",
            "/rule-center/rules",
            {"format": "sigma", "body": SIGMA},
            403,
        )
        rule = self.draft()
        self.assertEqual((rule["state"], rule["version"]), ("draft", 1))
        path = f"/rule-center/rules/{rule['id']}"
        self.call(
            self.blue, "POST", f"{path}/approve", {"note": ""}, 403
        )  # no approval right
        self.assertEqual(
            self.call(self.lead, "POST", f"{path}/approve", {"note": ""}, 409).json()[
                "detail"
            ]["code"],
            "regression_required",
        )
        test = self.call(self.blue, "POST", f"{path}/test", None, 200).json()
        self.assertTrue(test["passed"], test)
        self.assertGreater(test["tp"], 0)
        self.call(
            self.blue, "GET", f"{path}/download", None, 409
        )  # drafts are not downloadable
        self.assertEqual(
            self.call(self.lead, "POST", f"{path}/approve", {"note": "ok"}, 200).json()[
                "state"
            ],
            "published",
        )
        got = self.call(self.blue, "GET", f"{path}/download", None, 200)
        self.assertIn("Nazar-Lab-Scanner", got.text)
        # An edit is a new draft version; the approval stays with the old one.
        changed = self.call(
            self.blue,
            "PUT",
            path,
            {"body": SIGMA.replace("level: medium", "level: high"), "version": 1},
            200,
        ).json()
        self.assertEqual((changed["version"], changed["state"]), (2, "draft"))
        self.call(
            self.blue, "PUT", path, {"body": SIGMA, "version": 1}, 409
        )  # stale version
        diff = self.call(self.blue, "GET", f"{path}/diff?a=1&b=2", None, 200).json()
        self.assertTrue(any(line.startswith("+level: high") for line in diff["diff"]))
        back = self.call(
            self.blue, "POST", f"{path}/rollback", {"version": 1}, 200
        ).json()
        self.assertEqual((back["version"], back["state"]), (3, "draft"))
        detail = self.call(self.blue, "GET", path, None, 200).json()
        self.assertEqual([v["version"] for v in detail["versions"]], [3, 2, 1])
        self.assertEqual(detail["body"], SIGMA.strip())
        self.assertEqual(
            [e["action"] for e in detail["events"]],
            ["created", "tested", "approved", "edited", "rolled_back"],
        )
        self.assertTrue(
            self.call(self.blue, "GET", "/rule-center/audit", None, 200).json()[
                "intact"
            ]
        )

    def test_nobody_approves_own_work_and_noisy_rules_fail_regression(self):
        own = self.draft(self.lead)
        self.call(self.blue, "POST", f"/rule-center/rules/{own['id']}/test", None, 200)
        self.assertEqual(
            self.call(
                self.lead,
                "POST",
                f"/rule-center/rules/{own['id']}/approve",
                {"note": ""},
                409,
            ).json()["detail"]["code"],
            "own_work",
        )
        noisy = self.draft(body=NOISY)
        result = self.call(
            self.blue, "POST", f"/rule-center/rules/{noisy['id']}/test", None, 200
        ).json()
        self.assertFalse(result["passed"])
        self.assertEqual(result["reason"], "false_positive")

    def test_invalid_rules_and_other_tenants(self):
        self.call(
            self.blue,
            "POST",
            "/rule-center/rules",
            {"format": "wazuh", "body": '<!DOCTYPE x [<!ENTITY a "b">]><group/>'},
            422,
        )
        check = self.call(
            self.blue,
            "POST",
            "/rule-center/validate",
            {"format": "sigma", "body": SIGMA},
            200,
        ).json()
        self.assertTrue(check["ok"])
        self.assertTrue(any(b["status"] == "not_converted" for b in check["backends"]))
        rule = self.draft()
        self.call(self.foreign, "GET", f"/rule-center/rules/{rule['id']}", None, 404)
        self.call(
            self.foreign, "POST", f"/rule-center/rules/{rule['id']}/test", None, 404
        )
        self.assertEqual(
            self.call(self.foreign, "GET", "/rule-center", None, 200).json()["total"], 0
        )

    def test_bundle_round_trip_imports_drafts_only(self):
        self.draft()
        bundle = json.loads(
            self.call(self.blue, "GET", "/rule-center/export", None, 200).text
        )
        self.assertEqual(len(bundle["rules"]), 1)
        again = self.call(
            self.blue,
            "POST",
            "/rule-center/import",
            {"nazar_rules": 1, "rules": bundle["rules"]},
            201,
        ).json()
        self.assertEqual(again["refused"][0]["reason"], "duplicate")
        other = self.call(
            self.foreign,
            "POST",
            "/rule-center/import",
            {"nazar_rules": 1, "rules": bundle["rules"]},
            201,
        ).json()
        self.assertEqual(len(other["created"]), 1)
        rules = self.call(self.foreign, "GET", "/rule-center", None, 200).json()[
            "rules"
        ]
        self.assertEqual(
            [(r["state"], r["origin"]) for r in rules], [("draft", "import")]
        )

    # ---------- purple lab ----------

    def test_replay_retest_report_and_assistant(self):
        self.call(
            self.red,
            "POST",
            "/purple-lab/scenarios/suspicious-web-server/runs",
            {},
            403,
        )
        self.call(self.blue, "POST", "/purple-lab/scenarios/nope/runs", {}, 404)
        full = self.call(
            self.blue,
            "POST",
            "/purple-lab/scenarios/suspicious-web-server/runs",
            {},
            201,
        ).json()
        self.assertEqual(full["scorecard"]["detection_coverage"], 1.0)
        self.assertIsNone(full["retest"])
        blind = self.call(
            self.blue,
            "POST",
            "/purple-lab/scenarios/suspicious-web-server/runs",
            {"skip_sources": ["auditd"]},
            201,
        ).json()
        self.assertEqual(blind["retest"]["result"], "regressed")
        self.assertEqual(blind["previous_id"], full["id"])
        runs = self.call(self.viewer, "GET", "/purple-lab/runs", None, 200).json()
        self.assertEqual(runs["total"], 2)
        fn = next(r for r in blind["timeline"] if r["outcome"] == "fn")
        why = self.call(
            self.blue,
            "GET",
            f"/purple-lab/runs/{blind['id']}/explain?evidence_id={fn['evidence_id']}",
            None,
            200,
        ).json()
        self.assertFalse(why["confirmed"])
        pdf = self.call(
            self.blue,
            "GET",
            f"/purple-lab/runs/{full['id']}/report?format=pdf",
            None,
            200,
        )
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        csv = self.call(
            self.blue,
            "GET",
            f"/purple-lab/runs/{full['id']}/report?format=csv",
            None,
            200,
        )
        self.assertIn("synthetic", csv.text)
        aid = self.call(
            self.blue, "GET", f"/purple-lab/runs/{blind['id']}/assistant", None, 200
        ).json()
        self.assertTrue(any("persistence" in a for a in aid["telemetry"]))
        self.call(self.foreign, "GET", f"/purple-lab/runs/{full['id']}", None, 404)
        cells = self.call(self.blue, "GET", "/purple-lab/coverage", None, 200).json()[
            "cells"
        ]
        self.assertEqual(
            {c["state"] for c in cells if c["stage"] == "persistence"}, {"missed"}
        )

    def test_published_rules_join_the_replay_and_assistant_drafts_stay_drafts(self):
        run = self.call(self.blue, "POST", "/purple-lab/scenarios/suspicious-web-server/runs", {"exclude_rules": ["wazuh:wazuh/local_rules.xml", "correlation:nazar/web-chain.json", "sigma:sigma/nazar_lab_web_shell_exec.yml"]}, 201).json()  # fmt: skip
        self.assertLess(run["scorecard"]["recall"], 1.0)
        aid = self.call(
            self.blue, "GET", f"/purple-lab/runs/{run['id']}/assistant", None, 200
        ).json()
        stage = aid["proposals"][0]["stage"]
        self.call(
            self.viewer,
            "POST",
            f"/purple-lab/runs/{run['id']}/drafts",
            {"stage": stage},
            403,
        )
        saved = self.call(
            self.blue,
            "POST",
            f"/purple-lab/runs/{run['id']}/drafts",
            {"stage": stage},
            201,
        ).json()
        rule = self.call(
            self.blue, "GET", f"/rule-center/rules/{saved['id']}", None, 200
        ).json()
        self.assertEqual((rule["state"], rule["origin"]), ("draft", "ai"))
        # A draft does not join the replay; once published by another person it does.
        again = self.call(self.blue, "POST", "/purple-lab/scenarios/suspicious-web-server/runs", {"exclude_rules": ["wazuh:wazuh/local_rules.xml", "correlation:nazar/web-chain.json", "sigma:sigma/nazar_lab_web_shell_exec.yml"]}, 201).json()  # fmt: skip
        self.assertEqual(again["scorecard"]["recall"], run["scorecard"]["recall"])
        self.call(
            self.blue, "POST", f"/rule-center/rules/{saved['id']}/test", None, 200
        )
        self.call(
            self.lead,
            "POST",
            f"/rule-center/rules/{saved['id']}/approve",
            {"note": ""},
            200,
        )
        fixed = self.call(self.blue, "POST", "/purple-lab/scenarios/suspicious-web-server/runs", {"exclude_rules": ["wazuh:wazuh/local_rules.xml", "correlation:nazar/web-chain.json", "sigma:sigma/nazar_lab_web_shell_exec.yml"]}, 201).json()  # fmt: skip
        self.assertGreater(fixed["scorecard"]["recall"], run["scorecard"]["recall"])
        self.assertEqual(fixed["retest"]["result"], "improved")

    def test_red_team_reports_become_a_blue_team_hand_off(self):
        self.call(
            self.blue,
            "POST",
            "/purple-lab/imports",
            {"format": "nmap", "name": "scan", "text": NMAP},
            403,
        )
        got = self.call(
            self.red,
            "POST",
            "/purple-lab/imports",
            {"format": "nmap", "name": "scan", "text": NMAP},
            201,
        ).json()
        self.assertEqual(got["techniques"], ["T1046"])
        self.call(
            self.red,
            "POST",
            "/purple-lab/imports",
            {"format": "nmap", "name": "scan", "text": NMAP},
            409,
        )
        self.call(
            self.red,
            "POST",
            "/purple-lab/imports",
            {"format": "nmap", "name": "bad", "text": "<x/>"},
            422,
        )
        op = self.call(
            self.red,
            "POST",
            "/purple-lab/imports",
            {"format": "caldera", "name": "op", "text": CALDERA},
            201,
        ).json()
        hand = self.call(
            self.blue, "GET", f"/purple-lab/imports/{op['id']}/handoff", None, 200
        ).json()
        self.assertEqual(
            hand["techniques"],
            [{"technique": "T1033", "rules": [], "published": 0, "state": "gap"}],
        )
        self.assertNotIn("whoami", json.dumps(hand))
        self.call(
            self.foreign, "GET", f"/purple-lab/imports/{op['id']}/handoff", None, 404
        )

    # ---------- IOC catalogue ----------

    def test_iocs_and_stix(self):
        made = self.call(
            self.blue,
            "POST",
            "/ioc-catalog",
            {
                "type": "domain",
                "value": "Lab.Example",
                "note": "lab",
                "synthetic": True,
            },
            201,
        ).json()
        self.assertTrue(made["created"])
        self.assertFalse(
            self.call(
                self.blue,
                "POST",
                "/ioc-catalog",
                {"type": "domain", "value": "lab.example"},
                201,
            ).json()["created"]
        )
        self.call(
            self.blue, "POST", "/ioc-catalog", {"type": "ip", "value": "not-an-ip"}, 422
        )
        self.call(
            self.l1, "PUT", f"/ioc-catalog/{made['id']}", {"confidence": "high"}, 200
        )
        bundle = json.loads(
            self.call(self.blue, "GET", "/ioc-catalog/export.stix.json", None, 200).text
        )
        self.assertEqual(
            bundle["objects"][0]["pattern"], "[domain-name:value = 'lab.example']"
        )
        self.assertEqual(bundle["objects"][0]["confidence"], 85)
        into = self.call(
            self.foreign, "POST", "/ioc-catalog/import", {"bundle": bundle}, 201
        ).json()
        self.assertEqual(into["created"], 1)
        self.call(self.blue, "DELETE", f"/ioc-catalog/{made['id']}", None, 403)
        self.call(self.foreign, "DELETE", f"/ioc-catalog/{made['id']}", None, 404)
        self.call(self.admin, "DELETE", f"/ioc-catalog/{made['id']}", None, 204)

    def test_ioc_incident_must_belong_to_the_organization(self):
        with connect_postgres() as c:
            mine = c.execute("SELECT id FROM incidents WHERE org_id = %s LIMIT 1", (self.org,)).fetchone()[0]  # fmt: skip
            theirs = c.execute("SELECT id FROM incidents WHERE org_id = %s LIMIT 1", (self.other,)).fetchone()[0]  # fmt: skip
        ioc = {"type": "ip", "value": "198.51.100.77", "synthetic": True}
        refused = self.call(self.blue, "POST", "/ioc-catalog", {**ioc, "incident_id": str(theirs)}, 422).json()  # fmt: skip
        self.assertEqual(refused["detail"]["code"], "incident_not_found")
        made = self.call(self.blue, "POST", "/ioc-catalog", {**ioc, "incident_id": str(mine)}, 201).json()  # fmt: skip
        self.call(self.blue, "PUT", f"/ioc-catalog/{made['id']}", {"incident_id": str(theirs)}, 422)  # fmt: skip
        self.call(self.blue, "PUT", f"/ioc-catalog/{made['id']}", {"note": None}, 422)
        self.call(self.blue, "POST", "/ioc-catalog", {**ioc, "note": "a\u0000b"}, 422)

    def test_upload_matches_the_catalogue_and_review_falls_back_to_rules(self):
        self.call(self.blue, "POST", "/ioc-catalog", {"type": "domain", "value": "api.telegram.org", "synthetic": True}, 201)  # fmt: skip
        r = self.client.post("/malware/analyze?name=a.sh", content=SCRIPT, headers=self.blue["h"])  # fmt: skip
        self.assertEqual(r.status_code, 201, r.text[:300])
        analysis = r.json()["id"]
        report = self.call(self.blue, "GET", f"/malware/{analysis}", None, 200).json()["report"]  # fmt: skip
        self.assertEqual(
            [m["value"] for m in report["ioc_matches"]], ["api.telegram.org"]
        )
        self.assertIn("ioc_catalog_match", {i["code"] for i in report["indicators"]})
        self.assertIn(report["clamav"]["status"], ("not_configured", "unavailable"))
        self.assertEqual(report["intel"]["deep"]["script"]["language"], "bash")
        # No model is configured in the test stack: the rules' view comes back, named as such.
        got = self.call(
            self.blue, "POST", f"/malware/{analysis}/review", None, 200
        ).json()
        self.assertEqual(got["engine"], "rules")
        self.assertTrue(got["fallback_reason"])
        self.assertEqual(got["transfer"]["status"], "not_confirmed")
        stored = self.call(self.blue, "GET", f"/malware/{analysis}", None, 200).json()["report"]  # fmt: skip
        self.assertEqual(stored["ai_review"]["engine"], "rules")
        self.call(self.foreign, "POST", f"/malware/{analysis}/review", None, 404)

    # ---------- File Intelligence on upload ----------

    def test_upload_gets_file_intelligence_and_organization_yara(self):
        yara = 'rule live_lab_staging {\n strings:\n  $a = "tar czf /tmp/"\n  $b = "curl -s -"\n condition:\n  $a and $b\n}'
        rule = self.draft(body=yara, fmt="yara")
        path = f"/rule-center/rules/{rule['id']}"
        # The inert sample corpus: one attack-labelled sample matches and no benign one, so it may be published.
        tested = self.call(self.blue, "POST", f"{path}/test", None, 200).json()
        self.assertEqual((tested["passed"], tested["tp"], tested["fp"]), (True, 1, 0))
        self.call(self.lead, "POST", f"{path}/approve", {"note": ""}, 200)
        r = self.client.post(
            "/malware/analyze?name=a.sh", content=SCRIPT, headers=self.blue["h"]
        )
        self.assertEqual(r.status_code, 201, r.text[:300])
        report = self.call(
            self.blue, "GET", f"/malware/{r.json()['id']}", None, 200
        ).json()["report"]
        self.assertEqual(report["intel"]["true_type"], "script:bash")
        self.assertEqual(
            report["intel"]["conclusion"]["claims"]["confirmed_by_monitoring"], 0
        )
        self.assertIn(
            {
                "rule": "live_lab_staging",
                "origin": "organization",
                "matched": True,
                "strings": ["$a", "$b"],
                "status": "evaluated",
            },
            report["yara"],
        )
        self.assertTrue(any(i["code"] == "yara_match" for i in report["indicators"]))


if __name__ == "__main__":
    unittest.main()
