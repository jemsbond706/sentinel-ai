"""Attached SOCs and control assessment against a real PostgreSQL: two synthetic SOCs with their zones, the engine's
verdicts, the score, two-person decisions, corrective actions, exceptions, signed summaries and who sees what.
Synthetic records of this test only; no device is reached and nothing here is a real organization."""

import copy
import unittest
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from tests import test_live
from tests.test_live import LIVE

if LIVE:
    from sentinel_api import agent_handlers, grc, grc_policy
    from sentinel_api.storage import connect_owner as connect_postgres

TABLES = ("grc_sync", "grc_exceptions", "grc_findings", "grc_attestations", "grc_applicability", "grc_results", "grc_runs", "grc_assignments", "grc_profiles", "grc_units",
          "cc_task_events", "cc_tasks", "cc_audit", "cc_control")  # fmt: skip
BASE = "/command-center/grc"
T = {"uz": "Sinov nazorati", "ru": "Тестовый контроль", "en": "Test control"}
MON = {
    "id": "MON-01",
    "domain": 1,
    "title": T,
    "method": "AUTOMATED",
    "check": "monitoring_coverage",
    "level": "unit",
    "severity": "high",
}
ACC = {
    "id": "ACC-01",
    "domain": 3,
    "title": T,
    "method": "AUTOMATED",
    "check": "expired_accounts",
    "level": "root",
}
MAN = {"id": "MAN-01", "domain": 22, "title": T, "method": "MANUAL", "level": "unit"}
UNDECIDED = (
    "PARTIAL",
    "UNKNOWN",
    "STALE",
    "NOT_ASSESSED",
    "ERROR",
    "MANUAL_REVIEW_REQUIRED",
)


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class ControlAssessment(unittest.TestCase):
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.second = cls.person("org_admin")
        cls.manager, cls.director = cls.people["soc_manager"], cls.people["director"]
        cls.at_far = cls.person("soc_manager", units=[cls.far])
        cls.at_branch = cls.person("soc_manager", units=[cls.branch, cls.team])
        cls.unwatched = uuid4()
        with connect_postgres() as c:
            # A device in Samarkand nobody watches: the one real deviation of this test.
            c.execute("INSERT INTO assets (org_id, id, name, address, kind, unit_id) VALUES (%s, %s, 'samarkand-new', '192.0.2.9', 'server', %s)", (cls.org, cls.unwatched, cls.far))  # fmt: skip

    @classmethod
    def wipe(cls):
        with connect_postgres() as c:
            for table in TABLES:
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s::uuid[])", ([str(cls.org), str(cls.other)],))  # fmt: skip
            c.execute("DELETE FROM monitoring_samples WHERE org_id = %s AND asset_id = %s", (cls.org, cls.unwatched))  # fmt: skip

    @classmethod
    def tearDownClass(cls):
        cls.wipe()
        test_live.Live.tearDownClass.__func__(cls)

    def setUp(self):
        self.wipe()

    # ---------- helpers ----------

    def code(self, response) -> str:
        return response.json()["detail"]["code"]

    def get(self, path, who=None, expect=200):
        return self.call(
            who or self.admin, "GET", f"{BASE}{path}", expect=expect
        ).json()

    def post(self, path, body=None, who=None, expect=200):
        return self.call(who or self.admin, "POST", f"{BASE}{path}", body, expect)

    def profile(self, key="base", controls=(MON, ACC, MAN), active=True) -> dict:
        made = self.post("/profiles", {"key": key, "title": "Synthetic baseline", "framework": "TEST", "controls": list(controls)}, expect=201).json()  # fmt: skip
        if active:
            self.post(
                f"/profiles/{made['id']}/review", {"note": "Read through"}, self.second
            )
            self.post(
                f"/profiles/{made['id']}/approve", {"note": "Approved"}, self.second
            )
            self.post(f"/profiles/{made['id']}/state", {"state": "active"})
        return made

    def unit(
        self, code, kind="soc", parent=None, org_unit=None, mode="local", **more
    ) -> str:
        body = {"kind": kind, "code": code, "name": f"Synthetic {code}", "parent_id": parent, "owner": "CISO office", "lead": "Head of SOC", "authorization_ref": "Order 12",
                "org_unit_id": str(org_unit) if org_unit else None, "mode": mode, "demo": True, **more}  # fmt: skip
        return self.post("/units", body, expect=201).json()["id"]

    def assign(self, profile_id, unit_id=None) -> str:
        return self.post("/assignments", {"profile_id": profile_id, "unit_id": unit_id}, expect=201).json()["id"]  # fmt: skip

    def activate(self, unit_id) -> None:
        self.post(
            f"/units/{unit_id}/state",
            {"state": "active", "reason": "Onboarding finished"},
        )

    def federation(self) -> dict:
        """Two SOCs, each with a site and a zone, one profile over all of them and over the organization."""
        p = self.profile()
        ids = {"profile": p["id"]}
        ids["SOC-A"] = self.unit("SOC-A", org_unit=self.branch)
        ids["SOC-B"] = self.unit("SOC-B", org_unit=self.far)
        ids["SITE-A"] = self.unit("SITE-A", "site", ids["SOC-A"])
        ids["SITE-B"] = self.unit("SITE-B", "site", ids["SOC-B"])
        ids["ZONE-A1"] = self.unit("ZONE-A1", "zone", ids["SITE-A"], org_unit=self.team)
        ids["ZONE-B1"] = self.unit(
            "ZONE-B1", "zone", ids["SITE-B"]
        )  # tied to no part of the organization
        ids["a:ORG"] = self.assign(p["id"])
        for code in ("SOC-A", "SOC-B", "ZONE-A1", "ZONE-B1"):
            ids[f"a:{code}"] = self.assign(p["id"], ids[code])
            self.activate(ids[code])
        return ids

    def assess(self, who=None, expect=200):
        return self.post("/assessments", who=who or self.manager, expect=expect)

    def verdicts(self, who=None) -> dict:
        return {(r["unit"]["code"], r["control"]["id"]): r["verdict"] for r in self.get("/controls?lang=en", who)["controls"]}  # fmt: skip

    def finding(self, unit, control="MON-01") -> dict:
        return next(f for f in self.get("/findings?lang=en")["findings"] if (f["unit"]["code"], f["control"]) == (unit, control))  # fmt: skip

    def watch(self, on: bool) -> None:
        with connect_postgres() as c:
            c.execute("DELETE FROM monitoring_samples WHERE org_id = %s AND asset_id = %s", (self.org, self.unwatched))  # fmt: skip
            if on:
                c.execute("INSERT INTO monitoring_samples (org_id, asset_id, reachable, latency_ms) VALUES (%s, %s, true, 5)", (self.org, self.unwatched))  # fmt: skip

    # ---------- profiles: a draft is nothing until two people stood behind it ----------

    def test_a_profile_is_reviewed_and_approved_by_another_person_and_sealed(self):
        self.assertEqual(self.code(self.post("/profiles", {"key": "bad", "title": "Bad", "controls": [{**MON, "check": "rm -rf /"}]}, expect=422)), "unknown_check")  # fmt: skip
        self.assertEqual(self.code(self.post("/profiles", {"key": "bad", "title": "Bad", "controls": [{**MON, "script": "curl x | sh"}]}, expect=422)), "unknown_field")  # fmt: skip
        self.assertEqual(self.code(self.post("/profiles", {"key": "bad", "title": "Bad", "controls": [{**MON, "params": {"sql": "DROP TABLE assets"}}]}, expect=422)), "bad_params")  # fmt: skip
        made = self.profile(active=False)
        pid = made["id"]
        self.assertEqual(
            (made["state"], made["version"], made["controls"]), ("draft", 1, 3)
        )
        soc = self.unit("SOC-A", org_unit=self.branch)
        # Nothing is assigned or switched on before approval.
        self.assertEqual(self.code(self.post("/assignments", {"profile_id": pid, "unit_id": soc}, expect=409)), "profile_not_approved")  # fmt: skip
        self.assertEqual(self.code(self.post(f"/profiles/{pid}/state", {"state": "active"}, expect=409)), "bad_transition")  # fmt: skip
        gaps = self.post(
            f"/units/{soc}/state",
            {"state": "active", "reason": "Too early"},
            expect=409,
        ).json()["detail"]
        self.assertEqual(
            (gaps["code"], gaps["gaps"]),
            ("onboarding_incomplete", ["no_profile_assigned"]),
        )
        # The author cannot review or approve their own profile; a role without the right cannot either.
        self.assertEqual(self.code(self.post(f"/profiles/{pid}/review", {"note": "Looks fine"}, expect=403)), "own_request")  # fmt: skip
        self.post(
            f"/profiles/{pid}/review",
            {"note": "Looks fine"},
            self.people["viewer"],
            expect=403,
        )
        self.assertEqual(self.code(self.post(f"/profiles/{pid}/approve", {"note": "Skip review"}, self.second, expect=409)), "bad_transition")  # fmt: skip
        self.post(f"/profiles/{pid}/review", {"note": "Read through"}, self.second)
        self.assertEqual(
            self.code(
                self.post(f"/profiles/{pid}/approve", {"note": "Mine"}, expect=403)
            ),
            "own_request",
        )
        self.post(f"/profiles/{pid}/approve", {"note": "Approved"}, self.second)
        shown = self.get(f"/profiles/{pid}?lang=en")
        self.assertEqual((shown["state"], shown["seal_intact"], shown["approved_by"], shown["created_by"]), ("approved", True, self.second["name"], self.admin["name"]))  # fmt: skip
        self.assertEqual(
            [i["domain_name"] for i in shown["items"]][0], "Asset inventory"
        )
        self.post(f"/profiles/{pid}/state", {"state": "active"})
        self.assign(pid, soc)
        self.activate(soc)
        # Content changed behind the approval is found: the seal no longer fits and the profile cannot be switched on.
        self.post(f"/profiles/{pid}/state", {"state": "suspended"})
        with connect_postgres() as c:
            c.execute("UPDATE grc_profiles SET controls = jsonb_set(controls, '{0,params,max_age_minutes}', '10080') WHERE org_id = %s AND id = %s", (self.org, pid))  # fmt: skip
        self.assertEqual(self.get(f"/profiles/{pid}")["seal_intact"], False)
        self.assertEqual(self.code(self.post(f"/profiles/{pid}/state", {"state": "active"}, expect=409)), "seal_invalid")  # fmt: skip
        # A second version is a new draft; the first one keeps its number.
        again = self.profile(active=False)
        self.assertEqual((again["version"], again["state"]), (2, "draft"))
        self.assertEqual(
            self.get(f"/profiles/{again['id']}")["changes"]["changed"], ["MON-01"]
        )
        # The sample shipped with Nazar is a draft marked DEMO, not something already in force.
        sample = self.post("/profiles/sample", expect=201).json()
        listed = {p["id"]: p for p in self.get("/profiles")["profiles"]}
        self.assertEqual((listed[sample["id"]]["state"], listed[sample["id"]]["demo"], listed[sample["id"]]["domains"]), ("draft", True, 26))  # fmt: skip
        self.assertEqual(len(self.get("/checks?lang=uz")["checks"]), 15)

    # ---------- the registry ----------

    def test_the_registry_keeps_its_shape(self):
        soc = self.unit("SOC-A", org_unit=self.branch)
        self.assertEqual(self.code(self.post("/units", {"kind": "soc", "code": "SOC-A", "name": "Twice"}, expect=409)), "code_taken")  # fmt: skip
        self.assertEqual(self.code(self.post("/units", {"kind": "zone", "code": "Z-1", "name": "Zone", "parent_id": soc}, expect=422)), "bad_parent")  # fmt: skip
        self.assertEqual(self.code(self.post("/units", {"kind": "site", "code": "S-1", "name": "Site"}, expect=422)), "bad_parent")  # fmt: skip
        self.assertEqual(self.code(self.post("/units", {"kind": "soc", "code": "SOC-X", "name": "Other", "org_unit_id": str(uuid4())}, expect=422)), "org_unit_not_found")  # fmt: skip
        self.assertEqual(self.code(self.post("/units", {"kind": "soc", "code": "SOC-R", "name": "Remote", "mode": "remote", "org_unit_id": str(self.far)}, expect=422)), "remote_has_no_local_scope")  # fmt: skip
        self.post(
            "/units",
            {"kind": "soc", "code": "soc lower", "name": "Bad code"},
            expect=422,
        )
        for who in (self.manager, self.director, self.people["viewer"]):
            self.post(
                "/units",
                {"kind": "soc", "code": "SOC-N", "name": "No right"},
                who,
                expect=403,
            )
        found = self.get("/units")["units"]
        self.assertEqual([(u["code"], u["state"], u["link"], u["demo"], u["org_unit"]) for u in found], [("SOC-A", "onboarding", "NOT_CONNECTED", True, "Bukhara")])  # fmt: skip
        self.assertEqual(found[0]["gaps"], ["no_profile_assigned"])
        # What a unit is cannot be edited into something else.
        body = {
            "kind": "soc",
            "code": "SOC-Z",
            "name": "Renamed",
            "org_unit_id": str(self.branch),
        }
        self.assertEqual(
            self.code(self.call(self.admin, "PUT", f"{BASE}/units/{soc}", body, 409)),
            "identity_is_fixed",
        )
        self.call(
            self.admin,
            "PUT",
            f"{BASE}/units/{soc}",
            {**body, "code": "SOC-A", "owner": "New owner"},
            204,
        )
        self.assertEqual(self.get("/units")["units"][0]["owner"], "New owner")
        self.call(
            self.foreign, "PUT", f"{BASE}/units/{soc}", {**body, "code": "SOC-A"}, 404
        )
        self.assertEqual(self.get("/units", self.foreign)["units"], [])

    # ---------- two SOCs, two zones: verdicts, the score and who sees what ----------

    def test_two_socs_are_judged_apart_and_counted_the_same_everywhere(self):
        ids = self.federation()
        self.assess(self.people["viewer"], expect=403)
        self.assess(self.director, expect=403)
        done = self.assess().json()
        self.assertEqual(done["instances"], 11)
        found = self.verdicts()
        self.assertEqual(found, {
            ("ORG", "MON-01"): "FAIL", ("ORG", "ACC-01"): "PASS", ("ORG", "MAN-01"): "MANUAL_REVIEW_REQUIRED",
            ("SOC-A", "MON-01"): "PASS", ("SOC-A", "MAN-01"): "MANUAL_REVIEW_REQUIRED",
            ("SOC-B", "MON-01"): "FAIL", ("SOC-B", "MAN-01"): "MANUAL_REVIEW_REQUIRED",
            ("ZONE-A1", "MON-01"): "PASS", ("ZONE-A1", "MAN-01"): "MANUAL_REVIEW_REQUIRED",
            # A zone tied to no part of the organization: its devices are not known, so nothing is claimed.
            ("ZONE-B1", "MON-01"): "UNKNOWN", ("ZONE-B1", "MAN-01"): "MANUAL_REVIEW_REQUIRED",
        })  # fmt: skip
        overview = self.get("/overview?lang=en")
        score = overview["score"]
        self.assertEqual(
            (score["applicable"], score["decisive"], score["undecided"]), (11, 5, 6)
        )
        self.assertEqual(
            (
                score["counts"]["PASS"],
                score["counts"]["FAIL"],
                score["counts"]["UNKNOWN"],
                score["counts"]["MANUAL_REVIEW_REQUIRED"],
            ),
            (3, 2, 1, 5),
        )
        self.assertEqual(
            (score["coverage"], score["pass_of_decisive"], score["verified_pass"]),
            (45.5, 60.0, 27.3),
        )
        self.assertEqual(overview["demo"], True)
        # The same picture everywhere: the list, the run's own summary, the head's conclusion and the export.
        listed = self.get("/controls")
        self.assertEqual(listed["score"], score)
        self.assertEqual(done["summary"], score)
        self.assertEqual(self.get("/report?lang=en")["score"], score)
        exported = self.get("/export/assessment-results", self.people["ciso"])
        result = exported["assessment-results"]["results"][0]
        self.assertEqual(result["score"], score)
        for verdict, n in score["counts"].items():
            self.assertEqual(
                sum(1 for o in result["observations"] if o["status"] == verdict),
                n,
                verdict,
            )
        self.assertEqual(len(result["poam"]), 3)
        self.assertIn("not a certificate", " ".join(exported["limitations"]))
        self.get("/export/assessment-results", self.director, expect=403)
        self.get("/export/assessment-results", self.people["viewer"], expect=403)
        by_unit = {u["code"]: u["score"] for u in overview["units"]}
        self.assertEqual(
            (
                by_unit["SOC-A"]["counts"]["PASS"],
                by_unit["SOC-B"]["counts"]["FAIL"],
                by_unit["ZONE-B1"]["coverage"],
            ),
            (1, 1, 0.0),
        )
        # A domain with no control has nothing to divide: N/A, never 100%.
        empty = next(d for d in overview["domains"] if d["domain"] == 9)["score"]
        self.assertEqual(
            (
                empty["applicable"],
                empty["coverage"],
                empty["pass_of_decisive"],
                empty["verified_pass"],
            ),
            (0, None, None, None),
        )
        self.assertEqual({u["code"]: u["link"] for u in self.get("/units")["units"]}, {"SOC-A": "CONNECTED", "SOC-B": "CONNECTED", "SITE-A": "NOT_CONNECTED", "SITE-B": "NOT_CONNECTED", "ZONE-A1": "CONNECTED", "ZONE-B1": "CONNECTED"})  # fmt: skip
        # The detail says what was expected, what was seen and on which records.
        detail = self.get(f"/controls/{ids['a:SOC-B']}/MON-01?lang=en")
        self.assertEqual(
            (
                detail["verdict"],
                detail["result"]["reason"],
                detail["result"]["observed"]["unwatched"],
                detail["result"]["population"],
            ),
            ("FAIL", "devices_not_watched", 1, 2),
        )
        self.assertEqual(
            [e["label"] for e in detail["result"]["evidence"]], ["samarkand-new"]
        )
        self.assertEqual(
            (
                detail["finding"]["kind"],
                detail["finding"]["state"],
                detail["finding"]["severity"],
            ),
            ("deviation", "OPEN", "high"),
        )
        self.assertEqual(
            self.get(f"/controls/{ids['a:ZONE-B1']}/MON-01?lang=en")["result"][
                "reason"
            ],
            "scope_not_mapped",
        )
        self.get(f"/controls/{ids['a:SOC-B']}/NONE-99", expect=404)
        # One deviation is one corrective action however often it is seen again.
        kinds = sorted(
            (f["unit"]["code"], f["kind"]) for f in self.get("/findings")["findings"]
        )
        self.assertEqual(
            kinds,
            [("ORG", "deviation"), ("SOC-B", "deviation"), ("ZONE-B1", "evidence")],
        )
        self.assess()
        self.assertEqual(len(self.get("/findings")["findings"]), 3)
        self.assertEqual(
            len(self.get(f"/controls/{ids['a:SOC-B']}/MON-01")["history"]), 2
        )
        self.assertEqual(self.verdicts(), found)

        # ----- a person given Samarkand sees SOC-B and what stands under it, and nothing of SOC-A or the whole
        far = self.get("/units", self.at_far)
        self.assertEqual(
            (sorted(u["code"] for u in far["units"]), far["scoped"]),
            (["SITE-B", "SOC-B", "ZONE-B1"], True),
        )
        self.assertEqual(
            set(self.verdicts(self.at_far)),
            {
                ("SOC-B", "MON-01"),
                ("SOC-B", "MAN-01"),
                ("ZONE-B1", "MON-01"),
                ("ZONE-B1", "MAN-01"),
            },
        )
        self.assertEqual(
            set(self.verdicts(self.at_branch)),
            {
                ("SOC-A", "MON-01"),
                ("SOC-A", "MAN-01"),
                ("ZONE-A1", "MON-01"),
                ("ZONE-A1", "MAN-01"),
            },
        )
        for path in (
            "/overview?lang=en",
            "/controls?lang=en",
            "/findings?lang=en",
            "/report?lang=en",
            "/units",
            "/assignments",
            "/effectiveness?lang=en",
        ):
            text = self.call(self.at_far, "GET", f"{BASE}{path}", expect=200).text
            self.assertNotIn("SOC-A", text, path)
            self.assertNotIn("ZONE-A1", text, path)
            self.assertNotIn("bukhara", text.lower(), path)
            self.assertNotIn(
                "SOC-B",
                self.call(self.at_branch, "GET", f"{BASE}{path}", expect=200).text,
                path,
            )
        self.assertEqual(self.get("/overview", self.at_far)["score"]["applicable"], 4)
        self.assertEqual(
            (
                self.get("/overview", self.at_far)["waiting"],
                self.get("/overview", self.at_far)["last_run"],
            ),
            (None, None),
        )
        self.assertIn(
            "only the units given to you",
            " ".join(self.get("/report?lang=en", self.at_far)["sections"][-1]["lines"]),
        )
        self.get(f"/controls/{ids['a:SOC-A']}/MON-01", self.at_far, expect=404)
        self.get(f"/controls/{ids['a:ORG']}/ACC-01", self.at_far, expect=404)
        self.get(f"/controls/{ids['a:SOC-B']}/MON-01", self.at_far)
        # Such a person reads; changing and deciding belongs to those who answer for the whole.
        for method, path, body in (("POST", "/assessments", None), ("POST", "/attestations", {"assignment_id": ids["a:SOC-B"], "control": "MAN-01", "statement": "It is in place", "evidence_ref": "DOC-1", "valid_days": 30}),
                                   ("GET", "/assessments", None), ("GET", "/attestations", None)):  # fmt: skip
            self.assertEqual(
                self.code(self.call(self.at_far, method, f"{BASE}{path}", body, 403)),
                "scope_not_supported",
                path,
            )
        # ----- another organization sees none of it
        self.assertEqual(self.get("/controls", self.foreign)["controls"], [])
        self.assertEqual(self.get("/overview", self.foreign)["score"]["applicable"], 0)
        self.get(f"/controls/{ids['a:SOC-B']}/MON-01", self.foreign, expect=404)
        self.call(
            self.foreign,
            "PUT",
            f"{BASE}/findings/{self.finding('SOC-B')['id']}",
            {"owner": "Them"},
            404,
        )
        self.post(
            "/assignments",
            {"profile_id": ids["profile"], "unit_id": None},
            self.foreign,
            expect=404,
        )
        self.get("/overview", self.people["guest"], expect=403)

        # ----- the head's conclusion says what was checked and what is not known, and is no certificate
        report = {
            s["key"]: " ".join(s["lines"])
            for s in self.get("/report?lang=en")["sections"]
        }
        self.assertEqual(
            list(report), ["scope", "verified", "deviations", "treatment", "limits"]
        )
        self.assertIn("SOC-B: 1 deviation", report["deviations"])
        self.assertIn("not a certificate", report["limits"])
        self.assertIn("deviation(s) were found", report["limits"])
        self.assertNotIn("{", " ".join(report.values()))
        for lang in ("uz", "ru"):
            told = self.get(f"/report?lang={lang}")
            lines = [
                line for s in told["sections"] for line in [s["title"], *s["lines"]]
            ]
            self.assertTrue(lines)
            for line in lines:
                # A placeholder left unfilled would show as a brace in the sentence itself.
                self.assertNotRegex(line, r"[{}]", lang)

        # ----- agents C01-C12 read the same records
        for key in sorted(k for k in agent_handlers.HANDLERS if k.startswith("C")):
            task = self.call(
                self.admin,
                "POST",
                f"/command-center/agents/{key}/runs?lang=en",
                {"hours": 24, "idempotency_key": uuid4().hex},
                200,
            ).json()
            self.assertEqual((task["state"], task["error"]), ("SUCCEEDED", None), key)
            self.assertNotIn("{", task["output"]["summary"], key)
            for line in task["output"]["facts"] + task["output"]["hypotheses"]:
                self.assertNotIn("{", line["text"], key)
            if key in ("C03", "C12"):
                self.assertIn("11", task["output"]["summary"], key)
        connectors = {
            c["key"]: c
            for c in self.call(
                self.admin, "GET", "/command-center/connectors?lang=en", expect=200
            ).json()["connectors"]
        }
        self.assertEqual(connectors["control_assessment"]["status"], "CONNECTED")

    # ---------- statements, "not applicable", exceptions and closing ----------

    def test_decisions_take_a_second_person_and_never_turn_a_failure_into_a_pass(self):
        ids = self.federation()
        self.assess()
        before = self.get("/overview")["score"]
        # --- a manual control: a statement is a claim until another person verified it
        statement = {
            "assignment_id": ids["a:SOC-A"],
            "control": "MAN-01",
            "statement": "The procedure is signed and in use",
            "evidence_ref": "DOC-2026-14",
            "valid_days": 90,
        }
        self.assertEqual(
            self.code(
                self.post(
                    "/attestations",
                    {**statement, "control": "MON-01"},
                    self.manager,
                    expect=422,
                )
            ),
            "not_manual",
        )
        self.post(
            "/attestations",
            {**statement, "control": "NONE-99"},
            self.manager,
            expect=404,
        )
        self.post("/attestations", statement, self.people["viewer"], expect=403)
        made = self.post("/attestations", statement, self.manager, expect=201).json()[
            "id"
        ]
        self.assess()
        self.assertEqual(self.verdicts()[("SOC-A", "MAN-01")], "MANUAL_REVIEW_REQUIRED")
        self.assertEqual(
            self.get(f"/controls/{ids['a:SOC-A']}/MAN-01")["result"]["reason"],
            "awaiting_review",
        )
        waiting = self.call(
            self.manager, "GET", f"{BASE}/attestations?state=submitted", expect=200
        ).json()["attestations"]
        self.assertEqual(
            [(a["id"], a["own"], a["unit"]) for a in waiting], [(made, True, "SOC-A")]
        )
        self.assertEqual(
            self.code(
                self.post(
                    f"/attestations/{made}/review",
                    {"approve": True, "note": "My own"},
                    self.manager,
                    expect=403,
                )
            ),
            "own_request",
        )
        self.post(
            f"/attestations/{made}/review",
            {"approve": True, "note": "Seen"},
            self.people["viewer"],
            expect=403,
        )
        self.post(
            f"/attestations/{made}/review",
            {"approve": True, "note": "Document seen"},
            self.director,
        )
        self.assertEqual(
            self.code(
                self.post(
                    f"/attestations/{made}/review",
                    {"approve": False, "note": "Again"},
                    self.director,
                    expect=409,
                )
            ),
            "already_decided",
        )
        detail = self.get(f"/controls/{ids['a:SOC-A']}/MAN-01")
        self.assertEqual(
            (
                detail["verdict"],
                detail["result"]["reason"],
                detail["attestations"][0]["reviewer"],
            ),
            ("PASS", "attested", self.director["name"]),
        )
        # A rejected statement proves nothing.
        other = self.post(
            "/attestations",
            {**statement, "assignment_id": ids["a:ZONE-A1"]},
            self.manager,
            expect=201,
        ).json()["id"]
        self.post(
            f"/attestations/{other}/review",
            {"approve": False, "note": "No document"},
            self.director,
        )
        self.assertEqual(
            self.verdicts()[("ZONE-A1", "MAN-01")], "MANUAL_REVIEW_REQUIRED"
        )
        # A verified statement that ran out is out of date, not a pass.
        with connect_postgres() as c:
            c.execute(
                "UPDATE grc_attestations SET valid_until = now() - interval '1 minute' WHERE org_id = %s AND id = %s",
                (self.org, made),
            )
        self.assess()
        self.assertEqual(self.verdicts()[("SOC-A", "MAN-01")], "STALE")

        # --- "not applicable" needs a reason and another person, and then leaves the count of applicable controls
        asked = {
            "assignment_id": ids["a:SOC-B"],
            "control": "MAN-01",
            "reason": "This unit has no such process by design",
        }
        request = self.post("/applicability", asked, self.manager, expect=201).json()[
            "id"
        ]
        self.assertEqual(
            self.code(self.post("/applicability", asked, self.manager, expect=409)),
            "already_requested",
        )
        self.assertEqual(self.verdicts()[("SOC-B", "MAN-01")], "MANUAL_REVIEW_REQUIRED")
        self.assertEqual(
            self.code(
                self.post(
                    f"/applicability/{request}/decision",
                    {"approve": True, "note": "Mine"},
                    self.manager,
                    expect=403,
                )
            ),
            "own_request",
        )
        self.post(
            f"/applicability/{request}/decision",
            {"approve": True, "note": "Agreed"},
            self.director,
        )
        self.assertEqual(self.verdicts()[("SOC-B", "MAN-01")], "NOT_APPLICABLE")
        score = self.get("/overview")["score"]
        self.assertEqual(
            (score["applicable"], score["counts"]["NOT_APPLICABLE"]),
            (before["applicable"] - 1, 1),
        )
        self.call(
            self.manager, "POST", f"{BASE}/applicability/{request}/withdraw", expect=204
        )
        self.assertEqual(self.verdicts()[("SOC-B", "MAN-01")], "MANUAL_REVIEW_REQUIRED")

        # --- an exception accepts a risk for a time; the control stays failed
        finding = self.finding("SOC-B")
        until = (datetime.now(UTC) + timedelta(days=30)).isoformat()
        wish = {
            "reason": "Replacement is ordered, delivery in March",
            "compensating": "",
            "expires_at": until,
        }
        self.assertEqual(
            self.code(
                self.post(
                    f"/findings/{self.finding('ZONE-B1')['id']}/exceptions",
                    wish,
                    self.manager,
                    expect=409,
                )
            ),
            "nothing_to_accept",
        )
        self.assertEqual(
            self.code(
                self.post(
                    f"/findings/{finding['id']}/exceptions",
                    {
                        **wish,
                        "expires_at": (
                            datetime.now(UTC) + timedelta(days=800)
                        ).isoformat(),
                    },
                    self.manager,
                    expect=422,
                )
            ),
            "bad_expiry",
        )
        self.assertEqual(
            self.code(
                self.post(
                    f"/findings/{finding['id']}/exceptions",
                    {
                        **wish,
                        "expires_at": (
                            datetime.now(UTC) - timedelta(days=1)
                        ).isoformat(),
                    },
                    self.manager,
                    expect=422,
                )
            ),
            "bad_expiry",
        )
        exception = self.post(
            f"/findings/{finding['id']}/exceptions", wish, self.manager, expect=201
        ).json()["id"]
        self.assertEqual(
            self.code(
                self.post(
                    f"/findings/{finding['id']}/exceptions",
                    wish,
                    self.manager,
                    expect=409,
                )
            ),
            "already_requested",
        )
        self.assertEqual(self.finding("SOC-B")["disposition"], "NONE")
        self.assertEqual(
            self.code(
                self.post(
                    f"/exceptions/{exception}/decision",
                    {"approve": True, "note": "Mine"},
                    self.manager,
                    expect=403,
                )
            ),
            "own_request",
        )
        self.assertEqual(
            self.code(
                self.post(
                    f"/exceptions/{exception}/decision",
                    {"approve": False, "note": "Mine"},
                    self.manager,
                    expect=403,
                )
            ),
            "own_request",
        )
        self.post(
            f"/exceptions/{exception}/decision",
            {"approve": True, "note": "Agreed"},
            self.people["viewer"],
            expect=403,
        )
        failed = self.get("/overview")["score"]
        self.post(
            f"/exceptions/{exception}/decision",
            {"approve": True, "note": "Accepted until delivery"},
            self.director,
        )
        self.assertEqual(
            self.code(
                self.post(
                    f"/exceptions/{exception}/decision",
                    {"approve": True, "note": "Twice"},
                    self.director,
                    expect=409,
                )
            ),
            "already_decided",
        )
        accepted = self.finding("SOC-B")
        self.assertEqual(
            (accepted["disposition"], accepted["state"], accepted["exception_lapsed"]),
            ("ACCEPTED_UNTIL", "OPEN", False),
        )
        self.assess()
        self.assertEqual(self.verdicts()[("SOC-B", "MON-01")], "FAIL")
        self.assertEqual(self.get("/overview")["score"], failed)
        self.assertEqual(self.get("/overview")["findings"]["accepted"], 1)
        self.assertIn(
            "still counted as a deviation",
            " ".join(self.get("/report?lang=en")["sections"][-1]["lines"]),
        )
        # When its time is up it is no exception any more, and nobody extended it silently.
        with connect_postgres() as c:
            c.execute(
                "UPDATE grc_exceptions SET expires_at = now() - interval '1 minute' WHERE org_id = %s AND id = %s",
                (self.org, exception),
            )
        lapsed = self.finding("SOC-B")
        self.assertEqual(
            (lapsed["disposition"], lapsed["exception_lapsed"]), ("NONE", True)
        )
        self.assertEqual(self.get("/overview")["findings"]["exception_lapsed"], 1)

        # --- corrective work: nobody closes by hand; a fresh PASS closes, a new failure reopens and is counted
        fid = finding["id"]
        self.call(
            self.manager,
            "PUT",
            f"{BASE}/findings/{fid}",
            {
                "owner": "Network team",
                "plan": "Enrol the server",
                "state": "CLOSED_VERIFIED",
            },
            422,
        )
        self.call(
            self.people["viewer"], "PUT", f"{BASE}/findings/{fid}", {"owner": "Me"}, 403
        )
        self.call(
            self.manager,
            "PUT",
            f"{BASE}/findings/{fid}",
            {
                "owner": "Network team",
                "plan": "Enrol the server",
                "state": "IN_PROGRESS",
            },
            204,
        )
        self.call(
            self.manager,
            "PUT",
            f"{BASE}/findings/{fid}",
            {"owner": "Network team", "plan": "Enrolled", "state": "READY_FOR_RETEST"},
            204,
        )
        self.assess()
        self.assertEqual(
            self.finding("SOC-B")["state"], "READY_FOR_RETEST"
        )  # said to be fixed, and it is not
        self.watch(True)
        self.assess()
        self.assertEqual(
            (self.verdicts()[("SOC-B", "MON-01")], self.verdicts()[("ORG", "MON-01")]),
            ("PASS", "PASS"),
        )
        closed = self.finding("SOC-B")
        self.assertEqual(
            (
                closed["state"],
                closed["disposition"],
                closed["recurrence"],
                closed["owner"],
            ),
            ("CLOSED_VERIFIED", "CLOSED_VERIFIED", 0, "Network team"),
        )
        self.assertEqual(
            self.code(
                self.call(
                    self.manager, "PUT", f"{BASE}/findings/{fid}", {"owner": "x"}, 409
                )
            ),
            "finding_closed",
        )
        self.assertEqual(
            self.code(
                self.post(f"/findings/{fid}/exceptions", wish, self.manager, expect=409)
            ),
            "finding_closed",
        )
        self.assertEqual(self.get("/effectiveness")["corrective"]["closed_verified"], 2)
        self.watch(False)
        self.assess()
        again = self.finding("SOC-B")
        self.assertEqual(
            (again["state"], again["recurrence"], again["id"]), ("OPEN", 1, fid)
        )
        trend = self.get("/effectiveness")["trend"]
        self.assertGreaterEqual(len(trend), 5)
        self.assertEqual(trend[-1]["counts"]["FAIL"], 2)

        # --- what was done is in the chained audit, in words
        entries = " | ".join(
            e["text"]
            for e in self.call(
                self.admin, "GET", "/command-center/audit?lang=en", expect=200
            ).json()["entries"]
        )
        for phrase in (
            "A control profile was approved",
            "A statement was decided",
            "An exception was decided",
            "Not-applicable decided",
            "A corrective action was updated",
        ):
            self.assertIn(phrase, entries)
        self.assertNotIn("{", entries)
        self.assertTrue(
            self.call(
                self.admin, "GET", "/command-center/audit/integrity", expect=200
            ).json()["ok"]
        )

    # ---------- the stop switch and the timetable ----------

    def test_the_stop_switch_stops_assessment_and_the_round_assesses_what_is_assigned(
        self,
    ):
        self.assertEqual(grc.round_(self.org), {"skipped": "nothing_assigned"})
        self.federation()
        self.assertEqual(grc.round_(self.org), {"instances": 11})
        runs = self.get("/assessments")["runs"]
        self.assertEqual(
            [(r["trigger"], r["requester"], r["instances"]) for r in runs],
            [("scheduled", "Nazar", 11)],
        )
        self.call(
            self.manager,
            "POST",
            "/command-center/control/stop",
            {"reason": "Drill"},
            204,
        )
        self.assertEqual(self.code(self.assess(expect=409)), "stopped")
        self.assertEqual(grc.round_(self.org), {"skipped": "stopped"})
        self.assertEqual(len(self.get("/assessments")["runs"]), 1)
        self.call(self.admin, "POST", "/command-center/control/resume", expect=204)
        self.assess()
        # Results are history: the API's own database role can add them and cannot change or remove them.
        from sentinel_api.storage import connect_postgres as as_api

        for sql in (
            "UPDATE grc_results SET verdict = 'PASS' WHERE org_id = %s",
            "DELETE FROM grc_results WHERE org_id = %s",
            "DELETE FROM grc_sync WHERE org_id = %s",
        ):
            with self.assertRaises(Exception, msg=sql), as_api() as c:
                c.execute(sql, (self.org,))

    # ---------- a remote SOC: only what it signed is known, and silence is shown as silence ----------

    def package(
        self, key: str, profile: dict, sequence=1, unit="SOC-R", at=None, rows=None
    ) -> dict:
        at = at or datetime.now(UTC)
        rows = rows or [
            {"control": "MON-01", "verdict": "PASS"},
            {"control": "MAN-01", "verdict": "FAIL"},
        ]
        rows = [
            {
                "checked_at": at.isoformat(),
                "expires_at": (at + timedelta(hours=1)).isoformat(),
                **r,
            }
            for r in rows
        ]
        return grc_policy.sign(
            bytes.fromhex(key), grc_policy.package(unit, sequence, at, profile, rows)
        )

    def test_a_remote_soc_is_known_only_by_its_signed_summaries(self):
        p = self.profile()
        digest = next(
            x for x in self.get("/profiles")["profiles"] if x["id"] == p["id"]
        )["digest"]
        profile = {"key": "base", "version": 1, "digest": digest}
        remote = self.unit("SOC-R", mode="remote")
        local = self.unit("SOC-A", org_unit=self.branch)
        theirs, mine = self.assign(p["id"], remote), self.assign(p["id"], local)
        self.activate(local)
        gaps = self.post(
            f"/units/{remote}/state",
            {"state": "active", "reason": "No key yet"},
            expect=409,
        ).json()["detail"]
        self.assertEqual(gaps["gaps"], ["exchange_key_missing"])
        self.post(f"/units/{remote}/exchange-key", {}, self.manager, expect=403)
        key = self.post(f"/units/{remote}/exchange-key", {}).json()["key"]
        self.assertRegex(key, "^[0-9a-f]{64}$")
        shown = self.call(self.admin, "GET", f"{BASE}/units", expect=200)
        self.assertNotIn(key, shown.text)
        self.assertTrue(
            next(u for u in shown.json()["units"] if u["code"] == "SOC-R")["has_key"]
        )
        self.activate(remote)
        # The centre does not judge a remote unit itself: until a summary arrives, nothing is known and nothing is claimed.
        self.assertEqual(self.assess().json()["instances"], 2)
        self.assertEqual(
            (
                self.verdicts()[("SOC-R", "MON-01")],
                self.verdicts()[("SOC-R", "MAN-01")],
            ),
            ("NOT_ASSESSED", "NOT_ASSESSED"),
        )
        self.assertEqual(
            next(u for u in self.get("/units")["units"] if u["code"] == "SOC-R")[
                "link"
            ],
            "NOT_CONNECTED",
        )
        stored = lambda: self.get(f"/controls/{theirs}/MON-01")["history"]  # noqa: E731

        def refused(body, status, code, unit=remote):
            before = len(stored())
            self.assertEqual(
                self.code(
                    self.post(f"/units/{unit}/import", {"package": body}, expect=status)
                ),
                code,
            )
            self.assertEqual(
                len(stored()), before, code
            )  # refused whole: nothing of it was written

        good = self.package(key, profile)
        changed = copy.deepcopy(good)
        changed["results"][1]["verdict"] = "PASS"
        refused(changed, 409, "bad_signature")
        refused(self.package("0" * 64, profile), 409, "bad_signature")
        refused(self.package(key, profile, unit="SOC-A"), 409, "wrong_scope")
        refused(good, 409, "not_remote", unit=local)
        refused({**good, "raw_logs": ["Jan 1 host sshd: ..."]}, 422, "unknown_field")
        with_evidence = copy.deepcopy(good)
        with_evidence["results"][0]["evidence"] = ["10.0.0.5"]
        refused(with_evidence, 422, "unknown_field")
        refused({"format": "other/1"}, 422, "bad_format")
        refused(
            self.package(key, {**profile, "digest": "0" * 64}), 409, "profile_mismatch"
        )
        refused(
            self.package(
                key, profile, rows=[{"control": "NONE-99", "verdict": "PASS"}]
            ),
            422,
            "unknown_control",
        )
        refused(
            self.package(key, profile, at=datetime.now(UTC) + timedelta(hours=2)),
            409,
            "from_future",
        )
        self.post(
            f"/units/{remote}/import", {"package": good}, self.manager, expect=403
        )
        self.assertEqual(
            self.post(f"/units/{remote}/import", {"package": good}).json(),
            {"outcome": "accepted", "results": 2},
        )
        self.assertEqual(
            self.post(f"/units/{remote}/import", {"package": good}).json(),
            {"outcome": "duplicate", "results": 0},
        )
        refused(
            self.package(key, profile, rows=[{"control": "MON-01", "verdict": "FAIL"}]),
            409,
            "stale_sequence",
        )
        detail = self.get(f"/controls/{theirs}/MON-01")
        self.assertEqual(
            (
                detail["verdict"],
                detail["result"]["source"],
                detail["result"]["reason"],
                detail["result"]["evidence"],
            ),
            ("PASS", "import", "imported", []),
        )
        self.assertEqual(self.verdicts()[("SOC-R", "MAN-01")], "FAIL")
        self.assertEqual(
            (
                self.finding("SOC-R", "MAN-01")["kind"],
                next(u for u in self.get("/units")["units"] if u["code"] == "SOC-R")[
                    "link"
                ],
            ),
            ("deviation", "CONNECTED"),
        )
        # The engine's own pass does not overwrite what the unit reported.
        self.assess()
        self.assertEqual(self.verdicts()[("SOC-R", "MON-01")], "PASS")
        self.assertEqual(
            self.post(
                f"/units/{remote}/import", {"package": self.package(key, profile, 2)}
            ).json()["outcome"],
            "accepted",
        )

        # --- the unit falls silent: its last verified picture stays, marked as old; it is never shown as passing
        with connect_postgres() as c:
            c.execute(
                "UPDATE grc_results SET checked_at = checked_at - interval '3 days', expires_at = expires_at - interval '3 days' WHERE org_id = %s AND unit_id = %s",
                (self.org, remote),
            )
        unit = next(u for u in self.get("/units")["units"] if u["code"] == "SOC-R")
        self.assertEqual(unit["link"], "STALE")
        self.assertIsNotNone(unit["last_verified_at"])
        self.assertEqual(
            (
                self.verdicts()[("SOC-R", "MON-01")],
                self.verdicts()[("SOC-R", "MAN-01")],
            ),
            ("STALE", "STALE"),
        )
        overview = self.get("/overview?lang=en")
        silent = next(u for u in overview["units"] if u["code"] == "SOC-R")
        self.assertEqual(
            (
                silent["link"],
                silent["score"]["counts"]["PASS"],
                silent["score"]["decisive"],
                silent["score"]["verified_pass"],
            ),
            ("STALE", 0, 0, 0.0),
        )
        self.assertEqual(overview["links"]["STALE"], 1)
        self.assertIn("SOC-R", self.get("/report?lang=en")["sections"][0]["lines"][1])
        task = self.call(
            self.admin,
            "POST",
            "/command-center/agents/C01/runs?lang=en",
            {"hours": 24, "idempotency_key": uuid4().hex},
            200,
        ).json()
        self.assertIn(
            "fell silent", " ".join(line["text"] for line in task["output"]["facts"])
        )

        # --- a summary handed out carries verdicts and times and nothing else
        self.post(f"/units/{local}/exchange-key", {"key": "ab" * 32})
        self.post(
            "/export/summary",
            {"unit_id": local, "assignment_id": mine},
            self.manager,
            expect=403,
        )
        # Signed in one unit's name, another unit's verdicts: refused, whoever asks.
        self.assertEqual(
            self.post(
                "/export/summary",
                {"unit_id": local, "assignment_id": theirs},
                expect=409,
            ).json()["detail"]["code"],
            "wrong_scope",
        )
        out = self.post(
            "/export/summary", {"unit_id": local, "assignment_id": mine}
        ).json()
        self.assertEqual(set(out), grc_policy.PACKAGE_FIELDS)
        self.assertEqual(
            (out["unit"], out["sequence"], {r["control"] for r in out["results"]}),
            ("SOC-A", 1, {"MON-01", "MAN-01"}),
        )
        self.assertTrue(all(set(r) == grc_policy.RESULT_FIELDS for r in out["results"]))
        self.assertNotIn("bukhara", str(out).lower())
        self.assertEqual(
            grc_policy.accept(
                bytes.fromhex("ab" * 32), out, "SOC-A", None, datetime.now(UTC)
            ),
            "accepted",
        )
        self.assertEqual(
            self.post(
                "/export/summary", {"unit_id": local, "assignment_id": mine}
            ).json()["sequence"],
            2,
        )

        # --- offboarding: its profiles stop applying, its key stops working, it does not come back
        self.post(
            f"/units/{remote}/state",
            {"state": "offboarded", "reason": "Contract ended"},
        )
        self.assertNotIn("SOC-R", {code for code, _ in self.verdicts()})
        gone = next(u for u in self.get("/units")["units"] if u["code"] == "SOC-R")
        self.assertEqual(
            (gone["state"], gone["link"], gone["has_key"]),
            ("offboarded", "OFFBOARDED", False),
        )
        self.assertEqual(
            self.code(
                self.post(
                    f"/units/{remote}/import",
                    {"package": self.package(key, profile, 3)},
                    expect=409,
                )
            ),
            "unit_not_active",
        )
        self.assertEqual(
            self.code(
                self.post(
                    f"/units/{remote}/state",
                    {"state": "active", "reason": "Back again"},
                    expect=409,
                )
            ),
            "bad_transition",
        )
        self.assertEqual(
            self.code(
                self.post(
                    "/assignments",
                    {"profile_id": p["id"], "unit_id": remote},
                    expect=409,
                )
            ),
            "offboarded",
        )


if __name__ == "__main__":
    unittest.main()
