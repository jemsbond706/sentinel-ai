import unittest
from datetime import UTC, datetime
from decimal import Decimal
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import incidents, mitre, playbooks, vulnerabilities
from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app

ZERO = "00000000-0000-0000-0000-000000000000"


class CatalogTests(unittest.TestCase):
    def test_every_technique_belongs_to_known_tactics(self):
        tactics = {tid for tid, _ in mitre.TACTICS}
        self.assertEqual(
            len(tactics), 15
        )  # ATT&CK v20 split Defense Evasion into Stealth and Defense Impairment
        for technique, (name, owners) in mitre.TECHNIQUES.items():
            self.assertRegex(technique, mitre.TECHNIQUE_ID)
            self.assertTrue(name and owners)
            self.assertTrue(set(owners) <= tactics, technique)

    def test_every_tactic_has_techniques(self):
        used = {t for _, owners in mitre.TECHNIQUES.values() for t in owners}
        self.assertEqual(used, {tid for tid, _ in mitre.TACTICS})

    def test_normalize_deduplicates_and_rejects_unknown(self):
        self.assertEqual(
            mitre.normalize([" t1566", "T1566", "T1078"]), ["T1566", "T1078"]
        )
        with self.assertRaises(ValueError):
            mitre.normalize(["T9999"])
        with self.assertRaises(ValueError):
            mitre.normalize(["T1566.001; DROP"])

    def test_playbooks_are_complete_and_bilingual(self):
        self.assertGreaterEqual(len(playbooks.PLAYBOOKS), 6)
        for key, book in playbooks.PLAYBOOKS.items():
            self.assertRegex(key, r"^[a-z_]{2,40}$")
            self.assertTrue(book["title"]["en"] and book["title"]["uz"])
            self.assertTrue(set(book["techniques"]) <= set(mitre.TECHNIQUES), key)
            self.assertGreaterEqual(len(book["steps"]), 5)
            for step in book["steps"]:
                self.assertIn(step["phase"], playbooks.PHASES)
                self.assertTrue(step["en"].strip() and step["uz"].strip())


class IncidentRuleTests(unittest.TestCase):
    def test_lifecycle_transitions(self):
        self.assertTrue(incidents.can_transition("open", "investigating"))
        self.assertTrue(incidents.can_transition("resolved", "closed"))
        self.assertTrue(incidents.can_transition("closed", "investigating"))
        self.assertFalse(incidents.can_transition("open", "closed"))
        self.assertFalse(incidents.can_transition("closed", "resolved"))
        self.assertFalse(incidents.can_transition("open", "open"))
        for state in incidents.STATUSES:
            self.assertNotIn(state, incidents.TRANSITIONS[state])

    def test_resolving_and_reopening_need_a_note(self):
        self.assertTrue(incidents.note_required("investigating", "resolved"))
        self.assertTrue(incidents.note_required("closed", "investigating"))
        self.assertFalse(incidents.note_required("open", "investigating"))
        self.assertFalse(incidents.note_required("resolved", "closed"))

    def test_reference_format(self):
        self.assertEqual(incidents.reference(7), "INC-0007")
        self.assertEqual(incidents.reference(12345), "INC-12345")


class VulnerabilityRuleTests(unittest.TestCase):
    def test_cvss_rating_boundaries(self):
        cases = {
            "0.1": "low",
            "3.9": "low",
            "4.0": "medium",
            "6.9": "medium",
            "7.0": "high",
            "8.9": "high",
            "9.0": "critical",
            "10.0": "critical",
        }
        for score, severity in cases.items():
            self.assertEqual(
                vulnerabilities.severity_from_cvss(Decimal(score)), severity, score
            )

    def test_cve_validation_and_normalization(self):
        self.assertEqual(
            vulnerabilities.normalize_cves(
                ["cve-2024-3094", "CVE-2021-44228", "CVE-2024-3094"]
            ),
            ["CVE-2021-44228", "CVE-2024-3094"],
        )
        for bad in ("CVE-24-1", "2021-44228", "CVE-2021-44228x", "<script>"):
            with self.assertRaises(Exception):
                vulnerabilities.normalize_cves([bad])

    def test_fingerprint_is_stable_and_asset_specific(self):
        asset = uuid4()
        a = vulnerabilities.fingerprint("Outdated  OpenSSH", [], None, asset)
        self.assertEqual(
            a, vulnerabilities.fingerprint("outdated openssh", [], None, asset)
        )
        self.assertNotEqual(
            a, vulnerabilities.fingerprint("outdated openssh", [], None, uuid4())
        )
        # With a CVE the title wording no longer matters.
        b = vulnerabilities.fingerprint("Log4Shell", ["CVE-2021-44228"], None, asset)
        self.assertEqual(
            b, vulnerabilities.fingerprint("log4j RCE", ["CVE-2021-44228"], None, asset)
        )
        self.assertRegex(a, r"^[0-9a-f]{64}$")

    def test_sla_due_dates(self):
        start = datetime(2026, 1, 1, tzinfo=UTC)
        self.assertEqual((vulnerabilities.due("critical", start) - start).days, 7)
        self.assertEqual((vulnerabilities.due("low", start) - start).days, 180)

    def test_vector_pattern(self):
        ok = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertTrue(vulnerabilities.CVSS_VECTOR.match(ok))
        self.assertFalse(vulnerabilities.CVSS_VECTOR.match("AV:N/AC:L"))
        self.assertFalse(vulnerabilities.CVSS_VECTOR.match(ok + "<b>"))


class IncidentApiTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def as_role(self, role):
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=uuid4(), role=role, username="t"
        )

    def test_requires_session(self):
        with TestClient(app) as client:
            for path in (
                "/incidents",
                "/vulnerabilities",
                "/mitre",
                "/playbooks",
                f"/incidents/{ZERO}",
            ):
                self.assertEqual(client.get(path).status_code, 401, path)

    def test_viewer_cannot_write(self):
        self.as_role("viewer")
        with TestClient(app) as client:
            calls = [
                ("post", "/incidents", {"title": "abc", "severity": "low"}),
                ("post", f"/incidents/{ZERO}/status", {"status": "investigating"}),
                ("post", f"/incidents/{ZERO}/notes", {"text": "x"}),
                ("patch", f"/incidents/{ZERO}", {"severity": "high"}),
                ("post", f"/incidents/{ZERO}/playbooks/phishing", None),
                (
                    "post",
                    f"/incidents/{ZERO}/playbooks/phishing/steps",
                    {"step": 0, "done": True},
                ),
                ("post", "/vulnerabilities", {"title": "abc", "severity": "low"}),
                (
                    "post",
                    f"/vulnerabilities/{ZERO}/status",
                    {"status": "fixed", "note": "patched"},
                ),
            ]
            for method, path, body in calls:
                response = (
                    getattr(client, method)(path, json=body)
                    if body is not None
                    else getattr(client, method)(path)
                )
                self.assertEqual(response.status_code, 403, path)

    def test_validation_happens_before_storage_and_does_not_echo(self):
        self.as_role("admin")
        with TestClient(app) as client:
            r = client.post(
                "/incidents",
                json={"title": "Phish", "severity": "high", "techniques": ["T9999"]},
            )
            self.assertEqual(
                (r.status_code, r.json()["detail"]["code"]), (422, "unknown_technique")
            )
            r = client.post(
                "/incidents",
                json={"title": "x", "severity": "high", "description": "secret-note"},
            )
            self.assertEqual(r.status_code, 422)
            self.assertNotIn("secret-note", r.text)
            r = client.post("/incidents", json={"title": "abc", "severity": "urgent"})
            self.assertEqual(r.status_code, 422)
            r = client.post(
                "/incidents", json={"title": "abc", "severity": "low", "extra": 1}
            )
            self.assertEqual(r.status_code, 422)
            r = client.post("/vulnerabilities", json={"title": "Old SSH"})
            self.assertEqual(r.json()["detail"]["code"], "severity_required")
            r = client.post("/vulnerabilities", json={"title": "Old SSH", "cvss": 11})
            self.assertEqual(r.status_code, 422)
            r = client.post(
                "/vulnerabilities",
                json={"title": "Old SSH", "cvss": 5.0, "cve": ["CVE-1"]},
            )
            self.assertEqual(r.json()["detail"]["code"], "invalid_cve")
            r = client.post(
                "/vulnerabilities",
                json={"title": "Old SSH", "severity": "low", "cwe": "79"},
            )
            self.assertEqual(r.json()["detail"]["code"], "invalid_cwe")
            r = client.post(
                "/vulnerabilities",
                json={"title": "Old SSH", "severity": "low", "cvss_vector": "bad"},
            )
            self.assertEqual(r.json()["detail"]["code"], "invalid_cvss_vector")
            r = client.post(f"/vulnerabilities/{ZERO}/status", json={"status": "fixed"})
            self.assertEqual(r.json()["detail"]["code"], "note_required")
            r = client.post(
                f"/vulnerabilities/{ZERO}/status",
                json={"status": "accepted", "note": "budget"},
            )
            self.assertEqual(r.json()["detail"]["code"], "acceptance_period_required")
            r = client.post(
                f"/vulnerabilities/{ZERO}/status",
                json={
                    "status": "accepted",
                    "note": "budget",
                    "accepted_until": "2099-01-01T00:00:00Z",
                },
            )
            self.assertEqual(r.json()["detail"]["code"], "invalid_acceptance_period")
            r = client.post(f"/incidents/{ZERO}/playbooks/unknown")
            self.assertEqual(r.json()["detail"]["code"], "unknown_playbook")
            r = client.post(
                f"/incidents/{ZERO}/playbooks/phishing/steps",
                json={"step": 49, "done": True},
            )
            self.assertEqual(r.json()["detail"]["code"], "unknown_step")


if __name__ == "__main__":
    unittest.main()
