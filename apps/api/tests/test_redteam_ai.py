"""AI red-team planner: the curated playbook and the summary sanitiser (no database, no model)."""

import unittest

from sentinel_api import redteam_ai


class Playbook(unittest.TestCase):
    def test_every_kind_has_ordered_phases(self):
        for kind in redteam_ai.KINDS:
            phases = redteam_ai.shape_phases(kind)
            self.assertTrue(phases, kind)
            self.assertEqual(
                [p["step"] for p in phases], list(range(1, len(phases) + 1)), kind
            )
            for p in phases:
                self.assertTrue(p["steps"])
                self.assertTrue(p["evidence"])
                self.assertIn("osi", p)

    def test_scope_confirmation_is_always_first(self):
        for kind in redteam_ai.KINDS:
            self.assertEqual(
                redteam_ai.shape_phases(kind)[0]["phase"], "Scope confirmation"
            )

    def test_technique_ids_keep_their_reference_even_without_a_subset_name(self):
        # T1530 is a real ATT&CK id not in the offline subset; it must still appear, named by its id.
        ai_phases = redteam_ai.shape_phases("ai_system")
        techs = [t for p in ai_phases for t in p["techniques"]]
        ids = {t["id"] for t in techs}
        self.assertIn("T1530", ids)
        for t in techs:
            self.assertTrue(t["name"])

    def test_anti_malware_phase_uses_the_benign_eicar_artifact_on_host_and_mobile(self):
        for kind in ("host", "mobile"):
            artifacts = [p.get("artifact") for p in redteam_ai.shape_phases(kind)]
            self.assertIn("eicar", artifacts, kind)

    def test_no_phase_ships_an_executable_payload(self):
        # The playbook is methodology, not code: no step should contain shell/exploit payload markers.
        banned = (
            "rm -rf",
            "msfvenom",
            "/bin/sh",
            "powershell -enc",
            "base64 -d",
            "payload=",
        )
        for kind in redteam_ai.KINDS:
            for p in redteam_ai.shape_phases(kind):
                for step in p["steps"]:
                    low = step.lower()
                    for bad in banned:
                        self.assertNotIn(bad, low, (kind, step))


class Eicar(unittest.TestCase):
    def test_eicar_is_the_standard_test_string(self):
        self.assertTrue(redteam_ai.EICAR.startswith("X5O!P%@AP"))
        self.assertIn("EICAR-STANDARD-ANTIVIRUS-TEST-FILE", redteam_ai.EICAR)


class Sanitise(unittest.TestCase):
    def test_code_fences_and_inline_code_are_stripped(self):
        out = redteam_ai.sanitise_summary(
            "Prioritise the DMZ. ```nmap -sS 10.0.0.0/24``` then review `creds`."
        )
        self.assertNotIn("```", out)
        self.assertNotIn("nmap", out)
        self.assertNotIn("creds", out)
        self.assertIn("Prioritise the DMZ.", out)

    def test_length_is_capped(self):
        self.assertLessEqual(len(redteam_ai.sanitise_summary("word " * 1000)), 1500)


if __name__ == "__main__":
    unittest.main()
