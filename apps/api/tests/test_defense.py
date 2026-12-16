"""Blue-team defence: pure coverage classification and chain building (no database)."""

import unittest
from datetime import UTC, datetime, timedelta

from sentinel_api import defense


def _dev(cls, reachable=True, facts=None, name="d", address="10.0.0.1"):
    return {
        "id": name,
        "name": name,
        "address": address,
        "device_class": cls,
        "facts": facts or {},
        "reachable": reachable,
        "observed_at": datetime.now(UTC),
    }


def _signals(**over):
    base = {
        "analyzer": {"heartbeat_at": datetime.now(UTC), "processed": 10, "age": 5},
        "sources": {"total": 2, "active": 2},
        "events": {
            k: {"count": 0, "last_at": None} for k in defense.CONTROL_EVENT_PATTERNS
        },
        "total_events": 0,
        "vulns": {"total": 0, "open": 0, "severe": 0, "overdue": 0},
        "collectors": {"total": 1, "active": 1},
        "policy": None,
        "ai_assets": 0,
        "devices": [],
    }
    base.update(over)
    return base


class PhaseOf(unittest.TestCase):
    def test_keywords_map_to_phases(self):
        self.assertEqual(defense.phase_of("Port scan detected"), "recon")
        self.assertEqual(defense.phase_of("SSH brute force"), "credential")
        self.assertEqual(defense.phase_of("SQL injection attempt"), "execution")
        self.assertEqual(defense.phase_of("Emotet trojan"), "malware")
        self.assertEqual(defense.phase_of("beacon to known C2"), "c2")
        self.assertEqual(
            defense.phase_of("data exfiltration over dns tunnel"), "exfiltration"
        )
        self.assertEqual(defense.phase_of("ransomware encryption"), "impact")

    def test_unknown_text_is_none(self):
        self.assertIsNone(defense.phase_of("routine heartbeat ok"))


class Chains(unittest.TestCase):
    def _events(self):
        now = datetime.now(UTC)
        return [
            {
                "src_ip": "1.2.3.4",
                "dst_ip": "10.0.0.5",
                "occurred_at": now - timedelta(minutes=30),
                "name": "Port scan",
                "category": "recon",
                "action": "detect",
                "subject": None,
                "severity": "low",
                "src_country": "RU",
            },
            {
                "src_ip": "1.2.3.4",
                "dst_ip": "10.0.0.5",
                "occurred_at": now - timedelta(minutes=20),
                "name": "SSH brute force",
                "category": "auth",
                "action": "block",
                "subject": None,
                "severity": "medium",
                "src_country": "RU",
            },
            {
                "src_ip": "1.2.3.4",
                "dst_ip": "10.0.0.5",
                "occurred_at": now - timedelta(minutes=10),
                "name": "Malware dropper",
                "category": "malware",
                "action": "alert",
                "subject": None,
                "severity": "critical",
                "src_country": "RU",
            },
            {
                "src_ip": "9.9.9.9",
                "dst_ip": "10.0.0.6",
                "occurred_at": now - timedelta(minutes=5),
                "name": "Port sweep",
                "category": "recon",
                "action": "detect",
                "subject": None,
                "severity": "low",
                "src_country": "CN",
            },
        ]

    def test_chain_is_grouped_and_ordered_by_phase(self):
        chains = defense.build_chains(self._events())
        # The 3-step attacker ranks above the lone scanner.
        self.assertEqual(chains[0]["attacker"], "1.2.3.4")
        phases = [s["phase"] for s in chains[0]["steps"]]
        self.assertEqual(phases, ["recon", "credential", "malware"])
        self.assertEqual(chains[0]["worst"], "critical")
        self.assertEqual(chains[0]["depth"], 3)
        self.assertIn("10.0.0.5", chains[0]["targets"])

    def test_events_without_a_recognised_phase_are_dropped(self):
        chains = defense.build_chains(
            [
                {
                    "src_ip": "1.1.1.1",
                    "dst_ip": None,
                    "occurred_at": datetime.now(UTC),
                    "name": "heartbeat",
                    "category": "status",
                    "action": None,
                    "subject": None,
                    "severity": "information",
                    "src_country": None,
                }
            ]
        )
        self.assertEqual(chains, [])

    def test_events_without_an_attacker_ip_are_skipped(self):
        chains = defense.build_chains(
            [
                {
                    "src_ip": None,
                    "dst_ip": "10.0.0.1",
                    "occurred_at": datetime.now(UTC),
                    "name": "Port scan",
                    "category": "recon",
                    "action": None,
                    "subject": None,
                    "severity": "low",
                    "src_country": None,
                }
            ]
        )
        self.assertEqual(chains, [])


class Coverage(unittest.TestCase):
    def test_bare_org_has_missing_and_unknown_controls(self):
        controls = defense.classify(_signals())
        by = {c["key"]: c for c in controls}
        self.assertEqual(by["firewall"]["status"], "missing")
        self.assertEqual(by["dpi_ids"]["status"], "unknown")
        self.assertTrue(by["firewall"]["recommend"])
        self.assertLess(defense.coverage_score(controls), 60)

    def test_well_covered_org_scores_high(self):
        devices = [
            _dev("firewall", reachable=True, name="fw1", address="10.0.0.1"),
            _dev(
                "server",
                reachable=True,
                facts={"edr": True, "mfa_admin": True, "backup": True, "logging": True},
                name="srv1",
                address="10.0.0.2",
            ),
            _dev(
                "iot",
                reachable=True,
                facts={"segmented": True},
                name="cam1",
                address="10.0.0.3",
            ),
        ]
        events = {
            k: {"count": 5, "last_at": datetime.now(UTC)}
            for k in defense.CONTROL_EVENT_PATTERNS
        }
        controls = defense.classify(
            _signals(
                devices=devices,
                events=events,
                total_events=100,
                vulns={"total": 10, "open": 3, "severe": 1, "overdue": 0},
            )
        )
        by = {c["key"]: c for c in controls}
        self.assertEqual(by["firewall"]["status"], "healthy")
        self.assertEqual(by["siem_logging"]["status"], "healthy")
        self.assertEqual(by["vuln_mgmt"]["status"], "healthy")
        self.assertGreaterEqual(defense.coverage_score(controls), 80)

    def test_offline_analyzer_degrades_siem(self):
        controls = defense.classify(
            _signals(
                analyzer={"heartbeat_at": datetime.now(UTC), "processed": 0, "age": 999}
            )
        )
        by = {c["key"]: c for c in controls}
        self.assertEqual(by["siem_logging"]["status"], "partial")

    def test_device_summary_rolls_up_and_lists_defensive(self):
        dev = defense.device_summary(
            [
                _dev("firewall", reachable=True, name="fw", address="10.0.0.1"),
                _dev("firewall", reachable=False, name="fw2", address="10.0.0.2"),
                _dev("server", reachable=None, name="s", address="10.0.0.3"),
            ]
        )
        fw = next(c for c in dev["classes"] if c["device_class"] == "firewall")
        self.assertEqual((fw["total"], fw["up"], fw["down"]), (2, 1, 1))
        self.assertEqual(len(dev["defensive"]), 2)

    def test_coverage_score_bounds(self):
        self.assertEqual(defense.coverage_score([]), 0)
        self.assertEqual(
            defense.coverage_score([defense.control("x", "healthy", [], False)]), 100
        )
        self.assertEqual(
            defense.coverage_score([defense.control("x", "missing", [], True)]), 0
        )


if __name__ == "__main__":
    unittest.main()
