import unittest
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import agent, analyzer, siem
from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app

FLOOD = (
    'date=2026-10-05 time=18:26:38 devname="FGT-HQ" logid="0720018432" type="anomaly" subtype="anomaly" '
    'severity="critical" srcip=178.64.174.46 srccountry="Russian Federation" srcport=6881 dstip=203.0.113.10 '
    'dstport=54305 proto=17 service="udp/54305" count=21 action="clear_session" attack="udp_flood" msg="x"'
)


class AnalyzerTests(unittest.TestCase):
    def test_attack_row(self):
        row = analyzer.event_of(FLOOD, 1)
        self.assertEqual(
            (row["family"], row["vendor"], row["severity"], row["name"]),
            ("attack", "FortiGate", "critical", "udp_flood"),
        )
        self.assertEqual(
            (row["src_ip"], row["dst_port"], row["repeats"]),
            ("178.64.174.46", 54305, 21),
        )
        self.assertEqual(set(row), set(analyzer.COLUMNS))

    def test_system_row(self):
        row = analyzer.event_of(
            "%LINK-3-UPDOWN: Interface Gi0/1, changed state to down", 3
        )
        self.assertEqual(
            (row["family"], row["category"], row["state"], row["subject"]),
            ("system", "link", "problem", "Gi0/1"),
        )
        self.assertIsNone(row["src_ip"])

    def test_other_lines_and_bad_values(self):
        self.assertIsNone(analyzer.event_of("sshd: session opened for user backup", 6))
        self.assertIsNone(analyzer.ip_or_none("not-an-ip"))
        self.assertIsNone(analyzer.port_or_none(70000))
        self.assertEqual(analyzer.clip("x" * 900, 500), "x" * 500)


class AgentRuleTests(unittest.TestCase):
    def test_techniques(self):
        self.assertEqual(agent.techniques_for(["udp_flood"]), ["T1498"])
        self.assertEqual(
            sorted(agent.techniques_for(["ET SCAN SSH", "SSH brute force"])),
            ["T1110", "T1595"],
        )
        self.assertEqual(agent.techniques_for(["Apache Struts RCE"]), ["T1190"])
        self.assertEqual(agent.techniques_for(["something"]), [])

    def test_only_public_addresses_get_block_proposals(self):
        self.assertTrue(agent.is_public("178.64.174.46"))
        for ip in ("10.0.0.5", "192.168.1.1", "100.64.0.1", "garbage"):
            self.assertFalse(agent.is_public(ip))

    def test_block_commands_put_the_reporting_vendor_first(self):
        commands = agent.vendor_first(
            agent.block_commands("178.64.174.46", "INC-0007"), "MikroTik"
        )
        self.assertEqual(commands[0]["vendor"], "MikroTik")
        self.assertIn("address=178.64.174.46", commands[0]["commands"])
        forti = agent.vendor_first(
            agent.block_commands("178.64.174.46", "INC-0007"), "FortiGate"
        )[0]
        self.assertIn("set subnet 178.64.174.46/32", forti["commands"])
        self.assertIn("Nazar INC-0007", forti["commands"])
        self.assertEqual(
            agent.vendor_first(agent.block_commands("1.2.3.4", "x"), "Cisco ASA")[0][
                "vendor"
            ],
            "Cisco ASA",
        )

    def test_commands_only_after_approval(self):
        base = {
            "kind": "block_ip",
            "target": "178.64.174.46",
            "vendor": None,
            "incident_seq": 3,
        }
        self.assertNotIn("commands", agent.shaped({**base, "state": "pending"}))
        self.assertIn("commands", agent.shaped({**base, "state": "approved"}))
        self.assertEqual(
            agent.shaped({**base, "state": "approved"})["incident_ref"], "INC-0003"
        )


class SearchTests(unittest.TestCase):
    def test_like_is_literal(self):
        self.assertEqual(siem.like("50%_x\\"), "%50\\%\\_x\\\\%")


class RouteTests(unittest.TestCase):
    def as_role(self, role):
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=uuid4(), role=role, username="u"
        )
        self.addCleanup(app.dependency_overrides.clear)
        return TestClient(app)

    def test_anonymous(self):
        client = TestClient(app)
        for path in ("/siem/summary", "/siem/events", "/siem/search?q=abc", "/agent"):
            self.assertEqual(client.get(path).status_code, 401, path)
        self.assertEqual(
            client.post(
                f"/agent/proposals/{uuid4()}/decision", json={"decision": "approve"}
            ).status_code,
            401,
        )

    def test_viewer_cannot_decide_or_mark_applied(self):
        client = self.as_role("viewer")
        self.assertEqual(
            client.post(
                f"/agent/proposals/{uuid4()}/decision", json={"decision": "approve"}
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(f"/agent/proposals/{uuid4()}/applied").status_code, 403
        )

    def test_bounds(self):
        client = self.as_role("viewer")
        self.assertEqual(client.get("/siem/summary?hours=10000").status_code, 422)
        self.assertEqual(client.get("/siem/search?q=a").status_code, 422)
        self.assertEqual(client.get("/siem/events?limit=5000").status_code, 422)
        many = "&".join(f"category=c{i}" for i in range(6))
        self.assertEqual(client.get(f"/siem/events?{many}").status_code, 422)


if __name__ == "__main__":
    unittest.main()
