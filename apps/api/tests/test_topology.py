import unittest

from fastapi.testclient import TestClient

from sentinel_api.main import app
from sentinel_api.topology import Device, health, infer_links, pair, subnet


def d(id, address, kind):
    return Device(id, address, kind)


def edges(devices):
    return {pair(a, b) for a, b in infer_links(devices)}


class InferenceTests(unittest.TestCase):
    def test_subnet_units(self):
        self.assertEqual(subnet("10.1.2.3"), "10.1.2.0/24")
        self.assertEqual(subnet("2001:db8::5"), "2001:db8::/64")

    def test_core_gateways_switches_and_endpoints(self):
        devices = [
            d("fw", "10.0.0.1", "firewall"),
            d("r1", "10.0.1.1", "router"),
            d("sw1", "10.0.1.2", "switch"),
            d("srv1", "10.0.1.10", "server"),
            d("vm1", "10.0.1.11", "vm"),
            d("r2", "10.0.2.1", "router"),
            d("srv2", "10.0.2.10", "server"),
        ]
        self.assertEqual(
            edges(devices),
            {
                pair("fw", "r1"),
                pair("r1", "sw1"),
                pair("sw1", "srv1"),
                pair("sw1", "vm1"),
                pair("fw", "r2"),
                pair("r2", "srv2"),
            },
        )

    def test_subnet_without_infrastructure_joins_the_core(self):
        devices = [d("r", "192.168.1.1", "router"), d("s", "172.16.0.5", "server")]
        self.assertEqual(edges(devices), {pair("r", "s")})

    def test_switch_without_gateway_hangs_off_the_core(self):
        devices = [
            d("fw", "10.0.0.1", "firewall"),
            d("sw", "10.9.9.2", "switch"),
            d("pc", "10.9.9.20", "other"),
        ]
        self.assertEqual(edges(devices), {pair("fw", "sw"), pair("sw", "pc")})

    def test_nothing_is_guessed_without_infrastructure(self):
        self.assertEqual(
            infer_links([d("a", "10.0.0.5", "server"), d("b", "10.0.0.6", "vm")]), []
        )

    def test_deterministic_whatever_the_input_order(self):
        devices = [
            d("fw", "10.0.0.1", "firewall"),
            d("sw", "10.0.0.2", "switch"),
            d("s", "10.0.0.9", "server"),
        ]
        self.assertEqual(infer_links(devices), infer_links(list(reversed(devices))))


class HealthTests(unittest.TestCase):
    base = dict(
        reachable=True,
        incident_severity=None,
        vuln_severity=None,
        attacks=0,
        alerts=0,
        incidents=0,
        vulns=0,
    )

    def test_states(self):
        self.assertEqual(health({**self.base, "reachable": False}), "down")
        self.assertEqual(
            health({**self.base, "vuln_severity": "critical", "vulns": 1}), "critical"
        )
        self.assertEqual(health({**self.base, "attacks": 12}), "critical")
        self.assertEqual(health({**self.base, "alerts": 1}), "warning")
        self.assertEqual(health({**self.base, "reachable": None}), "unknown")
        self.assertEqual(health(self.base), "ok")


class AccessTests(unittest.TestCase):
    def test_every_route_needs_a_session(self):
        with TestClient(app) as client:
            self.assertEqual(client.get("/topology").status_code, 401)
            self.assertEqual(
                client.put("/topology/layout", json={"positions": []}).status_code, 401
            )
            self.assertEqual(client.delete("/topology/layout").status_code, 401)
            body = {
                "source": "00000000-0000-0000-0000-000000000001",
                "target": "00000000-0000-0000-0000-000000000002",
            }
            for path in ("/topology/links", "/topology/links/remove"):
                self.assertEqual(client.post(path, json=body).status_code, 401)
            self.assertEqual(client.post("/topology/links/restore").status_code, 401)
