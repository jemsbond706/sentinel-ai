import json
import os
import unittest
from unittest import mock
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import metrics
from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app


def vector(rows):
    return [
        {"metric": labels, "value": [1765000000.0, value]} for labels, value in rows
    ]


HOST = {"instance": "node-exporter:9100", "job": "nazar-host", "name": "Nazar host"}
WEB = {"instance": "10.0.0.10:9100", "job": "servers"}
ANSWERS = {
    "up": vector(
        [
            (HOST, "1"),
            (WEB, "0"),
            ({"instance": "localhost:9090", "job": "prometheus"}, "1"),
        ]
    ),
    "cpu": vector([(HOST, "12.34")]),
    "memory": vector([(HOST, "91.2")]),
    "disk": vector([(HOST, "40")]),
    "load": vector([(HOST, "0.5")]),
    "cores": vector([(HOST, "8")]),
    "uptime": vector([(HOST, "3600")]),
    "memory_total": vector([(HOST, "16000000000")]),
}


class PanelTests(unittest.TestCase):
    """Panels over Prometheus: whole steps, joined tables and an honest answer when nobody exports a figure."""

    def setUp(self):
        self.enterContext(
            mock.patch.object(metrics, "available", return_value="http://prom")
        )

    def test_a_missing_exporter_is_not_a_zero(self):
        with (
            mock.patch.object(metrics, "query", return_value=[]),
            self.assertRaises(metrics.HTTPException) as caught,
        ):
            metrics.table(None, "hardware", 10)
        self.assertEqual(caught.exception.detail, {"code": "metrics_missing"})

    def test_columns_of_one_interface_become_one_row(self):
        def answer(_, promql):
            value = "1" if "network_up" in promql else "2048"
            return vector(
                [({"instance": "a:9100", "device": "eth0", "name": "db"}, value)]
            )

        with mock.patch.object(metrics, "query", answer):
            columns, rows = metrics.table(None, "interfaces", 10)
        self.assertEqual(columns[:3], ["server.name", "interface.name", "interface.up"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            (rows[0]["server.name"], rows[0]["interface.up"], rows[0]["interface.in"]),
            ("db", 1.0, 2048.0),
        )


class ExportedNameTests(unittest.TestCase):
    def test_a_service_keeps_its_name_when_the_target_has_one_too(self):
        rows = [
            ({"instance": "a:9100", "name": "db", "exported_name": n}, "1")
            for n in ("ssh.service", "tmp.mount")
        ]
        with (
            mock.patch.object(metrics, "available", return_value="http://prom"),
            mock.patch.object(metrics, "query", return_value=vector(rows)),
        ):
            got = metrics.table(None, "services", 10)[1]
        self.assertEqual(
            [(r["server.name"], r["service.name"]) for r in got],
            [("db", "ssh.service")],
        )


def fake_query(url, promql):
    for key, text in metrics.QUERIES.items():
        if text == promql:
            return ANSWERS[key]
    raise AssertionError(promql)


class CollectTests(unittest.TestCase):
    def test_states_and_values(self):
        with mock.patch.object(metrics, "query", side_effect=fake_query):
            found = metrics.collect("http://prometheus:9090")
        self.assertEqual([s["name"] for s in found], ["10.0.0.10", "Nazar host"])
        down, host = found
        self.assertEqual(
            (down["state"], down["reasons"], down["cpu"]),
            ("down", ["unreachable"], None),
        )
        self.assertEqual(host["state"], "warning")
        self.assertEqual(host["reasons"], ["memory"])
        self.assertEqual((host["cpu"], host["cores"]), (12.3, 8))

    def test_thresholds(self):
        base = {"up": True, "cpu": 10.0, "memory": 10.0, "disk": 10.0}
        self.assertEqual(metrics.state_of(base)[0], "healthy")
        self.assertEqual(
            metrics.state_of({**base, "disk": 96.0}), ("critical", ["disk"])
        )
        self.assertEqual(metrics.state_of({**base, "cpu": None})[0], "healthy")

    def test_nan_is_not_a_number(self):
        self.assertIsNone(metrics.number("NaN"))
        self.assertIsNone(metrics.number(None))


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.org = uuid4()
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=self.org, role="viewer"
        )
        self.addCleanup(app.dependency_overrides.clear)

    def get(self, env, slug="lab-one"):
        with (
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch.object(metrics, "org_slug", return_value=slug),
        ):
            return TestClient(app).get("/metrics/servers").json()

    def test_not_configured(self):
        self.assertEqual(self.get({"PROMETHEUS_URL": ""})["state"], "not_configured")
        self.assertEqual(
            self.get({"PROMETHEUS_URL": "file:///etc/passwd"})["state"],
            "not_configured",
        )

    def test_other_organizations_do_not_see_metrics(self):
        env = {"PROMETHEUS_URL": "http://prometheus:9090", "PROMETHEUS_ORGS": "lab-one"}
        with mock.patch.object(metrics, "collect") as collect:
            self.assertEqual(self.get(env, slug="lab-two")["state"], "not_shared")
            collect.assert_not_called()

    def test_unreachable_is_said_plainly(self):
        env = {"PROMETHEUS_URL": "http://127.0.0.1:9", "PROMETHEUS_ORGS": "lab-one"}
        self.assertEqual(self.get(env), {"state": "unreachable", "servers": []})

    def test_ok(self):
        env = {
            "PROMETHEUS_URL": "http://prometheus:9090",
            "PROMETHEUS_ORGS": "lab-one, lab-three",
        }
        with mock.patch.object(metrics, "query", side_effect=fake_query):
            body = self.get(env)
        self.assertEqual(body["state"], "ok")
        self.assertEqual(len(body["servers"]), 2)
        json.dumps(body)

    def test_anonymous(self):
        app.dependency_overrides.clear()
        self.assertEqual(TestClient(app).get("/metrics/servers").status_code, 401)


if __name__ == "__main__":
    unittest.main()
