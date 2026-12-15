import unittest
from unittest import mock
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import webscan, webscan_worker
from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app
from sentinel_api.scope_policy import Decision


class TargetTests(unittest.TestCase):
    def test_target_of(self):
        self.assertEqual(
            webscan.target_of("http://App.Lab.Internal:8080"),
            ("http://app.lab.internal:8080/", "app.lab.internal"),
        )
        self.assertEqual(
            webscan.target_of(" https://10.0.0.5/portal "),
            ("https://10.0.0.5/portal", "10.0.0.5"),
        )
        for bad, code in (
            ("ftp://10.0.0.5/", "not_a_web_address"),
            ("10.0.0.5", "not_a_web_address"),
            ("javascript:alert(1)", "not_a_web_address"),
            ("http://admin:pw@10.0.0.5/", "credentials_in_url"),
        ):
            with self.assertRaises(webscan.Refused) as refused:
                webscan.target_of(bad)
            self.assertEqual(refused.exception.code, code, bad)

    def test_resolution_must_stay_private(self):
        self.assertEqual(webscan.private_resolution("10.0.0.5"), ["10.0.0.5"])

        def resolver(addresses):
            return lambda host, port: [(2, 1, 6, "", (a, 0)) for a in addresses]

        self.assertEqual(
            webscan.private_resolution("app.lan", resolver(["192.168.1.10"])),
            ["192.168.1.10"],
        )
        for addresses in (
            ["8.8.8.8"],
            ["192.168.1.10", "93.184.216.34"],
            ["127.0.0.1"],
            ["169.254.169.254"],
            [],
        ):
            with self.assertRaises(webscan.Refused):
                webscan.private_resolution("app.lan", resolver(addresses))
        with self.assertRaises(webscan.Refused) as refused:
            webscan.private_resolution("8.8.8.8")
        self.assertEqual(refused.exception.code, "resolves_outside_scope")

        def broken(host, port):
            raise OSError("no such host")

        with self.assertRaises(webscan.Refused) as refused:
            webscan.private_resolution("missing.lan", broken)
        self.assertEqual(refused.exception.code, "does_not_resolve")

    def test_host_regex_stays_on_origin(self):
        import re

        pattern = re.compile(webscan_worker.host_regex("http://app.lan:8080/"))
        self.assertTrue(pattern.match("http://app.lan:8080/login?x=1"))
        self.assertTrue(pattern.match("http://app.lan:8080"))
        for other in (
            "http://app.lan:8081/",
            "https://app.lan:8080/",
            "http://appXlan:8080/",
            "http://app.lan:8080.evil.com/",
        ):
            self.assertIsNone(pattern.match(other), other)


class GroupTests(unittest.TestCase):
    def test_one_finding_per_rule(self):
        alerts = [
            {
                "pluginId": "10038",
                "name": "CSP Header Not Set",
                "riskcode": "2",
                "confidence": "High",
                "url": "http://a/1",
                "cweid": "693",
            },
            {
                "pluginId": "10038",
                "name": "CSP Header Not Set",
                "riskcode": "2",
                "confidence": "High",
                "url": "http://a/2",
                "cweid": "693",
            },
            {
                "pluginId": "10036",
                "name": "Server Leaks Version",
                "riskcode": "1",
                "url": "http://a/",
                "evidence": "nginx/1.18" + "x" * 400,
                "cweid": "-1",
            },
            {
                "pluginId": "10027",
                "alert": "Info Disclosure",
                "riskcode": "0",
                "url": "http://a/",
            },
            {
                "pluginId": "10116",
                "name": "ZAP is Out of Date",
                "risk": "Low",
                "url": "http://a/",
            },
            {
                "pluginId": "10020",
                "name": "Missing Anti-clickjacking Header",
                "risk": "Medium",
                "url": "http://a/",
            },
        ]
        found = webscan.group_alerts(alerts)
        self.assertEqual(
            [f["risk"] for f in found], ["medium", "medium", "low", "informational"]
        )
        self.assertNotIn("ZAP is Out of Date", [f["name"] for f in found])
        csp = next(f for f in found if f["plugin_id"] == "10038")
        self.assertEqual((csp["instances"], csp["cwe"]), (2, 693))
        leak = next(f for f in found if f["plugin_id"] == "10036")
        self.assertIsNone(leak["cwe"])
        self.assertEqual(len(leak["evidence"]), 300)
        self.assertEqual(found[-1]["name"], "Info Disclosure")


class FakeZap(webscan_worker.Zap):
    def __init__(self):
        super().__init__("http://zap:8090", "k" * 30)
        self.calls = []
        self.status = iter(["40", "100"])

    def call(self, path, **params):
        if any(part in path.lower() for part in webscan_worker.FORBIDDEN):
            raise webscan_worker.ZapError("forbidden ZAP component")
        self.calls.append((path, params))
        return {
            "spider/action/scan": {"scan": "1"},
            "spider/view/status": {"status": next(self.status, "100")},
            "spider/view/results": {"results": ["http://app.lan/", "http://app.lan/a"]},
            "pscan/view/recordsToScan": {"recordsToScan": "0"},
            "core/view/alerts": {
                "alerts": [{"pluginId": "1", "name": "x", "riskcode": "3"}]
            },
            "network/view/getRateLimitRules": {"getRateLimitRules": []},
        }.get(path, {"Result": "OK"})


class RunTests(unittest.TestCase):
    def test_safe_passive_and_rate_limited(self):
        zap = FakeZap()
        alerts, pages = webscan_worker.run(
            zap, "http://app.lan/", 3, sleep=lambda s: None
        )
        paths = [p for p, _ in zap.calls]
        self.assertEqual(paths[0], "core/action/setMode")
        self.assertEqual(zap.calls[0][1], {"mode": "protect"})
        self.assertIn("context/action/setContextInScope", paths)
        self.assertLess(
            paths.index("context/action/setContextInScope"),
            paths.index("spider/action/scan"),
        )
        self.assertLess(
            paths.index("network/action/addRateLimitRule"),
            paths.index("spider/action/scan"),
        )
        rule = dict(zap.calls[paths.index("network/action/addRateLimitRule")][1])
        self.assertEqual(rule["requestsPerSecond"], "3")
        spider = dict(zap.calls[paths.index("spider/action/scan")][1])
        self.assertEqual(spider["contextName"], "nazar")
        self.assertFalse(any("ascan" in p or "fuzz" in p for p in paths))
        options = dict((p, a) for p, a in zap.calls)
        self.assertEqual(
            options["spider/action/setOptionPostForm"], {"Boolean": "false"}
        )
        self.assertEqual(
            options["spider/action/setOptionProcessForm"], {"Boolean": "false"}
        )
        self.assertLess(
            paths.index("spider/action/setOptionPostForm"),
            paths.index("spider/action/scan"),
        )
        self.assertEqual((len(alerts), pages), (1, 2))

    def test_active_scanner_is_unreachable(self):
        zap = webscan_worker.Zap("http://zap:8090", "k" * 30, opener=mock.Mock())
        for path in (
            "ascan/action/scan",
            "ASCAN/action/scan",
            "fuzz/action/x",
            "bruteforce/action/scan",
            "script/action/load",
        ):
            with self.assertRaises(webscan_worker.ZapError):
                zap.call(path)
        zap.opener.assert_not_called()

    def test_spider_is_stopped_at_the_deadline(self):
        zap = FakeZap()
        zap.status = iter(["10"] * 1000)
        ticks = iter(range(0, 100000, 100))
        webscan_worker.run(
            zap, "http://app.lan/", 1, sleep=lambda s: None, clock=lambda: next(ticks)
        )
        self.assertIn("spider/action/stop", [p for p, _ in zap.calls])


class RouteTests(unittest.TestCase):
    def as_role(self, role):
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=uuid4(), role=role, username="u"
        )
        self.addCleanup(app.dependency_overrides.clear)
        return TestClient(app)

    def test_anonymous(self):
        client = TestClient(app)
        self.assertEqual(client.get("/webscans").status_code, 401)
        self.assertEqual(
            client.post("/webscans", json={"system_id": str(uuid4())}).status_code, 401
        )

    def test_viewers_cannot_start_checks(self):
        self.assertEqual(
            self.as_role("viewer")
            .post("/webscans", json={"system_id": str(uuid4())})
            .status_code,
            403,
        )

    def test_out_of_scope_is_refused_and_logged(self):
        client = self.as_role("admin")
        connection = mock.MagicMock()
        connection.execute.return_value.fetchone.return_value = (
            "Portal",
            "web_app",
            "http://portal.lan/",
        )
        db = mock.MagicMock()
        db.__enter__.return_value = connection
        with (
            mock.patch.object(webscan, "connect_postgres", return_value=db),
            mock.patch.object(
                webscan, "scope_decision", return_value=Decision(False, "not_in_scope")
            ),
            mock.patch.object(webscan, "write_event") as event,
        ):
            response = client.post("/webscans", json={"system_id": str(uuid4())})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["detail"], {"code": "not_in_scope"})
        self.assertEqual(event.call_args.args[2], "webscan.refused")

    def test_only_web_apps(self):
        client = self.as_role("admin")
        connection = mock.MagicMock()
        connection.execute.return_value.fetchone.return_value = (
            "Core",
            "network",
            "10.0.0.0/24",
        )
        db = mock.MagicMock()
        db.__enter__.return_value = connection
        with mock.patch.object(webscan, "connect_postgres", return_value=db):
            response = client.post("/webscans", json={"system_id": str(uuid4())})
        self.assertEqual(response.json()["detail"], {"code": "not_a_web_app"})


if __name__ == "__main__":
    unittest.main()
