import json
import os
import stat
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from unittest import mock
from urllib.error import HTTPError
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import collector_agent as ca
from sentinel_api import collectors
from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app

ASSET = str(uuid4())


class AddressTests(unittest.TestCase):
    def test_only_private_unicast_addresses_are_pinged(self):
        for good in ("10.1.2.3", "192.168.0.10", "172.16.5.5", "100.64.0.9", "fd00::5"):
            self.assertEqual(ca.safe_address(good), good)
        for bad in (
            "8.8.8.8",
            "127.0.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "0.0.0.0",
            "::1",
            "10.0.0.1; rm -rf /",
            "-c 100 10.0.0.1",
            "example.lan",
            "",
        ):
            self.assertIsNone(ca.safe_address(bad), bad)

    def test_ping_command_per_system_sends_one_echo(self):
        self.assertEqual(
            ca.ping_command("10.0.0.5", 1000, "Linux"),
            ["ping", "-4", "-n", "-c", "1", "-W", "1", "10.0.0.5"],
        )
        self.assertEqual(ca.ping_command("fd00::5", 1000, "Linux")[:2], ["ping", "-6"])
        self.assertEqual(
            ca.ping_command("10.0.0.5", 800, "Windows"),
            ["ping", "-4", "-n", "1", "-w", "800", "10.0.0.5"],
        )
        self.assertEqual(
            ca.ping_command("10.0.0.5", 800, "Darwin")[-3:], ["-W", "800", "10.0.0.5"]
        )

    def test_latency_parsing(self):
        self.assertEqual(
            ca.parse_latency("64 bytes from 10.0.0.5: icmp_seq=1 ttl=64 time=0.412 ms"),
            0,
        )
        self.assertEqual(
            ca.parse_latency("Reply from 10.0.0.5: bytes=32 time=14ms TTL=63"), 14
        )
        self.assertEqual(
            ca.parse_latency("Reply from 10.0.0.5: bytes=32 time<1ms TTL=128"), 1
        )
        self.assertEqual(ca.parse_latency("Antwort von 10.0.0.5: Zeit=3ms"), None)
        self.assertEqual(ca.parse_latency("time=12,7 ms"), 13)

    def test_ping_outcomes(self):
        def runner(code, out):
            return lambda *a, **k: subprocess.CompletedProcess(a, code, out, "")

        self.assertEqual(
            ca.ping("10.0.0.5", 1000, runner(0, "time=3.2 ms")),
            {"reachable": True, "latency_ms": 3, "error": None},
        )
        # Windows answers 0 for "Destination host unreachable" sent by a router: no time, so down.
        self.assertFalse(
            ca.ping("10.0.0.5", 1000, runner(0, "Destination host unreachable."))[
                "reachable"
            ]
        )
        self.assertEqual(
            ca.ping("10.0.0.5", 1000, runner(1, ""))["error"], "unreachable"
        )

        def slow(*a, **k):
            raise subprocess.TimeoutExpired("ping", 3)

        self.assertEqual(ca.ping("10.0.0.5", 1000, slow)["error"], "timeout")


class FakeClient:
    def __init__(self, tasks=None, fail=0):
        self.tasks = tasks or {}
        self.sent: list[list] = []
        self.fail = fail

    def call(self, method, path, body=None):
        if path.endswith("/tasks"):
            return self.tasks
        if self.fail:
            self.fail -= 1
            raise OSError("network down")
        self.sent.append(body["results"])
        return {"accepted": len(body["results"]), "duplicates": 0, "rejected": 0}


class AgentTests(unittest.TestCase):
    def pinger(self, address, timeout):
        self.pinged.append((address, timeout))
        return {"reachable": True, "latency_ms": 2, "error": None}

    def setUp(self):
        self.pinged = []

    def test_cycle_pings_only_safe_targets_and_sends(self):
        client = FakeClient(
            {
                "interval_seconds": 5,
                "timeout_ms": 99999,
                "targets": [
                    {"asset_id": ASSET, "address": "10.0.0.5"},
                    {"asset_id": str(uuid4()), "address": "8.8.8.8"},
                    {"asset_id": str(uuid4()), "address": "127.0.0.1"},
                ],
            }
        )
        agent = ca.Agent(client, self.pinger)
        self.assertEqual(agent.cycle(), 30)  # interval is clamped to 30..3600
        self.assertEqual(self.pinged, [("10.0.0.5", 5000)])  # timeout clamped too
        self.assertEqual(len(client.sent), 1)
        self.assertEqual(client.sent[0][0]["asset_id"], ASSET)
        self.assertTrue(client.sent[0][0]["observed_at"].endswith("+00:00"))

    def test_results_wait_in_a_bounded_queue_while_nazar_is_down(self):
        client = FakeClient(
            {"targets": [{"asset_id": ASSET, "address": "10.0.0.5"}]}, fail=1
        )
        agent = ca.Agent(client, self.pinger)
        agent.cycle()
        self.assertEqual((len(agent.queue), client.sent), (1, []))
        agent.cycle()
        self.assertEqual(len(agent.queue), 0)
        self.assertEqual(len(client.sent[0]), 2)  # the queued result is resent
        agent.enqueue([{"n": i} for i in range(ca.QUEUE_LIMIT + 10)])
        self.assertEqual(len(agent.queue), ca.QUEUE_LIMIT)
        self.assertEqual(agent.queue[0], {"n": 10})  # oldest dropped first

    def test_client_refuses_plain_http_and_maps_401_to_revoked(self):
        with self.assertRaises(ValueError):
            ca.Client("http://nazar.lan")

        def opener(request, **kwargs):
            self.assertEqual(request.get_header("Authorization"), "Bearer nzc_x")
            raise HTTPError(request.full_url, 401, "no", {}, None)

        client = ca.Client("https://nazar.lan/", opener)
        client.secret = "nzc_x"
        with self.assertRaises(ca.Revoked):
            client.call("GET", "/collector-agent/tasks")

    def test_secret_file_is_private(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "state.json")
            ca.save_secret(path, {"collector_id": ASSET, "secret": "nzc_s"})
            self.assertEqual(ca.load_secret(path), "nzc_s")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            with open(path, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["collector_id"], ASSET)
        self.assertEqual(ca.load_secret("/nonexistent/state.json"), "")


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.addCleanup(app.dependency_overrides.clear)

    def as_role(self, role):
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=uuid4(), role=role, username="u"
        )

    def test_tokens_and_hashes(self):
        token = collectors.new_token(collectors.ENROLLMENT_PREFIX)
        self.assertTrue(token.startswith("nze_"))
        self.assertGreaterEqual(len(token), 40)
        self.assertRegex(collectors.digest(token), "^[0-9a-f]{64}$")
        self.assertNotEqual(token, collectors.new_token(collectors.ENROLLMENT_PREFIX))
        for header in (
            "",
            "Bearer",
            "Bearer nze_x",
            "Basic nzc_x",
            "Bearer " + "nzc_" + "a" * 200,
        ):
            with self.assertRaises(Exception) as caught:
                collectors.agent_secret(header)
            self.assertEqual(caught.exception.status_code, 401, header)
        self.assertEqual(collectors.agent_secret("Bearer nzc_abc"), "nzc_abc")

    def test_agent_routes_need_a_collector_secret(self):
        with mock.patch.object(collectors, "connect_postgres") as db:
            for method, path in (
                ("GET", "/collector-agent/tasks"),
                ("POST", "/collector-agent/results"),
            ):
                for header in ({}, {"Authorization": "Bearer session-token"}):
                    response = self.client.request(
                        method, path, headers=header, json={}
                    )
                    self.assertEqual(response.status_code, 401, (path, header))
            db.assert_not_called()  # refused before the database is asked

    def test_enroll_refuses_other_tokens_without_details(self):
        with mock.patch.object(collectors, "connect_postgres") as db:
            response = self.client.post(
                "/collector-agent/enroll", json={"token": "nzc_" + "a" * 40}
            )
            self.assertEqual(response.status_code, 401)
            db.assert_not_called()
            response = self.client.post("/collector-agent/enroll", json={"token": "x"})
            self.assertEqual(response.json(), {"detail": "Invalid request"})

    def test_viewer_cannot_manage_collectors(self):
        self.as_role("viewer")
        zero = "00000000-0000-0000-0000-000000000000"
        for method, path, body in (
            ("POST", "/collectors", {"name": "Branch"}),
            ("PUT", f"/collectors/{zero}/targets", {"asset_ids": []}),
            ("POST", f"/collectors/{zero}/revoke", None),
            ("POST", f"/collectors/{zero}/token", None),
            ("GET", "/collectors/events", None),
        ):
            response = self.client.request(method, path, json=body)
            self.assertEqual(response.status_code, 403, path)

    def test_inputs_are_strict(self):
        self.as_role("admin")
        for body in (
            {"name": "x"},
            {"name": "Branch", "interval_seconds": 5},
            {"name": "Branch", "extra": 1},
        ):
            self.assertEqual(
                self.client.post("/collectors", json=body).status_code, 422
            )
        same = str(uuid4())
        zero = "00000000-0000-0000-0000-000000000000"
        response = self.client.put(
            f"/collectors/{zero}/targets", json={"asset_ids": [same, same]}
        )
        self.assertEqual(response.status_code, 422)

    def test_results_need_aware_times(self):
        with self.assertRaises(ValueError):
            collectors.Result(
                asset_id=uuid4(), reachable=True, observed_at=datetime(2026, 12, 7)
            )
        ok = collectors.Result(
            asset_id=uuid4(),
            reachable=False,
            observed_at=datetime.now(UTC),
            error="timeout",
        )
        self.assertEqual(ok.error, "timeout")
        with self.assertRaises(ValueError):
            collectors.Result(
                asset_id=uuid4(),
                reachable=False,
                observed_at=datetime.now(UTC),
                error="x",
            )


if __name__ == "__main__":
    unittest.main()
