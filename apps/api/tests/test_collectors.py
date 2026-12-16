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

    def test_only_results_accept_large_bodies(self):
        big = "x" * (64 * 1024)
        with mock.patch.object(collectors, "connect_postgres") as db:
            response = self.client.post(
                "/collector-agent/enroll", json={"token": "nzc_x", "host": big}
            )
            self.assertEqual(response.status_code, 413)
            response = self.client.post(
                "/collector-agent/results", json={"results": [], "pad": big}
            )
            self.assertEqual(response.status_code, 401)  # read, then refused: no secret
            db.assert_not_called()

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


V3 = {
    "name": "core",
    "version": "v3",
    "match": ["10.0.0.0/24"],
    "username": "nazar",
    "auth_protocol": "SHA-256",
    "auth_key": "auth-secret-1",
    "priv_protocol": "AES-128",
    "priv_key": "priv-secret-1",
}


class SnmpAgentTests(unittest.TestCase):
    def test_profiles_are_validated_and_never_print_secrets(self):
        profile = ca.SnmpProfile(V3)
        self.assertTrue(profile.covers("10.0.0.9"))
        self.assertFalse(profile.covers("10.0.1.9"))
        self.assertNotIn("secret", repr(profile))
        v2 = ca.SnmpProfile(
            {
                "version": "v2c",
                "community": "c0mm",
                "match": ["192.168.1.0/24"],
                "port": 1161,
            }
        )
        self.assertEqual((v2.version, v2.port), ("v2c", 1161))
        for bad in (
            {**V3, "version": "v1"},
            {**V3, "match": []},
            {**V3, "auth_key": "short"},
            {**V3, "priv_protocol": "DES"},
            {**V3, "port": 0},
            {"version": "v2c", "match": ["10.0.0.0/8"]},
        ):
            with self.assertRaises(ValueError):
                ca.SnmpProfile(bad)

    def test_profile_file(self):
        self.assertEqual(ca.load_snmp_profiles(""), [])
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "snmp.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"profiles": [V3]}, handle)
            os.chmod(path, 0o600)
            self.assertEqual([p.name for p in ca.load_snmp_profiles(path)], ["core"])
            with open(path, "w", encoding="utf-8") as handle:
                json.dump([V3], handle)
            with self.assertRaises(ValueError):
                ca.load_snmp_profiles(path)

    def test_only_matching_targets_are_read_and_values_are_sent(self):
        read = []

        def snmp(address, profile, timeout):
            read.append((address, profile.name))
            return {"ok": True, "version": "v3", "sys_name": "core-sw"}

        client = FakeClient(
            {
                "targets": [
                    {"asset_id": ASSET, "address": "10.0.0.5"},
                    {"asset_id": str(uuid4()), "address": "10.9.0.5"},
                ]
            }
        )

        def pinger(address, timeout):
            return {"reachable": True, "latency_ms": 1, "error": None}

        agent = ca.Agent(client, pinger, profiles=[ca.SnmpProfile(V3)], snmp=snmp)
        agent.cycle()
        self.assertEqual(read, [("10.0.0.5", "core")])
        by_asset = {r["asset_id"]: r for r in client.sent[0]}
        self.assertEqual(by_asset[ASSET]["snmp"]["sys_name"], "core-sw")
        self.assertEqual(sum("snmp" in r for r in client.sent[0]), 1)
        self.assertNotIn("auth-secret-1", json.dumps(client.sent))

    def test_without_pysnmp_the_read_reports_unavailable(self):
        with mock.patch.object(ca, "snmp_available", return_value=False):
            self.assertEqual(
                ca.snmp_read("10.0.0.5", ca.SnmpProfile(V3), 1000),
                {"ok": False, "version": "v3", "error": "unavailable"},
            )

    def test_batches_stay_under_the_body_limit(self):
        client = FakeClient()
        agent = ca.Agent(client, None)
        agent.enqueue([{"asset_id": ASSET, "pad": "x" * 4000} for _ in range(120)])
        agent.flush()
        self.assertGreater(len(client.sent), 1)
        self.assertEqual(sum(map(len, client.sent)), 120)
        for batch in client.sent:
            self.assertLessEqual(
                len(json.dumps({"results": batch})), collectors.AGENT_BODY_BYTES
            )

    def test_a_refused_batch_is_dropped_and_the_rest_still_flows(self):
        class Refusing(FakeClient):
            def call(self, method, path, body=None):
                if any(r.get("bad") for r in body["results"]):
                    raise HTTPError(path, 422, "Unprocessable", {}, None)
                return super().call(method, path, body)

        client = Refusing()
        agent = ca.Agent(client, None)
        agent.enqueue([{"asset_id": ASSET, "bad": True}])
        agent.flush()
        agent.enqueue([{"asset_id": ASSET}])
        agent.flush()
        self.assertEqual(client.sent, [[{"asset_id": ASSET}]])
        self.assertEqual(agent.queue, [])

    def test_server_errors_keep_the_batch_for_the_next_cycle(self):
        class Busy(FakeClient):
            def call(self, method, path, body=None):
                raise HTTPError(path, 503, "Unavailable", {}, None)

        agent = ca.Agent(Busy(), None)
        agent.enqueue([{"asset_id": ASSET}])
        with self.assertRaises(HTTPError):
            agent.flush()
        self.assertEqual(len(agent.queue), 1)

    def test_aes_256_uses_the_standard_key_and_aes_256_c_the_cisco_one(self):
        self.assertIsNotNone(ca.SnmpProfile({**V3, "priv_protocol": "AES-256-C"}))
        fake = mock.MagicMock()
        modules = {
            "pysnmp": fake,
            "pysnmp.hlapi": fake.hlapi,
            "pysnmp.hlapi.v3arch": fake.hlapi.v3arch,
            "pysnmp.hlapi.v3arch.asyncio": fake.hlapi.v3arch.asyncio,
        }
        snmp = fake.hlapi.v3arch.asyncio
        with mock.patch.dict("sys.modules", modules):
            for name, expected in (
                ("AES-256", snmp.usmAesBlumenthalCfb256Protocol),
                ("AES-256-C", snmp.usmAesCfb256Protocol),
            ):
                ca._snmp_auth(ca.SnmpProfile({**V3, "priv_protocol": name}))
                self.assertIs(
                    snmp.UsmUserData.call_args.kwargs["privProtocol"], expected
                )


class SnmpApiTests(unittest.TestCase):
    def test_snmp_result_is_strict(self):
        ok = collectors.SnmpResult(
            ok=True,
            version="v2c",
            sys_object_id=".1.3.6.1.4.1.14988.1",
            uptime_seconds=5,
        )
        self.assertEqual(ok.uptime_seconds, 5)
        for bad in (
            {"ok": True, "version": "v3", "error": "timeout"},
            {"ok": False, "version": "v3"},
            {"ok": True, "version": "v1"},
            {"ok": True, "version": "v3", "community": "public"},
        ):
            with self.assertRaises(ValueError):
                collectors.SnmpResult(**bad)
        # A value that is not an OID is dropped; rejecting it would fail the agent's whole batch every cycle.
        for odd in ("1.3; DROP", "1." * 100, 42, "Linux"):
            self.assertIsNone(
                collectors.SnmpResult(
                    ok=True, version="v3", sys_object_id=odd
                ).sys_object_id
            )
        self.assertEqual(
            collectors.clean_text("Router\x1b[31m OS\n 7.15 "), "Router [31m OS 7.15"
        )

    def test_vendor_from_object_id_and_description(self):
        from sentinel_api import vendors

        self.assertEqual(vendors.identify("1.3.6.1.4.1.14988.1", None), "mikrotik")
        self.assertEqual(
            vendors.identify("1.3.6.1.4.1.9.1.1208", "Cisco IOS Software"), "cisco"
        )
        self.assertEqual(
            vendors.identify("1.3.6.1.4.1.8072.3.2.10", "FortiGate-60F v7.4"),
            "fortinet",
        )
        self.assertEqual(vendors.identify("1.3.6.1.4.1.25461.2.3.38", None), "paloalto")
        self.assertEqual(
            vendors.identify("1.3.6.1.4.1.2620.1.6.123", "Linux gw 3.10"), "checkpoint"
        )
        self.assertIsNone(vendors.identify(None, "something"))


if __name__ == "__main__":
    unittest.main()
