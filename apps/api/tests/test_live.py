import asyncio
import os
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import ValidationError

from sentinel_api.live_api import DiscoveryJobInput, MonitoringInput, SnmpProfileInput
from sentinel_api.live_probe import ProbeReport, CheckOutcome, tcp
from sentinel_api.main import app
from sentinel_api.scope import (
    ScopeError,
    address_in_scope,
    hosts,
    validate_discovery,
    validate_network,
)
from sentinel_api.secrets_box import SecretsUnavailable, seal, unseal
from sentinel_api.syslog_parse import frames, parse
from sentinel_api.syslog_receiver import Router
from sentinel_api.vendors import identify, suggested_kind


class ScopeTests(unittest.TestCase):
    def test_private_networks_are_accepted(self):
        for value in ("192.168.1.0/24", "10.20.0.0/16", "172.16.5.0/24", "10.0.0.7"):
            with self.subTest(value=value):
                validate_network(value)

    def test_dangerous_or_huge_networks_are_refused(self):
        cases = {
            "127.0.0.0/8": "too_large",
            "127.0.0.0/24": "reserved",
            "169.254.169.254/32": "reserved",
            "224.0.0.0/24": "reserved",
            "10.0.0.0/8": "too_large",
            "192.168.1.1/24": "invalid",
            "8.8.8.0/24": "public",
            "nonsense": "invalid",
        }
        for value, code in cases.items():
            with self.subTest(value=value), self.assertRaises(ScopeError) as error:
                validate_network(value)
            self.assertEqual(error.exception.code, code)

    def test_public_networks_need_server_opt_in(self):
        with patch.dict(os.environ, {"LIVE_ALLOW_PUBLIC_NETWORKS": "true"}):
            self.assertEqual(str(validate_network("8.8.8.0/24")), "8.8.8.0/24")

    def test_addresses_and_discovery_stay_inside_approved_networks(self):
        networks = ["192.168.1.0/24"]
        self.assertTrue(address_in_scope("192.168.1.20", networks))
        self.assertFalse(address_in_scope("192.168.2.20", networks))
        self.assertFalse(address_in_scope("127.0.0.1", ["127.0.0.0/8"]))
        self.assertFalse(address_in_scope("not-an-ip", networks))
        validate_discovery("192.168.1.0/25", networks)
        for value, code in (
            ("192.168.2.0/24", "outside"),
            ("10.0.0.0/16", "discovery_too_large"),
        ):
            with self.subTest(value=value), self.assertRaises(ScopeError) as error:
                validate_discovery(value, ["10.0.0.0/16", *networks])
            self.assertEqual(error.exception.code, code)
        self.assertEqual(len(hosts(validate_discovery("192.168.1.0/30", networks))), 2)


class VendorTests(unittest.TestCase):
    def test_vendor_from_object_id_and_description(self):
        self.assertEqual(identify("1.3.6.1.4.1.14988.1", "RouterOS RB4011"), "mikrotik")
        self.assertEqual(identify("1.3.6.1.4.1.9.1.1208", "Cisco IOS"), "cisco")
        self.assertEqual(identify("1.3.6.1.4.1.12356.101.1.1", ""), "fortinet")
        self.assertEqual(identify("1.3.6.1.4.1.25461.2.3.1", None), "paloalto")
        self.assertEqual(
            identify("1.3.6.1.4.1.8072.3.2.10", "Linux gw 3.10 Gaia"), "checkpoint"
        )
        self.assertEqual(identify("1.3.6.1.4.1.8072.3.2.10", "Linux web 6.1"), "linux")
        self.assertIsNone(identify(None, None))
        self.assertEqual(suggested_kind("fortinet"), "firewall")
        self.assertEqual(suggested_kind(None, [3389]), "server")


class SyslogTests(unittest.TestCase):
    def test_vendor_formats(self):
        forti = parse(
            b'<189>date=2024-05-01 time=10:00:00 devname="FG100E" logid="0000000013" '
            b'type="traffic" subtype="forward" level="warning" action="deny"'
        )
        self.assertEqual(
            (forti.vendor, forti.event_type, forti.severity, forti.hostname),
            ("fortinet", "traffic/forward", 4, "FG100E"),
        )
        palo = parse(
            b"<14>May  1 10:00:00 PA-VM 1,2024/05/01 10:00:00,0123,THREAT,url,1,x,y"
        )
        self.assertEqual(
            (palo.vendor, palo.event_type, palo.hostname),
            ("paloalto", "THREAT/url", "PA-VM"),
        )
        checkpoint = parse(
            b'<134>1 2024-05-01T10:00:00Z gw CheckPoint 1 - [action:"Drop"; product:"Firewall"]'
        )
        self.assertEqual(
            (checkpoint.vendor, checkpoint.event_type), ("checkpoint", "Drop")
        )
        cef = parse(
            b"<134>CEF:0|Check Point|VPN-1|R81|Log|Accept|5|src=1.2.3.4 msg=hello world"
        )
        self.assertEqual(
            (cef.vendor, cef.fields["msg"], cef.severity),
            ("checkpoint", "hello world", 4),
        )
        cisco = parse(
            b"<187>12: *Mar  1 00:00:01.000: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down"
        )
        self.assertEqual(
            (cisco.vendor, cisco.event_type, cisco.severity),
            ("cisco", "LINK-UPDOWN", 3),
        )
        mikrotik = parse(
            b"<30>Dec 15 10:00:00 MikroTik system,info,account user admin logged in"
        )
        self.assertEqual((mikrotik.vendor, mikrotik.hostname), ("mikrotik", "MikroTik"))
        linux = parse(b"<38>Dec 15 10:00:00 web01 sshd[12]: Failed password for root")
        self.assertEqual(
            (linux.vendor, linux.app, linux.hostname, linux.severity),
            ("linux", "sshd", "web01", 6),
        )
        self.assertEqual(parse(b"plain text").message, "plain text")
        self.assertNotIn("\x1b", parse(b"<13>bad \x1b[31m escape").message)

    def test_tcp_framing(self):
        buffer = bytearray(b"<13>one\n9 <13>two!!<13>partial")
        self.assertEqual(frames(buffer), [b"<13>one", b"<13>two!!"])
        self.assertEqual(buffer, bytearray(b"<13>partial"))

    def test_router_matches_ip_then_unique_hostname(self):
        org, other = uuid4(), uuid4()
        router = Router(match_hostname=True)
        router.load(
            [
                (org, "a1", "10.0.0.1", "edge", "fw-hq"),
                (other, "b1", "10.0.0.9", "edge", None),
            ]
        )
        self.assertEqual(router.owners("10.0.0.1", parse(b"<13>x"))[0].asset_id, "a1")
        natted = "172.17.0.1"
        self.assertEqual(
            router.owners(natted, parse(b"<13>Dec 1 10:00:00 fw-hq x: y"))[0].asset_id,
            "a1",
        )
        self.assertEqual(
            router.owners(natted, parse(b"<13>Dec 1 10:00:00 10.0.0.9 x: y"))[
                0
            ].asset_id,
            "b1",
        )
        # "edge" exists in two organizations: ambiguous, so dropped.
        self.assertEqual(
            router.owners(natted, parse(b"<13>Dec 1 10:00:00 edge x: y")), []
        )
        strict = Router(match_hostname=False)
        strict.load([(org, "a1", "10.0.0.1", "edge", None)])
        self.assertEqual(
            strict.owners(natted, parse(b"<13>Dec 1 10:00:00 edge x: y")), []
        )


class ProbeTests(unittest.TestCase):
    def test_tcp_check_reports_open_and_refused_ports(self):
        async def scenario():
            server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            opened = await tcp("127.0.0.1", port, 1)
            server.close()
            await server.wait_closed()
            closed = await tcp("127.0.0.1", port, 1)
            return opened, closed

        opened, closed = asyncio.run(scenario())
        self.assertTrue(opened.ok)
        self.assertEqual((closed.ok, closed.error), (False, "refused"))

    def test_reachability_uses_any_successful_check(self):
        report = ProbeReport("10.0.0.1", icmp=CheckOutcome(False, None, "unreachable"))
        self.assertFalse(report.reachable)
        report.tcp[443] = CheckOutcome(True, 3)
        self.assertTrue(report.reachable)
        self.assertEqual(report.primary[0], "icmp")
        self.assertEqual(report.latency_ms, 3)


class SecretTests(unittest.TestCase):
    def test_secrets_round_trip_only_with_key(self):
        key = "a" * 43 + "="
        with patch.dict(os.environ, {"SENTINEL_SECRET_KEY": key}):
            sealed = seal("community")
            self.assertNotIn(b"community", sealed)
            self.assertEqual(unseal(sealed), "community")
        with (
            patch.dict(os.environ, {"SENTINEL_SECRET_KEY": ""}),
            self.assertRaises(SecretsUnavailable),
        ):
            seal("x")


class InputTests(unittest.TestCase):
    def test_monitoring_input_is_bounded(self):
        self.assertEqual(
            MonitoringInput(live=True, tcp_ports=[443, 22, 443]).tcp_ports, [22, 443]
        )
        for payload in (
            {"live": "yes"},
            {"live": True, "tcp_ports": [0]},
            {"live": True, "tcp_ports": list(range(1, 10))},
            {"live": True, "org_id": "x"},
        ):
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                MonitoringInput.model_validate(payload)
        with self.assertRaises(ValidationError):
            DiscoveryJobInput.model_validate(
                {"cidr": "10.0.0.0/24", "tcp_ports": [70000]}
            )
        profile = SnmpProfileInput(name="core", version="v2c", community="public")
        self.assertNotIn("public", repr(profile))

    def test_live_endpoints_require_a_session(self):
        with TestClient(app) as client:
            for method, path in (
                ("get", "/networks"),
                ("post", "/networks"),
                ("get", "/snmp-profiles"),
                ("get", "/logs"),
                ("get", "/overview"),
                ("get", "/discovery/jobs"),
                ("post", "/discovery/jobs"),
                ("put", f"/assets/{uuid4()}/monitoring"),
                ("post", f"/assets/{uuid4()}/probe"),
            ):
                with self.subTest(path=path):
                    self.assertEqual(getattr(client, method)(path).status_code, 401)
