import asyncio
import os
import ssl
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from sentinel_api import ai, geoip
from sentinel_api.detections import RULES, _zscore
from sentinel_api.exposure import CHECK_MITRE, PORT_CHECKS, _tls_findings, score
from sentinel_api.flows import extract
from sentinel_api.main import app
from sentinel_api.syslog_parse import parse

FIXTURE = Path(__file__).with_name("fixtures") / "test-geoip.mmdb"


def self_signed(days: int) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return (
        certificate.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


class GeoFlowTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"GEOIP_DB_PATH": str(FIXTURE)})
        self.env.start()
        geoip.lookup.cache_clear()

    def tearDown(self):
        self.env.stop()
        geoip.lookup.cache_clear()

    def test_lookup_uses_the_offline_database_and_skips_private_addresses(self):
        place = geoip.lookup("185.220.1.5")
        self.assertEqual((place.country, place.city), ("DE", "Frankfurt"))
        self.assertIsNone(geoip.lookup("192.168.1.1"))
        self.assertIsNone(geoip.lookup("not-an-ip"))
        self.assertEqual(geoip.database_info()["type"], "GeoIP2-City")

    def test_flows_from_each_firewall_vendor(self):
        cases = [
            (
                b'<189>devname="FG" logid="1" type="traffic" subtype="forward" srcip=185.220.1.5 '
                b'dstip=192.168.1.10 dstport=22 action="deny"',
                "deny",
                "DE",
                22,
            ),
            (
                b'<189>devname="FG" logid="2" type="utm" subtype="ips" srcip=5.255.255.7 '
                b'dstip=192.168.1.10 dstport=443 action="dropped"',
                "threat",
                "RU",
                443,
            ),
            (
                b"<14>May  1 10:00:00 PA 1,2024/05/01,01,TRAFFIC,end,1,2024/05/01,192.168.1.5,8.8.8.8,0,0,"
                b"r,,,dns,vsys1,trust,untrust,e1,e2,log,x,1,1,5353,53,0,0,0x0,udp,allow,100",
                "allow",
                None,
                53,
            ),
            (
                b"<134>CEF:0|Check Point|VPN-1|R81|Log|Drop|5|act=Drop src=103.21.244.9 dst=10.0.0.2 dpt=3389",
                "deny",
                "CN",
                3389,
            ),
            (
                b"<30>Dec 15 10:00:00 MikroTik firewall,info drop input: proto TCP (SYN), "
                b"200.1.2.3:51000->192.168.88.1:8291, len 60",
                "deny",
                "BR",
                8291,
            ),
            (
                b'<164>%ASA-4-106023: Deny tcp src outside:196.1.2.3/4444 dst inside:10.1.1.5/445 by access-group "o"',
                "deny",
                "ZA",
                445,
            ),
        ]
        for raw, action, country, port in cases:
            with self.subTest(raw=raw[:40]):
                flow = extract(parse(raw))
                self.assertEqual((flow.action, flow.dst_port), (action, port))
                self.assertEqual(
                    flow.src_place.country if flow.src_place else None, country
                )

    def test_internal_only_traffic_is_not_mapped(self):
        raw = b'<189>devname="FG" logid="1" type="traffic" srcip=10.0.0.1 dstip=10.0.0.2 action="accept"'
        self.assertIsNone(extract(parse(raw)))
        self.assertIsNone(extract(parse(b"<13>plain message")))


class ExposureTests(unittest.TestCase):
    def test_score_and_mitre_mapping(self):
        self.assertEqual(score([]), 100)
        self.assertEqual(score(["critical", "high", "low"]), 64)
        self.assertEqual(score(["critical"] * 10), 0)
        for check in PORT_CHECKS:
            self.assertIn(check.key, CHECK_MITRE)
        self.assertEqual(len({check.port for check in PORT_CHECKS}), len(PORT_CHECKS))

    def test_tls_findings_report_expiry_and_self_signed_certificates(self):
        certificate, key = self_signed(10)
        with tempfile.TemporaryDirectory() as folder:
            cert_path, key_path = Path(folder, "c.pem"), Path(folder, "k.pem")
            cert_path.write_bytes(certificate)
            key_path.write_bytes(key)
            context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            context.load_cert_chain(cert_path, key_path)

            async def scenario():
                server = await asyncio.start_server(
                    lambda r, w: w.close(), "127.0.0.1", 0, ssl=context
                )
                port = server.sockets[0].getsockname()[1]
                findings = await _tls_findings("127.0.0.1", port, 2)
                server.close()
                return port, findings

            port, findings = asyncio.run(scenario())
        keys = {finding.check_key for finding in findings}
        self.assertEqual(keys, {f"tls_expiring:{port}", f"tls_self_signed:{port}"})


class DetectionAndAiTests(unittest.TestCase):
    def test_zscore_needs_history_and_flags_spikes(self):
        self.assertEqual(_zscore(100, [1, 2]), 0.0)
        history = [10, 12, 9, 11, 10, 8, 12, 11, 10, 9, 10, 11]
        self.assertGreater(_zscore(200, history), 4)
        self.assertLess(_zscore(11, history), 1)
        self.assertTrue(
            all(
                rule.severity in {"low", "medium", "high", "critical"}
                for rule in RULES.values()
            )
        )

    def test_builtin_explanation_is_localized_and_structured(self):
        incident = {
            "rule_key": "auth_bruteforce",
            "source_ip": "203.0.113.5",
            "event_count": 9,
            "title": "x",
            "mitre": "T1110",
        }
        uz = ai.builtin_explanation(incident, "uz")
        self.assertIn("Nima bo‘ldi", uz)
        self.assertIn("203.0.113.5", uz)
        self.assertIn("T1110 Brute Force", uz)
        self.assertIn(
            "What happened",
            ai.builtin_explanation({**incident, "rule_key": "unknown"}, "en"),
        )
        answer = ai.builtin_posture(
            {
                "open_incidents": [{"severity": "high", "title": "t"}],
                "open_findings": {"high": 2},
            },
            "uz",
        )
        self.assertIn("Ochiq hodisalar: 1", answer)

    def test_ollama_must_stay_on_the_private_network(self):
        with patch.dict(
            os.environ,
            {"OLLAMA_URL": "http://8.8.8.8:11434", "OLLAMA_ALLOW_REMOTE": "false"},
        ):
            self.assertFalse(ai.ollama_config()["allowed"])
            with self.assertRaises(ai.AiUnavailable):
                ai.ollama_generate("hi")
        with patch.dict(os.environ, {"OLLAMA_URL": "http://192.168.1.50:11434"}):
            self.assertTrue(ai.ollama_config()["allowed"])
        with patch.dict(
            os.environ, {"OLLAMA_URL": "http://host.docker.internal:11434"}
        ):
            self.assertTrue(ai.ollama_config()["allowed"])

    def test_security_endpoints_require_a_session(self):
        with TestClient(app) as client:
            for method, path in (
                ("get", "/security/overview"),
                ("get", "/incidents"),
                ("patch", f"/incidents/{uuid4()}"),
                ("post", f"/incidents/{uuid4()}/explain"),
                ("get", "/detection-rules"),
                ("get", "/iocs"),
                ("post", "/iocs"),
                ("get", "/exposure"),
                ("post", "/exposure/scan"),
                ("post", "/simulations"),
                ("get", "/security/coverage"),
                ("get", "/ai/status"),
                ("post", "/ai/ask"),
                ("get", "/geo/traffic"),
            ):
                with self.subTest(path=path):
                    self.assertEqual(getattr(client, method)(path).status_code, 401)
