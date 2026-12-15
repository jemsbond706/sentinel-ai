import json
import os
import threading
import unittest
from unittest.mock import patch

from mock_anthropic import LAST, serve

from sentinel_api import claude


class RoutingTests(unittest.TestCase):
    def test_incidents_route_by_severity(self):
        self.assertEqual(claude.route("explain_incident", "critical"), "critical")
        self.assertEqual(claude.route("explain_incident", "high"), "critical")
        self.assertEqual(claude.route("explain_incident", "medium"), "standard")
        self.assertEqual(claude.route("explain_incident", "low"), "fast")

    def test_questions_route_by_complexity_and_open_incidents(self):
        self.assertEqual(claude.route("ask", question="Holat?"), "fast")
        self.assertEqual(
            claude.route(
                "ask", question="Bugun qaysi qurilmalar eng ko‘p log yubordi va nega?"
            ),
            "fast",
        )
        self.assertEqual(claude.route("ask", question="x" * 80), "standard")
        self.assertEqual(
            claude.route("ask", question="Hodisa bo‘yicha tergov rejasini tuz"),
            "critical",
        )
        self.assertEqual(
            claude.route("ask", question="Holat?", critical_open=True), "critical"
        )
        self.assertEqual(claude.route("classify"), "fast")

    def test_budget_downgrades_then_stops(self):
        self.assertEqual(claude.downgrade("critical", 1, 15), "critical")
        self.assertEqual(claude.downgrade("critical", 12.5, 15), "standard")
        self.assertEqual(claude.downgrade("fast", 14, 15), "fast")
        self.assertIsNone(claude.downgrade("critical", 15, 15))
        self.assertIsNone(claude.downgrade("fast", 0, 0))

    def test_cost_uses_published_prices(self):
        usage = claude.Usage(input_tokens=1_000_000, output_tokens=1_000_000)
        self.assertEqual(usage.cost("claude-opus-5-5"), 24.0)
        self.assertEqual(usage.cost("claude-sonnet-5-5"), 12.0)
        self.assertEqual(
            usage.cost("claude-haiku-5-5"), 3.0
        )  # long-prompt tier above 100k tokens
        self.assertEqual(
            claude.Usage(input_tokens=10_000, output_tokens=1_000).cost(
                "claude-haiku-5-5"
            ),
            0.0015,
        )
        self.assertEqual(
            claude.Usage(cache_read_tokens=1_000_000).cost("claude-opus-5-5"), 0.2
        )
        self.assertEqual(claude.Usage(input_tokens=5).cost("unknown-model"), 0.0)


class RedactionTests(unittest.TestCase):
    def test_private_data_is_masked_and_restored(self):
        redactor = claude.Redactor(names=["core-sw-01", "lab"])
        text = (
            "Failed password for admin from 185.220.1.9 to 192.168.1.10 on core-sw-01; "
            'contact it@example.uz; snmp community=public123 password: "Secr3t!"'
        )
        masked = redactor.redact(text)
        for secret in (
            "192.168.1.10",
            "core-sw-01",
            "it@example.uz",
            "public123",
            "Secr3t!",
            " admin ",
        ):
            self.assertNotIn(secret, masked)
        self.assertIn(
            "185.220.1.9", masked
        )  # public attacker IP stays as threat context
        self.assertIn("[HOST-1]", masked)
        self.assertIn("[ASSET-1]", masked)
        restored = redactor.restore(
            "Block [HOST-1] and check [ASSET-1] owned by [USER-1]"
        )
        self.assertEqual(
            restored, "Block 192.168.1.10 and check core-sw-01 owned by admin"
        )


class ClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = serve(0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def env(self, key="test-key"):
        return patch.dict(
            os.environ,
            {
                "ANTHROPIC_API_KEY": key,
                "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{self.port}",
            },
        )

    def test_request_shape_routing_and_usage(self):
        with self.env():
            answer = claude.complete("system prompt", "user data", "critical")
        sent = json.load(open(LAST))
        self.assertEqual(sent["body"]["model"], "claude-opus-5-5")
        self.assertEqual(sent["body"]["output_config"], {"effort": "high"})
        self.assertEqual(
            sent["body"]["system"][0]["cache_control"], {"type": "ephemeral"}
        )
        self.assertEqual(
            {k.lower(): v for k, v in sent["headers"].items()}["anthropic-version"],
            claude.API_VERSION,
        )
        self.assertTrue(
            answer.text.startswith("**Nima bo‘ldi.** Mock claude-opus-5-5 (high)")
        )
        self.assertEqual(
            (answer.usage.input_tokens, answer.usage.cache_read_tokens), (1200, 300)
        )
        self.assertAlmostEqual(answer.usage.cost("claude-opus-5-5"), 0.02086, places=6)
        with self.env():
            self.assertIn(
                "claude-haiku-5-5 (low)", claude.complete("s", "u", "fast").text
            )

    def test_errors_are_safe_and_missing_key_is_refused(self):
        with (
            self.env("rate-limited"),
            patch("time.sleep"),
            self.assertRaises(claude.ClaudeUnavailable) as error,
        ):
            claude.complete("s", "u", "fast")
        self.assertIn("429", str(error.exception))
        with (
            patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""}),
            self.assertRaises(claude.ClaudeUnavailable),
        ):
            claude.complete("s", "u", "fast")
