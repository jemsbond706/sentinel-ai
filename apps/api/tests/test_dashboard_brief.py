"""AI dashboard brief: plain-language fallback and model narration (no database)."""

import unittest

from sentinel_api import dashboard_brief as db


def _facts(**over):
    base = {
        "posture": "good",
        "score": 100,
        "events_24h": 0,
        "log_sources": 3,
        "attackers": 0,
        "open_incidents": 0,
        "critical_incidents": 0,
        "high_incidents": 0,
        "kev": 0,
        "critical_vulns": 0,
        "high_vulns": 0,
        "overdue_vulns": 0,
        "device_problems": 0,
    }
    base.update(over)
    return base


class FakeResult:
    def __init__(self, text):
        self.text = text
        self.prompt_tokens = 11
        self.completion_tokens = 22
        self.duration_ms = 1234


class FakeProvider:
    name = "ollama"

    def __init__(self, text):
        self._text = text
        self.calls = []

    def chat(self, model, messages, schema=None, max_tokens=None, **kw):
        self.calls.append((model, schema, max_tokens))
        return FakeResult(self._text)


class Fallback(unittest.TestCase):
    def test_all_clear_is_calm_and_grounded(self):
        brief = db.fallback(_facts(log_sources=4), "en")
        self.assertEqual(brief["posture"], "good")
        self.assertIn("steady", brief["headline"].lower())
        joined = " ".join(brief["highlights"])
        self.assertIn("No significant attack", joined)
        self.assertIn("No open incidents", joined)
        self.assertIn("4 log sources", joined)
        self.assertEqual(brief["action"], db.PHRASES["en"]["a"]["monitor"])

    def test_kev_is_the_top_action_and_appears(self):
        brief = db.fallback(
            _facts(posture="critical", kev=2, critical_vulns=5, open_incidents=1), "en"
        )
        self.assertEqual(brief["posture"], "critical")
        self.assertEqual(brief["action"], db.PHRASES["en"]["a"]["kev"])
        self.assertTrue(any("real attacks" in h for h in brief["highlights"]))

    def test_incidents_outrank_vulns_when_no_kev(self):
        brief = db.fallback(
            _facts(posture="attention", open_incidents=3, high_vulns=2), "en"
        )
        self.assertEqual(brief["action"], db.PHRASES["en"]["a"]["incidents"])

    def test_vulns_action_when_only_vulns(self):
        brief = db.fallback(_facts(posture="attention", high_vulns=4), "en")
        self.assertEqual(brief["action"], db.PHRASES["en"]["a"]["vulns"])

    def test_devices_action_when_only_devices(self):
        brief = db.fallback(_facts(posture="attention", device_problems=2), "en")
        self.assertEqual(brief["action"], db.PHRASES["en"]["a"]["devices"])

    def test_highlights_capped_at_four(self):
        brief = db.fallback(
            _facts(
                posture="critical",
                events_24h=500,
                attackers=9,
                open_incidents=4,
                kev=3,
                overdue_vulns=7,
                device_problems=5,
            ),
            "en",
        )
        self.assertLessEqual(len(brief["highlights"]), 4)

    def test_every_locale_has_a_brief(self):
        for locale in ("uz", "en", "ru"):
            brief = db.fallback(_facts(events_24h=12, open_incidents=1), locale)
            self.assertTrue(brief["headline"])
            self.assertTrue(brief["highlights"])
            self.assertTrue(brief["action"])

    def test_unknown_locale_falls_back_to_english(self):
        self.assertEqual(
            db.fallback(_facts(), "de")["headline"],
            db.PHRASES["en"]["headline"]["good"],
        )


class Narrate(unittest.TestCase):
    def test_no_provider_is_disabled(self):
        brief, error = db.narrate(_facts(), "en", None, "qwen3:4b")
        self.assertIsNone(brief)
        self.assertEqual(error, "disabled")

    def test_mock_model_is_disabled(self):
        provider = FakeProvider('{"headline":"x","highlights":["y"],"action":"z"}')
        brief, error = db.narrate(_facts(), "en", provider, "mock-chat")
        self.assertIsNone(brief)
        self.assertEqual(error, "disabled")
        self.assertEqual(provider.calls, [])

    def test_valid_json_becomes_a_brief_with_our_posture(self):
        text = (
            '{"posture":"good","headline":"All quiet today",'
            '"highlights":["No attacks seen.","Monitoring is healthy."],'
            '"action":"Keep watching."}'
        )
        provider = FakeProvider(text)
        brief, error = db.narrate(
            _facts(posture="attention"), "uz", provider, "qwen3:4b"
        )
        self.assertIsNone(error)
        # The posture is computed from data, never taken from the model.
        self.assertEqual(brief["posture"], "attention")
        self.assertEqual(brief["headline"], "All quiet today")
        self.assertEqual(len(brief["highlights"]), 2)
        self.assertEqual(brief["tokens"], (11, 22, 1234))
        # It asked with the schema and a token budget.
        self.assertIsNotNone(provider.calls[0][1])

    def test_markdown_and_code_are_stripped(self):
        text = (
            '{"headline":"`danger`","highlights":["```bad```","ok"],"action":"do `x`"}'
        )
        provider = FakeProvider(text)
        brief, _ = db.narrate(_facts(), "en", provider, "qwen3:4b")
        self.assertNotIn("`", brief["headline"])
        self.assertNotIn("`", " ".join(brief["highlights"]))

    def test_unparsable_output_falls_back(self):
        brief, error = db.narrate(
            _facts(), "en", FakeProvider("not json at all"), "qwen3:4b"
        )
        self.assertIsNone(brief)
        self.assertEqual(error, "unparsable")

    def test_empty_highlights_rejected(self):
        provider = FakeProvider('{"headline":"hi","highlights":[],"action":"go"}')
        brief, error = db.narrate(_facts(), "en", provider, "qwen3:4b")
        self.assertIsNone(brief)
        self.assertEqual(error, "empty")


if __name__ == "__main__":
    unittest.main()
