"""The catalogue itself: exactly ninety-two agents, honest statuses, and nothing listed as built without a handler and a test."""

import json
import re
import unittest
from collections import Counter
from pathlib import Path

from sentinel_api import agent_handlers, agent_registry, agent_words, permissions
from sentinel_api.agent_registry import AGENTS, CONNECTORS

HERE = Path(__file__).parent
SOURCE = HERE.parent / "sentinel_api"
DOCS = HERE.parents[2] / "docs" / "agents"


class Catalogue(unittest.TestCase):
    def test_there_are_exactly_ninety_two_agents_in_the_six_groups(self):
        self.assertEqual(len(AGENTS), 92)
        self.assertEqual(
            dict(Counter(a["group"] for a in AGENTS.values())),
            {"blue": 30, "system": 15, "red": 12, "ai": 12, "command": 11, "grc": 12},
        )
        self.assertEqual(sum(agent_registry.EXPECTED.values()), 92)
        expected = [
            f"{letter}{n:02d}"
            for letter, group in agent_registry.GROUPS.items()
            for n in range(1, agent_registry.EXPECTED[group] + 1)
        ]
        self.assertEqual(list(AGENTS), expected)

    def test_names_and_slugs_are_unique_and_every_purpose_is_written_in_three_languages(
        self,
    ):
        self.assertEqual(len({a["name"] for a in AGENTS.values()}), 92)
        self.assertEqual(len({a["slug"] for a in AGENTS.values()}), 92)
        for agent in AGENTS.values():
            self.assertTrue(
                re.fullmatch(r"[a-z0-9-]{3,60}", agent["slug"]), agent["slug"]
            )
            self.assertEqual(set(agent["purpose"]), {"uz", "ru", "en"})
            self.assertTrue(
                all(len(text) > 15 for text in agent["purpose"].values()), agent["id"]
            )
            self.assertTrue(re.search("[а-яё]", agent["purpose"]["ru"]), agent["id"])
            self.assertIn(agent["kind"], agent_registry.KINDS)
            self.assertTrue(agent["inputs"] and agent["outputs"], agent["id"])

    def test_an_agent_is_built_exactly_when_it_has_a_handler(self):
        built = {
            key for key, agent in AGENTS.items() if agent["implementation"] != "PLANNED"
        }
        self.assertEqual(built, set(agent_handlers.HANDLERS))
        self.assertEqual(len(built), 66)
        # The twelve C agents are all built: each has a handler of its own and fixture tests.
        self.assertEqual(
            {key for key in built if key[0] == "C"}, {f"C{n:02d}" for n in range(1, 13)}
        )
        for key, agent in AGENTS.items():
            self.assertIn(agent["implementation"], agent_registry.IMPLEMENTATION)
            # Planned agents own no tool and no timetable: there is nothing to call.
            self.assertEqual(bool(agent["tools"]), key in built, key)
            self.assertEqual(bool(agent["schedule_minutes"]), key in built, key)
            self.assertTrue(
                all(tool.startswith("read:") for tool in agent["tools"]), key
            )

    def test_nothing_claims_to_be_verified_on_a_live_system(self):
        self.assertEqual(
            {a["implementation"] for a in AGENTS.values()},
            {"PLANNED", "CONTRACT_TESTED"},
        )

    def test_every_built_agent_has_fixture_tests_of_its_own(self):
        tests = "".join(
            (HERE / name).read_text(encoding="utf-8")
            for name in (
                "test_agent_handlers.py",
                "test_grc_agents.py",
                "test_agent_handlers_blue.py",
                "test_agent_handlers_ops.py",
                "test_agent_handlers_ai.py",
            )
        )
        for key in agent_handlers.HANDLERS:
            self.assertRegex(tests, rf"def test_(\w+_)?{key.lower()}_", key)
            self.assertIn(f'"{key}"', tests)

    def test_scopes_and_connectors_name_things_that_exist(self):
        for agent in AGENTS.values():
            for scope in agent["scopes"]:
                self.assertIn(scope["module"], permissions.MODULES, agent["id"])
                self.assertEqual(scope["action"], "view")
            for key in agent["connectors"]:
                self.assertIn(key, CONNECTORS, agent["id"])
        for key, (name, category, priority, adapter, page, proof) in CONNECTORS.items():
            self.assertTrue(name and category and proof, key)
            self.assertIn(priority, ("P0", "P1", "P2"), key)
            self.assertIn(adapter, ("built", "planned"), key)
            self.assertTrue(page is None or page.startswith("/"), key)

    def test_the_director_is_open_only_to_those_who_may_open_everything_it_sums_up(
        self,
    ):
        union = {
            scope["module"]
            for key in agent_handlers.BRIEFING
            for scope in AGENTS[key]["scopes"]
        }
        self.assertEqual({scope["module"] for scope in AGENTS["G11"]["scopes"]}, union)
        self.assertTrue(set(agent_handlers.BRIEFING) <= set(agent_handlers.HANDLERS))

    def test_the_published_registry_is_the_one_the_code_uses(self):
        published = json.loads(
            (DOCS / "agent_registry.json").read_text(encoding="utf-8")
        )
        self.assertEqual(published, json.loads(json.dumps(agent_registry.manifest())))
        self.assertEqual(len(published["agents"]), 92)


class Words(unittest.TestCase):
    def test_every_code_an_agent_can_say_has_words_in_three_languages(self):
        text = (SOURCE / "agent_handlers.py").read_text(encoding="utf-8")
        codes = set(re.findall(r'L\(\s*"([a-z0-9]+\.[a-z0-9_]+)"', text))
        for stem in re.findall(r'L\(\s*f"\{name\}\.([a-z_]+)"', text):
            codes |= {f"{name}.{stem}" for name in ("s11", "s12", "a05", "a07")}
        codes -= {
            "s11.events",
            "s11.passed",
            "s11.none",
            "s12.events",
            "s12.passed",
            "s12.none",
            "a05.unknown",
            "a05.alarms",
            "a07.unknown",
            "a07.alarms",
        }
        self.assertGreater(len(codes), 120)
        self.assertEqual(sorted(codes - set(agent_words.W)), [])
        plain = set(re.findall(r'(?:missing|advice)=\["([a-z_]+)"', text)) | set(
            re.findall(r'missing\.append\("([a-z_]+)"\)', text)
        )
        self.assertGreater(len(plain), 30)
        self.assertEqual(sorted(plain - set(agent_words.W)), [])
        for code, words in agent_words.W.items():
            self.assertEqual(len(words), 3, code)
            self.assertTrue(all(words), code)
            self.assertEqual(
                *(set(re.findall(r"\{(\w+)\}", w)) for w in words[:2]), code
            )
            self.assertEqual(
                *(set(re.findall(r"\{(\w+)\}", w)) for w in words[1:]), code
            )

    def test_states_and_refusals_have_words(self):
        codes = {"ok", "handler_not_built", "disabled", "stopped", "connector_missing", "connector_silent", "connector_stale", "last_run_failed", "no_access",
                 "not_configured", "never_seen", "silent", "stale", "some_failing", "adapter_not_built", "all_failing", "all_disabled"}  # fmt: skip
        self.assertEqual(
            sorted(c for c in codes if f"reason.{c}" not in agent_words.W), []
        )
        for code in ("needs_approval", "unknown_action", "stopped", "observer_mode", "bad_target", "protected_target", "already_decided", "permission_denied", "own_request", "expired", "digest_mismatch"):  # fmt: skip
            self.assertIn(f"policy.{code}", agent_words.W)
        from sentinel_api import agent_director, agent_policy

        for action in agent_policy.ACTIONS:
            self.assertIn(f"action.{action}", agent_words.W)
        for key in agent_director.SECTIONS:
            self.assertIn(f"section.{key}", agent_words.W)

    def test_an_unknown_code_is_shown_not_hidden_and_text_from_outside_stays_data(self):
        self.assertEqual(agent_words.say("no.such.code", "uz"), "no.such.code")
        self.assertEqual(
            agent_words.say("b01.summary", "en", {"total": "{critical} {0} %s"}),
            "{critical} {0} %s attack events were recorded in the period",
        )
        self.assertEqual(
            agent_words.say("b01.summary", "en", {}),
            "{total} attack events were recorded in the period",
        )
        self.assertEqual(
            agent_words.say(
                "b01.peak", "en", {"hour": "2026-12-30T09:00:00+00:00", "n": 4}
            ),
            "Busiest hour: 2026-12-30 09:00 UTC — 4 events",
        )
        self.assertEqual(
            agent_words.ref({"kind": "incident", "id": "abc", "label": "x"})["href"],
            "/incidents/abc",
        )
        self.assertIsNone(
            agent_words.ref({"kind": "address", "id": "8.8.8.8", "label": "x"})["href"]
        )


class Queries(unittest.TestCase):
    """An agent reads one organization. Tables without an organization are the shared feeds and two heartbeats."""

    SHARED = (
        "intel_feeds",
        "intel_indicators",
        "kev",
        "epss",
        "syslog_receiver_status",
        "analyzer_status",
    )

    def test_every_question_names_the_organization_and_none_writes(self):
        seen = 0
        for name in ("agent_handlers.py", "agent_connectors.py"):
            text = (SOURCE / name).read_text(encoding="utf-8")
            for sql in re.findall(r'"""(.*?)"""|"((?:SELECT|WITH) [^"]*)"', text, re.S):
                sql = " ".join(part for part in sql if part)
                if not re.match(r"\s*(SELECT|WITH)\b", sql):
                    continue
                seen += 1
                self.assertNotRegex(
                    sql,
                    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|GRANT|COPY)\b",
                    sql[:80],
                )
                tables = set(re.findall(r"\b(?:FROM|JOIN) ([a-z_]+)", sql)) - {
                    "LATERAL"
                }
                if tables - set(self.SHARED):
                    self.assertIn("org_id", sql, sql[:80])
        self.assertGreater(seen, 40)


if __name__ == "__main__":
    unittest.main()
