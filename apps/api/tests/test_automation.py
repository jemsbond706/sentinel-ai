import unittest
from unittest import mock
from uuid import uuid4

from pydantic import ValidationError

from sentinel_api import automation


class FakeConnection:
    """Records SQL; INSERT ... RETURNING answers with a row unless told otherwise."""

    def __init__(self, returning=True, existing=None):
        self.sql = []
        self.returning = returning
        self.existing = existing

    def execute(self, sql, params=None):
        self.sql.append(sql)
        row = (1,) if self.returning else None
        if sql.lstrip().startswith("SELECT id, seq FROM incidents"):
            row = self.existing
        return mock.Mock(fetchone=mock.Mock(return_value=row))


def rule(actions, playbook=None, trigger="attack"):
    return {
        "id": uuid4(),
        "name": "test rule",
        "trigger": trigger,
        "actions": actions,
        "playbook": playbook,
    }


ATTACKER = {
    "key": "attack:45.155.205.233:2026-12-16",
    "ip": "45.155.205.233",
    "title": "Attacks",
    "severity": "critical",
    "detail": "5 event(s)",
    "vendor": "fortigate",
}


class RuleInputTests(unittest.TestCase):
    def test_actions_must_fit_the_trigger(self):
        with self.assertRaises(ValidationError):
            automation.RuleInput(
                name="x down", trigger="device_down", actions=["propose_block"]
            )
        with self.assertRaises(ValidationError):
            automation.RuleInput(
                name="dup", trigger="attack", actions=["notify", "notify"]
            )
        with self.assertRaises(ValidationError):
            automation.RuleInput(name="bad", trigger="attack", actions=["shell"])

    def test_playbook_is_checked_and_dropped_when_unused(self):
        with self.assertRaises(ValidationError):
            automation.RuleInput(
                name="playbook rule",
                trigger="attack",
                actions=["playbook"],
                playbook="nope",
            )
        ok = automation.RuleInput(
            name="playbook rule", trigger="attack", actions=["notify"], playbook="nope"
        )
        self.assertIsNone(ok.playbook)
        key = next(iter(automation.playbooks.PLAYBOOKS))
        self.assertEqual(
            automation.RuleInput(
                name="playbook rule",
                trigger="attack",
                actions=["incident", "playbook"],
                playbook=key,
            ).playbook,
            key,
        )

    def test_templates_are_valid_rules(self):
        for template in automation.TEMPLATES:
            fields = {k: v for k, v in template.items() if k != "key"}
            automation.RuleInput(name=template["key"], **fields)


class ActTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(automation, "write_event")
        self.events = patcher.start()
        self.addCleanup(patcher.stop)

    def test_attack_rule_opens_incident_and_waits_for_approval(self):
        incident = uuid4()
        connection = FakeConnection()
        with (
            mock.patch("sentinel_api.agent.open_incident", return_value=incident),
            mock.patch.object(automation.threat_intel, "lookup", return_value=None),
        ):
            status, steps, incident_id = automation.act(
                connection,
                uuid4(),
                rule(["incident", "enrich", "notify", "propose_block"]),
                ATTACKER,
            )
        self.assertEqual(status, "waiting_approval")
        self.assertEqual(incident_id, incident)
        self.assertEqual(
            [s["result"] for s in steps], ["done", "done", "done", "waiting"]
        )
        self.assertTrue(any("agent_proposals" in sql for sql in connection.sql))
        self.events.assert_called_once()

    def test_internal_or_benign_addresses_are_never_proposed_for_blocking(self):
        connection = FakeConnection()
        internal = {**ATTACKER, "ip": "10.0.0.5"}
        status, steps, _ = automation.act(
            connection, uuid4(), rule(["propose_block"]), internal
        )
        self.assertEqual((status, steps[0]["result"]), ("done", "skipped"))
        with (
            mock.patch.object(
                automation.threat_intel,
                "lookup",
                return_value={"verdict": "benign", "feeds": []},
            ),
            mock.patch.object(
                automation.threat_intel, "short", return_value="GreyNoise: benign"
            ),
        ):
            _, steps, _ = automation.act(
                connection, uuid4(), rule(["enrich", "propose_block"]), ATTACKER
            )
        self.assertEqual(steps[1]["result"], "skipped")
        self.assertFalse(any("agent_proposals" in sql for sql in connection.sql))

    def test_an_open_incident_is_reused_not_duplicated(self):
        agent_incident = uuid4()
        connection = FakeConnection(existing=(agent_incident, 17))
        subject = {**ATTACKER, "related": ["attack:45.155.205.233"]}
        with mock.patch("sentinel_api.agent.open_incident") as opened:
            _, steps, incident_id = automation.act(
                connection, uuid4(), rule(["incident"]), subject
            )
        opened.assert_not_called()
        self.assertEqual(incident_id, agent_incident)
        self.assertEqual(
            steps[0],
            {
                "action": "incident",
                "result": "skipped",
                "detail": "INC-0017 already open",
            },
        )

    def test_playbook_needs_an_incident(self):
        key = next(iter(automation.playbooks.PLAYBOOKS))
        _, steps, _ = automation.act(
            FakeConnection(), uuid4(), rule(["playbook"], key), ATTACKER
        )
        self.assertEqual(steps[0]["result"], "skipped")
        incident = {
            "key": "incident:x",
            "incident_id": uuid4(),
            "title": "INC",
            "severity": "critical",
            "detail": "",
        }
        connection = FakeConnection()
        status, steps, _ = automation.act(
            connection, uuid4(), rule(["playbook"], key, "incident"), incident
        )
        self.assertEqual((status, steps[0]["result"]), ("done", "done"))
        self.assertIn("incident_playbooks", connection.sql[0])

    def test_a_failing_step_does_not_stop_the_others(self):
        class Broken(FakeConnection):
            def execute(self, sql, params=None):
                if "agent_proposals" in sql:
                    raise automation.psycopg.errors.QueryCanceled()
                return super().execute(sql, params)

        status, steps, _ = automation.act(
            Broken(), uuid4(), rule(["notify", "propose_block"]), ATTACKER
        )
        self.assertEqual(status, "partial")
        self.assertEqual([s["result"] for s in steps], ["done", "failed"])


if __name__ == "__main__":
    unittest.main()
