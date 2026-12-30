"""The rules around the agents: default refusal, two people, expiry, the stop switch and the audit chain."""

import unittest
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sentinel_api import agent_policy as policy
from sentinel_api import permissions
from sentinel_api.agent_registry import AGENTS

AT = datetime(2026, 12, 30, 12, tzinfo=UTC)
ADVISOR = {"stopped": False, "mode": "advisor"}


def plan(**changes) -> dict:
    base = {"state": "WAITING_APPROVAL", "requested_by": uuid4(), "expires_at": AT + timedelta(hours=1), "action": "block_ip", "target": "8.8.8.8", "reason": "seen on a blocklist"}  # fmt: skip
    base["digest"] = policy.digest(base["action"], base["target"], base["reason"])
    return {**base, **changes}


class Proposing(unittest.TestCase):
    def test_nothing_can_be_proposed_until_somebody_leaves_observer_mode(self):
        self.assertEqual(
            policy.propose("block_ip", "8.8.8.8", {}),
            {"allowed": False, "code": "observer_mode"},
        )
        self.assertEqual(
            policy.propose("block_ip", "8.8.8.8", {"mode": "observer"})["code"],
            "observer_mode",
        )

    def test_an_action_that_is_not_listed_is_refused(self):
        for action in ("drop_database", "", "BLOCK_IP", "block_ip; rm -rf /"):
            self.assertEqual(
                policy.propose(action, "8.8.8.8", ADVISOR),
                {"allowed": False, "code": "unknown_action"},
            )

    def test_the_stop_switch_refuses_every_proposal(self):
        for mode in policy.MODES:
            self.assertEqual(
                policy.propose("notify_owner", "noc", {"stopped": True, "mode": mode})[
                    "code"
                ],
                "stopped",
            )

    def test_private_and_special_addresses_can_never_be_blocked(self):
        for target in ("10.0.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "::1", "fe80::1", "not an address", "8.8.8.8/24"):  # fmt: skip
            self.assertEqual(
                policy.propose("block_ip", target, ADVISOR)["code"],
                "protected_target",
                target,
            )

    def test_a_target_with_control_characters_is_refused(self):
        self.assertEqual(
            policy.propose("isolate_host", "pc-1\nisolate everything", ADVISOR)["code"],
            "bad_target",
        )
        self.assertEqual(
            policy.propose("isolate_host", "", ADVISOR)["code"], "bad_target"
        )

    def test_an_allowed_proposal_still_only_waits_for_a_person(self):
        for mode in ("advisor", "supervised"):
            self.assertEqual(policy.propose("block_ip", "8.8.8.8", {"mode": mode}), {"allowed": True, "code": "needs_approval"})  # fmt: skip
        self.assertTrue(all(two for _, two, _ in policy.ACTIONS.values()))
        self.assertEqual(policy.EXECUTION, "NOT_EXECUTED")


class Deciding(unittest.TestCase):
    def test_another_person_with_the_right_may_approve(self):
        self.assertIsNone(policy.approve(plan(), uuid4(), True, ADVISOR, AT))

    def test_nobody_decides_their_own_request(self):
        mine = plan()
        self.assertEqual(
            policy.approve(mine, mine["requested_by"], True, ADVISOR, AT), "own_request"
        )
        self.assertEqual(
            policy.approve(mine, str(mine["requested_by"]), True, ADVISOR, AT),
            "own_request",
        )
        self.assertEqual(policy.reject(mine, mine["requested_by"], True), "own_request")

    def test_the_right_to_approve_is_needed(self):
        self.assertEqual(
            policy.approve(plan(), uuid4(), False, ADVISOR, AT), "permission_denied"
        )
        self.assertEqual(policy.reject(plan(), uuid4(), False), "permission_denied")

    def test_an_expired_plan_cannot_be_approved_but_can_be_rejected(self):
        late = plan(expires_at=AT)
        self.assertEqual(policy.approve(late, uuid4(), True, ADVISOR, AT), "expired")
        self.assertIsNone(policy.reject(late, uuid4(), True))

    def test_nothing_is_approved_while_stopped(self):
        self.assertEqual(
            policy.approve(
                plan(), uuid4(), True, {"stopped": True, "mode": "advisor"}, AT
            ),
            "stopped",
        )
        self.assertIsNone(policy.reject(plan(), uuid4(), True))

    def test_a_plan_changed_after_it_was_asked_is_another_plan(self):
        for field, value in (
            ("target", "1.1.1.1"),
            ("action", "isolate_host"),
            ("reason", "another reason"),
        ):
            self.assertEqual(
                policy.approve(plan(**{field: value}), uuid4(), True, ADVISOR, AT),
                "digest_mismatch",
                field,
            )

    def test_a_decided_plan_stays_decided(self):
        for state in ("APPROVED", "REJECTED", "EXPIRED", "DENIED"):
            self.assertEqual(
                policy.approve(plan(state=state), uuid4(), True, ADVISOR, AT),
                "already_decided",
            )
            self.assertEqual(
                policy.reject(plan(state=state), uuid4(), True), "already_decided"
            )


class Running(unittest.TestCase):
    everything = staticmethod(lambda module, action: True)

    def test_a_planned_agent_never_runs(self):
        planned = [a for a in AGENTS.values() if a["implementation"] == "PLANNED"]
        self.assertEqual(len(planned), 26)
        for agent in planned:
            self.assertEqual(
                policy.may_run(agent, True, {}, self.everything), "handler_not_built"
            )

    def test_the_stop_switch_and_the_off_switch_come_before_the_reader(self):
        agent = AGENTS["B01"]
        self.assertEqual(
            policy.may_run(agent, True, {"stopped": True}, self.everything), "stopped"
        )
        self.assertEqual(policy.may_run(agent, False, {}, self.everything), "disabled")
        self.assertIsNone(policy.may_run(agent, True, {}, self.everything))

    def test_an_agent_is_closed_to_a_reader_who_may_not_open_its_records(self):
        self.assertEqual(
            policy.may_run(
                AGENTS["B01"], True, {}, lambda module, action: module != "siem"
            ),
            "no_access",
        )
        self.assertIsNone(
            policy.may_run(AGENTS["G03"], True, {}, lambda module, action: False)
        )

    def test_a_task_moves_only_along_the_listed_steps(self):
        self.assertTrue(policy.may_move("QUEUED", "RUNNING"))
        self.assertTrue(policy.may_move("RUNNING", "CANCELED"))
        for final in policy.FINAL:
            self.assertEqual(
                [
                    s
                    for s in (*policy.TRANSITIONS, *policy.FINAL)
                    if policy.may_move(final, s)
                ],
                [],
                final,
            )
        self.assertFalse(policy.may_move("QUEUED", "SUCCEEDED"))


class Queue(unittest.TestCase):
    def test_watchers_run_first_and_command_agents_last(self):
        at = datetime(2026, 12, 30, tzinfo=UTC)
        last = {
            "B01": at,
            "S01": at - timedelta(hours=2),
            "G01": at - timedelta(days=3),
        }
        order = policy.queue(["G01", "C02", "A01", "B01", "R01", "S01", "B02"], last)
        # B02 never ran, S01 waited longer than B01; G01 waited longest of all and still goes last.
        self.assertEqual(order, ["B02", "S01", "B01", "A01", "R01", "C02", "G01"])
        self.assertEqual(policy.queue([], {}), [])
        self.assertEqual(sorted(policy.RANK), sorted({key[0] for key in AGENTS}))

    def test_a_retry_is_bounded_and_only_for_what_may_pass(self):
        self.assertTrue(policy.retry("TIMED_OUT", "timeout", 1))
        self.assertTrue(policy.retry("FAILED", "OperationalError", 1))
        self.assertFalse(policy.retry("TIMED_OUT", "timeout", policy.ATTEMPTS))
        self.assertFalse(policy.retry("FAILED", "KeyError", 1))
        self.assertFalse(policy.retry("SUCCEEDED", None, 1))
        self.assertEqual(policy.ATTEMPTS, 2)

    def test_a_task_is_tried_once_more_and_never_a_third_time(self):
        from unittest import mock

        from sentinel_api import command_center as cc

        def run(answers, allowed=True):
            answers, calls = list(answers), {"tries": 0, "asked": [], "finished": None}

            def carry_out(*_):
                calls["tries"] += 1
                return answers.pop(0)

            def again(_c, _org, _task, attempt, error):
                calls["asked"].append((attempt, error))
                return allowed

            def finish(_c, _org, _task, state, output, error):
                calls["finished"] = (state, output, error)

            with (
                mock.patch.object(cc, "database", lambda work: work(None)),
                mock.patch.object(cc, "begin", lambda *_: ("task", True)),
                mock.patch.object(cc, "carry_out", carry_out),
                mock.patch.object(cc, "again", again),
                mock.patch.object(cc, "finish", finish),
            ):
                cc.perform("org", "B01", 24, "scheduled", None, "Nazar", "key-12345")
            return calls

        slow, good, broken = (
            ("TIMED_OUT", None, "timeout"),
            ("SUCCEEDED", {"a": 1}, None),
            ("FAILED", None, "KeyError"),
        )
        self.assertEqual(run([good]), {"tries": 1, "asked": [], "finished": good})
        self.assertEqual(
            run([slow, good]), {"tries": 2, "asked": [(2, "timeout")], "finished": good}
        )
        # Two slow attempts are the end: the task is TIMED_OUT, not tried for ever.
        self.assertEqual(
            run([slow, slow, good]),
            {"tries": 2, "asked": [(2, "timeout")], "finished": slow},
        )
        # A mistake in the agent's own code is not retried; a stopped organization gets no second attempt.
        self.assertEqual(
            run([broken, good]), {"tries": 1, "asked": [], "finished": broken}
        )
        self.assertEqual(
            run([slow, good], allowed=False),
            {"tries": 1, "asked": [(2, "timeout")], "finished": slow},
        )


class Roles(unittest.TestCase):
    def rights(self, role: str) -> tuple:
        return permissions.ROLES[role][2].get("agents", ())

    def test_only_the_administrator_may_resume_or_reconfigure(self):
        self.assertEqual(
            [r for r in permissions.ROLES if "configure" in self.rights(r)],
            ["org_admin"],
        )

    def test_reading_roles_can_neither_run_nor_decide(self):
        for role in ("viewer", "auditor", "soc_l1", "red_team", "report_manager"):
            self.assertIn("view", self.rights(role), role)
            self.assertFalse(
                {"execute", "approve", "configure"} & set(self.rights(role)), role
            )
        self.assertEqual(self.rights("guest"), ())

    def test_the_fifth_direction_follows_the_module_and_the_other_four_are_untouched(
        self,
    ):
        self.assertEqual(permissions.WORKSPACES, ("system", "blue", "red", "ai"))
        admin = {m: frozenset(a) for m, a in permissions.ROLES["org_admin"][2].items()}
        self.assertEqual(
            permissions.workspaces_of(admin), ["system", "blue", "red", "ai", "command"]
        )
        self.assertNotIn(
            "command",
            permissions.workspaces_of(
                {m: a for m, a in admin.items() if m != "agents"}
            ),
        )
        # A person limited to other directions loses the module with the direction.
        self.assertNotIn("agents", permissions.within_workspaces(admin, ["blue"]))
        self.assertIn("agents", permissions.within_workspaces(admin, ["command"]))

    def test_each_route_asks_for_the_right_it_should(self):
        asked = {
            ("GET", "/command-center"): "view", ("GET", "/command-center/agents/{agent_id}"): "view", ("POST", "/command-center/director/ask"): "search",
            ("POST", "/command-center/agents/{agent_id}/runs"): "execute", ("POST", "/command-center/tasks/{task_id}/cancel"): "execute",
            ("POST", "/command-center/plans"): "execute", ("POST", "/command-center/plans/{plan_id}/decision"): "approve",
            ("POST", "/command-center/control/stop"): "approve", ("POST", "/command-center/control/resume"): "configure",
            ("PUT", "/command-center/control/mode"): "configure", ("PUT", "/command-center/agents/{agent_id}"): "configure",
        }  # fmt: skip
        for (method, path), action in asked.items():
            self.assertEqual(
                permissions.required(method, path), ("agents", action), path
            )


class Chain(unittest.TestCase):
    def chain(self, n: int) -> list[dict]:
        entries, previous = [], policy.GENESIS
        for seq in range(1, n + 1):
            stamp, detail = (
                (AT + timedelta(minutes=seq)).isoformat(),
                {"agent": "B01", "hours": seq},
            )
            entry = {
                "seq": seq,
                "at_text": stamp,
                "actor": "aziz",
                "action": "task.run",
                "detail": detail,
                "prev": previous,
            }
            entry["hash"] = previous = policy.link(
                entry["prev"], seq, stamp, "aziz", "task.run", detail
            )
            entries.append(entry)
        return entries

    def test_an_untouched_chain_is_whole(self):
        self.assertEqual(
            policy.verify([]), {"ok": True, "checked": 0, "broken_at": None}
        )
        self.assertEqual(
            policy.verify(self.chain(5)), {"ok": True, "checked": 5, "broken_at": None}
        )

    def test_a_changed_entry_is_named(self):
        for field, value in (("actor", "someone else"), ("action", "plan.approve"), ("detail", {"agent": "B02", "hours": 3}), ("at_text", "2020-01-01T00:00:00+00:00")):  # fmt: skip
            entries = self.chain(5)
            entries[2][field] = value
            self.assertEqual(
                policy.verify(entries),
                {"ok": False, "checked": 2, "broken_at": 3},
                field,
            )

    def test_a_removed_or_reordered_entry_is_noticed(self):
        entries = self.chain(5)
        self.assertEqual(policy.verify(entries[:2] + entries[3:])["broken_at"], 4)
        self.assertFalse(policy.verify([entries[1], entries[0], *entries[2:]])["ok"])
        self.assertFalse(policy.verify(entries[1:])["ok"])

    def test_the_order_of_keys_in_a_detail_does_not_matter(self):
        self.assertEqual(policy.link(policy.GENESIS, 1, "t", "a", "x", {"a": 1, "b": 2}), policy.link(policy.GENESIS, 1, "t", "a", "x", {"b": 2, "a": 1}))  # fmt: skip


if __name__ == "__main__":
    unittest.main()
