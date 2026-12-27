"""Synthetic timestamp-only tests; no workers, database, network or devices."""

import unittest
from datetime import UTC, datetime, timedelta

from sentinel_api.schedule_watchdog import assess


class ScheduleWatchdog(unittest.TestCase):
    at = datetime(2026, 12, 26, 15, 0, tzinfo=UTC)
    setting = {"enabled": True, "timeout_seconds": 120, "retries": 2}

    def check(self, row, expected, *, setting=None, current=True):
        result = assess(
            row,
            setting or self.setting,
            self.at,
            self.at if current else None,
        )
        self.assertEqual(result["status"], expected)
        self.assertEqual(result["observed_at"], self.at)
        return result

    def test_no_history_and_unknown(self):
        self.check(None, "no_history")
        self.check({"state": "running"}, "unknown")
        self.check(
            {"state": "running", "started_at": self.at + timedelta(seconds=1)},
            "unknown",
        )
        self.check(
            {"state": "running", "started_at": self.at.replace(tzinfo=None)},
            "unknown",
        )

    def test_claim_boundary_is_strict(self):
        start = self.at - timedelta(seconds=300)
        row = {"state": "running", "started_at": start}
        self.assertEqual(self.check(row, "claimed")["review_after"], self.at)
        row["started_at"] -= timedelta(seconds=1)
        self.check(row, "review_needed")

    def test_disabled_schedule_does_not_hide_claimed_or_old_run(self):
        disabled = {**self.setting, "enabled": False}
        self.check(
            {"state": "running", "started_at": self.at},
            "claimed",
            setting=disabled,
        )
        self.check(
            {"state": "running", "started_at": self.at - timedelta(hours=1)},
            "review_needed",
            setting=disabled,
        )

    def test_retry_backoff_is_strict_and_uses_attempts(self):
        row = {
            "state": "retry",
            "finished_at": self.at - timedelta(minutes=2),
            "attempts": 2,
            "slot": self.at,
        }
        self.assertEqual(self.check(row, "retry_wait")["review_after"], self.at)
        row["finished_at"] -= timedelta(seconds=1)
        self.check(row, "retry_due")

    def test_old_slot_paused_and_exhausted_retries(self):
        row = {
            "state": "retry",
            "finished_at": self.at - timedelta(hours=1),
            "attempts": 1,
            "slot": self.at,
        }
        self.check(row, "retry_not_current", current=False)
        self.check(row, "retry_not_current", setting={**self.setting, "enabled": False})
        self.check({**row, "slot": self.at - timedelta(minutes=5)}, "retry_not_current")
        self.check({**row, "attempts": 3}, "retry_exhausted")
        self.check({**row, "attempts": 0}, "unknown")

    def test_terminal_state_is_a_record_not_a_health_claim(self):
        for state in ("done", "failed", "cancelled"):
            with self.subTest(state=state):
                self.check({"state": state, "finished_at": self.at}, state)
                self.check({"state": state}, "unknown")

    def test_does_not_change_input(self):
        row = {"state": "retry", "finished_at": self.at, "attempts": 1, "slot": self.at}
        before = row.copy()
        self.check(row, "retry_wait")
        self.assertEqual(row, before)
