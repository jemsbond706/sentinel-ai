import json
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import activity
from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app


class ActivityLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"ACTIVITY_LOG_DIR": self.tmp.name})
        self.env.start()
        self.org = uuid4()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_write_and_read_newest_first(self):
        for n in range(5):
            activity.write_event(self.org, "inventory", "asset.created", f"event {n}")
        events = activity.read_events(self.org, limit=3)
        self.assertEqual(
            [e["message"] for e in events], ["event 4", "event 3", "event 2"]
        )
        self.assertEqual(events[0]["actor"], "system")

    def test_sensitive_details_are_dropped_and_values_truncated(self):
        activity.write_event(
            self.org,
            "auth",
            "x",
            "m",
            details={
                "password": "hunter2",
                "api_token": "t",
                "question": "q",
                "long": "y" * 1000,
                "count": 3,
            },
        )
        line = activity.log_path(self.org).read_text()
        for secret in ("hunter2", '"t"', "question"):
            self.assertNotIn(secret, line)
        details = json.loads(line)["details"]
        self.assertEqual(details["count"], 3)
        self.assertEqual(len(details["long"]), 200)

    def test_deleting_the_file_removes_every_entry_and_logging_recreates_it(self):
        activity.write_event(self.org, "system", "a", "before")
        activity.log_path(self.org).unlink()
        self.assertEqual(activity.read_events(self.org), [])
        self.assertFalse(activity.stats(self.org)["exists"])
        activity.write_event(self.org, "system", "b", "after")
        self.assertEqual(
            [e["message"] for e in activity.read_events(self.org)], ["after"]
        )

    def test_clearing_sets_the_entries_aside_and_never_deletes_them(self):
        activity.write_event(self.org, "system", "a", "before")
        self.assertGreater(activity.clear(self.org), 0)
        self.assertEqual(activity.read_events(self.org), [])
        activity.write_event(self.org, "system", "a", "between")
        activity.clear(self.org)
        self.assertEqual(activity.clear(self.org), 0)  # nothing to set aside
        kept = activity.read_events(self.org, archived=True)
        self.assertEqual([e["message"] for e in kept], ["between", "before"])
        self.assertEqual(activity.stats(self.org)["archives"], 2)

    def test_the_copy_of_older_versions_is_still_read(self):
        old = activity.log_path(self.org).with_suffix(".jsonl.1")
        old.write_text(json.dumps({"message": "from before"}) + "\n")
        self.assertEqual(activity.read_events(self.org, archived=True)[0]["message"], "from before")  # fmt: skip

    def test_only_the_oldest_archives_go_and_only_over_the_limit(self):
        with patch.dict(os.environ, {"ACTIVITY_LOG_ARCHIVES": "3"}):
            for n in range(6):
                activity.write_event(self.org, "system", "a", f"n{n}")
                activity.clear(self.org)
        kept = activity.read_events(self.org, archived=True)
        self.assertEqual([e["message"] for e in kept], ["n5", "n4", "n3"])

    def test_rotation_at_size_limit(self):
        with patch.object(activity, "max_bytes", lambda: 2000):
            for n in range(40):
                activity.write_event(self.org, "system", "a", f"line {n} " + "z" * 50)
        self.assertGreaterEqual(activity.stats(self.org)["archives"], 1)
        every = activity.read_events(self.org, limit=1000) + activity.read_events(self.org, limit=1000, archived=True)  # fmt: skip
        self.assertEqual(
            [int(e["message"].split()[1]) for e in every], list(range(39, -1, -1))
        )
        self.assertLess(activity.log_path(self.org).stat().st_size, 2300)
        self.assertEqual(
            activity.read_events(self.org, limit=1)[0]["message"][:7], "line 39"
        )

    def test_filters_by_level_category_and_text(self):
        activity.write_event(
            self.org,
            "auth",
            "sign_in.failed",
            "Failed sign-in for bob",
            level="security",
        )
        activity.write_event(
            self.org, "inventory", "asset.created", "Asset web-1 added"
        )
        activity.write_event(
            self.org, "monitoring", "cycle.completed", "cycle", level="debug"
        )
        self.assertEqual(len(activity.read_events(self.org, levels={"security"})), 1)
        self.assertEqual(len(activity.read_events(self.org, category="inventory")), 1)
        self.assertEqual(
            activity.read_events(self.org, query="WEB-1")[0]["action"], "asset.created"
        )

    def test_organizations_have_separate_files(self):
        other = uuid4()
        activity.write_event(self.org, "system", "a", "mine")
        self.assertEqual(activity.read_events(other), [])
        self.assertNotEqual(activity.log_path(self.org), activity.log_path(other))

    def test_path_cannot_escape_the_log_directory(self):
        with self.assertRaises(ValueError):
            activity.log_path("../../etc/passwd")
        activity.write_event(
            "../../etc/passwd", "system", "a", "x"
        )  # swallowed, nothing written
        self.assertEqual(list(Path(self.tmp.name).iterdir()), [])

    def test_corrupt_and_partial_lines_are_skipped(self):
        path = activity.log_path(self.org)
        activity.write_event(self.org, "system", "a", "good")
        with open(path, "a") as handle:
            handle.write('not json\n[1,2]\n{"broken": \n')
        self.assertEqual(
            [e["message"] for e in activity.read_events(self.org)], ["good"]
        )

    def test_tail_reads_across_block_boundaries(self):
        with patch.object(activity, "TAIL_BLOCK", 128):
            for n in range(50):
                activity.write_event(self.org, "system", "a", f"n{n}")
            self.assertEqual(
                [e["message"] for e in activity.read_events(self.org, limit=3)],
                ["n49", "n48", "n47"],
            )

    def test_unwritable_directory_never_raises(self):
        with patch.dict(os.environ, {"ACTIVITY_LOG_DIR": "/proc/forbidden"}):
            with self.assertLogs("sentinel_api.activity", "WARNING"):
                activity.write_event(self.org, "system", "a", "x")

    def test_concurrent_writers_do_not_interleave_lines(self):
        def burst():
            for n in range(50):
                activity.write_event(self.org, "system", "a", "x" * 300)

        threads = [threading.Thread(target=burst) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        lines = activity.log_path(self.org).read_text().splitlines()
        self.assertEqual(len(lines), 200)
        for line in lines:
            json.loads(line)


class ActivityApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"ACTIVITY_LOG_DIR": self.tmp.name})
        self.env.start()
        self.org = uuid4()

    def tearDown(self):
        app.dependency_overrides.clear()
        self.env.stop()
        self.tmp.cleanup()

    def as_role(self, role):
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=self.org, role=role, username="tester"
        )

    def test_requires_session(self):
        with TestClient(app) as client:
            self.assertEqual(client.get("/activity").status_code, 401)
            self.assertEqual(client.delete("/activity").status_code, 401)

    def test_viewer_reads_but_cannot_clear(self):
        activity.write_event(self.org, "system", "a", "hello")
        self.as_role("viewer")
        with TestClient(app) as client:
            body = client.get("/activity").json()
            self.assertEqual(body["events"][0]["message"], "hello")
            self.assertTrue(body["stats"]["exists"])
            self.assertEqual(client.delete("/activity").status_code, 403)

    def test_rejects_unknown_level_and_bad_category(self):
        self.as_role("viewer")
        with TestClient(app) as client:
            self.assertEqual(client.get("/activity?level=root").status_code, 422)
            self.assertEqual(client.get("/activity?category=../x").status_code, 422)
            self.assertEqual(client.get("/activity?limit=5000").status_code, 422)


class Owners(unittest.TestCase):
    """The log is one file for the organization, so an action without an owner is read by everyone who may open it."""

    EVERYONE = {
        "scores", "telegram", "sign_in", "password", "source", "data", "account", "organization", "system", "approval",
    }  # fmt: skip

    def test_every_logged_action_names_the_module_that_may_read_it(self):
        unknown, seen = set(), 0
        for path in Path(activity.__file__).parent.glob("*.py"):
            for category, action in re.findall(
                r'\b(?:log|write_event)\(\s*[\w.]+,\s*"([a-z]+)",\s*"([a-z_]+\.[a-z_]+)"',
                path.read_text(),
            ):
                seen += 1
                entry = {"action": action, "category": category}
                if activity.owner_of(entry) is None:
                    unknown.add(action.split(".")[0])
        self.assertGreater(seen, 60)
        self.assertLessEqual(unknown, self.EVERYONE)
