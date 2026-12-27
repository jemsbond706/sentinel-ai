"""Mocked command-contract tests; no Docker socket or DB is used."""

import json
import subprocess
import unittest
from unittest import mock

from tests import synthetic_backup_drill as drill

CID = "a" * 64


class FakeDocker:
    def __init__(self, *, source=None, restored=None, fail=None, unready=False):
        self.calls = []
        self.source = drill.EXPECTED if source is None else source
        self.restored = drill.EXPECTED if restored is None else restored
        self.fail = fail
        self.unready = unready

    def __call__(self, *args, sql=None):
        self.calls.append((args, sql))
        if args[0] == "run":
            out = CID
        elif args[0] == "rm":
            out = ""
        elif self.fail and self.fail in args:
            raise subprocess.CalledProcessError(1, args)
        elif "pg_isready" in args and self.unready:
            raise subprocess.CalledProcessError(1, args)
        elif sql == drill.SNAPSHOT:
            result = self.source if drill.SOURCE in args else self.restored
            out = json.dumps(result)
        else:
            out = ""
        return subprocess.CompletedProcess(args, 0, stdout=out)


class SyntheticBackupDrill(unittest.TestCase):
    def test_isolated_container_and_distinct_databases(self):
        fake = FakeDocker()
        self.assertEqual(
            drill.run_drill(run=fake),
            {
                "organizations": 2,
                "assets": 2,
                "readings": 2,
                "constraints": 6,
                "sequence": 2,
            },
        )
        start = fake.calls[0][0]
        self.assertIn("--network=none", start)
        self.assertIn("--pull=never", start)
        self.assertIn("--rm", start)
        self.assertNotIn("-p", start)
        self.assertNotIn("-v", start)
        self.assertNotIn("--mount", start)
        self.assertEqual(start[-1], drill.IMAGE)
        dump = next(args for args, _ in fake.calls if "pg_dump" in args)
        restore = next(args for args, _ in fake.calls if "pg_restore" in args)
        self.assertEqual(dump[-1], drill.SOURCE)
        self.assertIn("--exit-on-error", restore)
        self.assertIn(f"--dbname={drill.RESTORE}", restore)
        self.assertNotIn(drill.SOURCE, restore)
        self.assertEqual(fake.calls[-1][0], ("rm", "-f", CID))

    def test_source_fixture_mismatch_fails_before_dump(self):
        fake = FakeDocker(source={})
        with self.assertRaisesRegex(AssertionError, "source"):
            drill.run_drill(run=fake)
        self.assertFalse(any("pg_dump" in args for args, _ in fake.calls))
        self.assertEqual(fake.calls[-1][0], ("rm", "-f", CID))

    def test_restore_mismatch_fails_and_cleans_up(self):
        fake = FakeDocker(restored={})
        with self.assertRaisesRegex(AssertionError, "Restored"):
            drill.run_drill(run=fake)
        self.assertEqual(fake.calls[-1][0], ("rm", "-f", CID))

    def test_restore_command_failure_cleans_up(self):
        fake = FakeDocker(fail="pg_restore")
        with self.assertRaises(subprocess.CalledProcessError):
            drill.run_drill(run=fake)
        self.assertEqual(fake.calls[-1][0], ("rm", "-f", CID))

    def test_readiness_failure_cleans_up_without_dump(self):
        fake = FakeDocker(unready=True)
        with self.assertRaisesRegex(RuntimeError, "ready"):
            drill.run_drill(run=fake, sleep=lambda _: None)
        self.assertEqual(sum("pg_isready" in args for args, _ in fake.calls), 45)
        self.assertFalse(any("pg_dump" in args for args, _ in fake.calls))
        self.assertEqual(fake.calls[-1][0], ("rm", "-f", CID))

    def test_unconfirmed_container_id_is_not_used(self):
        run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, stdout="bad"))
        with self.assertRaisesRegex(RuntimeError, "container ID"):
            drill.run_drill(run=run)
        self.assertEqual(run.call_count, 1)

    @mock.patch("tests.synthetic_backup_drill.subprocess.run")
    def test_runner_uses_fixed_local_socket_and_timeout(self, run):
        drill.run_docker("version", timeout=2)
        run.assert_called_once_with(
            ["docker", "--host", "unix:///var/run/docker.sock", "version"],
            input=None,
            capture_output=True,
            text=True,
            timeout=2,
            check=True,
        )
