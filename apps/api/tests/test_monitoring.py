import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import ValidationError

from sentinel_api.main import app
from sentinel_api.monitoring import ScheduleInput
from sentinel_api.monitoring_worker import process_due_organization


class MonitoringTests(unittest.TestCase):
    def test_schedule_is_bounded_and_does_not_accept_a_tenant(self):
        for payload in [
            {"enabled": True, "interval_seconds": 4},
            {"enabled": True, "interval_seconds": 3601},
            {"enabled": True, "interval_seconds": "5"},
            {"enabled": 1, "interval_seconds": 60},
            {"enabled": True, "interval_seconds": 60, "org_id": "override"},
        ]:
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                ScheduleInput.model_validate(payload)

    def test_worker_does_no_work_when_no_organization_is_due(self):
        with patch("sentinel_api.monitoring_worker.connect_postgres") as connect:
            db = connect.return_value.__enter__.return_value
            db.execute.return_value.fetchone.return_value = None
            self.assertFalse(process_due_organization())
            db.execute.assert_called_once()
            self.assertIn("FOR UPDATE SKIP LOCKED", db.execute.call_args.args[0])

    def test_monitoring_requires_a_session(self):
        with TestClient(app) as client:
            self.assertEqual(client.get("/monitoring").status_code, 401)
            self.assertEqual(client.get("/monitoring/alerts").status_code, 401)
            self.assertEqual(
                client.put(
                    "/monitoring/schedule",
                    json={"enabled": True, "interval_seconds": 60},
                ).status_code,
                401,
            )


class WorkerResilienceTests(unittest.TestCase):
    def test_backoff_grows_and_is_capped(self):
        from sentinel_api.monitoring_worker import next_delay

        self.assertEqual(
            [next_delay(n) for n in (0, 1, 2, 3, 5, 9)],
            [1.0, 2.0, 4.0, 8.0, 30.0, 30.0],
        )

    def test_unexpected_error_does_not_stop_the_worker(self):
        import asyncio
        from unittest.mock import patch

        from sentinel_api import monitoring_worker

        calls = []

        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise ValueError("corrupt policy row")
            return False

        async def scenario():
            stop = asyncio.Event()
            with (
                patch.object(monitoring_worker, "process_due_organization", flaky),
                patch.object(monitoring_worker, "next_delay", lambda failures: 0.01),
            ):
                task = asyncio.create_task(monitoring_worker.poll(stop))
                while len(calls) < 2:
                    await asyncio.sleep(0.01)
                stop.set()
                await task

        with self.assertLogs("sentinel_api.monitoring_worker", "ERROR"):
            asyncio.run(scenario())
        self.assertGreaterEqual(len(calls), 2)


class WorkerShutdownTests(unittest.TestCase):
    def test_sigterm_stops_the_worker_cleanly(self):
        import os
        import signal
        import subprocess
        import sys
        import time
        from pathlib import Path

        api = Path(__file__).resolve().parents[1]
        env = {
            **os.environ,
            "POSTGRES_HOST": "127.0.0.1",
            "POSTGRES_PASSWORD": "unused",
            "PYTHONPATH": str(api),
        }
        worker = subprocess.Popen(
            [sys.executable, "-m", "sentinel_api.monitoring_worker"],
            cwd=api,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        time.sleep(1.5)
        worker.send_signal(signal.SIGTERM)
        self.assertEqual(worker.wait(timeout=10), 0)
        self.assertIn(b"worker stopped", worker.stderr.read())
