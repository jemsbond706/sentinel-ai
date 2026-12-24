"""Local and timeout regression tests. No model credentials or network required."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import subprocess
import sys

import local
import queue_client

PLAN = {"summary": "Mock change", "spec": "Create demo.txt", "questions": []}
PASS = {"approved": True, "feedback": "OK"}
FAIL = {"approved": False, "feedback": "Fix the example"}


class LocalTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "session"
        self.repo = self.root / "repo"
        self.repo.mkdir()

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=self.repo)

        git("init", "-q")
        (self.repo / "README").write_text("mock")
        (self.repo / ".env").write_text("UNTRACKED=fixture")
        git("add", "README")
        git(
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "test",
        )
        # Override the working directory for the source export, never the snapshot itself.
        original = local.git
        self.enterContext(
            patch.object(
                local,
                "git",
                side_effect=lambda *args, cwd=self.repo: original(*args, cwd=cwd),
            )
        )
        self.enterContext(patch.object(sys, "stdin", StringIO("Mock UI request")))
        self.output = self.enterContext(redirect_stdout(StringIO()))

    def invoke(self, *args):
        with patch.object(sys, "argv", ["local.py", str(self.folder), *args]):
            local.main()

    def test_resume_and_approval_then_repair(self):
        calls = []

        def model(flow, name, src, values):
            calls.append(name)
            self.assertFalse((src / ".env").exists())
            if name == "propose":
                return PLAN
            if name == "review":
                if len(calls) == 2:
                    raise ConnectionError("mock interruption")
                return PASS
            if name == "implement":
                (src / "demo.txt").write_text("first\n")
                return
            if name == "repair":
                self.assertEqual(values["needs.audit.outputs.review"], FAIL)
                self.assertTrue((src / "demo.txt").is_file())
                (src / "demo.txt").write_text("fixed\n")
                return
            self.assertIn(
                b"demo.txt", local.git("diff", "--cached", "--name-only", cwd=src)
            )
            return FAIL if name == "audit" else PASS

        self.enterContext(patch.object(local, "run_stage", side_effect=model))
        with self.assertRaises(ConnectionError):
            self.invoke()
        self.invoke()
        token = self.output.getvalue().strip().split()[-1]
        self.assertEqual(calls, ["propose", "review", "review"])
        with patch.object(sys, "stderr", StringIO()), self.assertRaises(SystemExit):
            self.invoke("--approve", "wrong")
        self.invoke("--approve", token)
        self.assertEqual(calls[3:], ["implement", "audit", "repair", "audit_again"])
        self.assertIn("fixed", (self.folder / "repair.patch").read_text())
        self.assertFalse((self.repo / "demo.txt").exists())

    def test_questions_stop_build(self):
        self.enterContext(
            patch.object(
                local,
                "run_stage",
                side_effect=[dict(PLAN, questions=["Which screen?"]), PASS],
            )
        )
        with self.assertRaisesRegex(SystemExit, "Resolve questions"):
            self.invoke()
        self.assertFalse((self.folder / "implement.patch").exists())

    def test_cli_contract(self):
        def fake(command, **kwargs):
            self.assertIn("Mock task", kwargs["input"])
            if command[0] == "codex":
                self.assertIn("read-only", command)
                Path(command[command.index("-o") + 1]).write_text(json.dumps(PLAN))
            else:
                self.assertIn("--strict-mcp-config", command)
                self.assertIn("plan", command)
                return subprocess.CompletedProcess(
                    command, 0, stdout=json.dumps({"structured_output": PASS})
                )

        with patch.object(subprocess, "run", side_effect=fake):
            data = {"inputs.task": "Mock task", "needs.propose.outputs.plan": PLAN}
            self.assertEqual(local.run_stage("plan", "propose", self.repo, data), PLAN)
            self.assertEqual(local.run_stage("plan", "review", self.repo, data), PASS)


class QueueTests(TestCase):
    def test_cancelled_runner_distinguishes_deadline_from_early_stop(self):
        job = {
            "name": "plan / propose",
            "id": 10,
            "conclusion": "cancelled",
            "started_at": "2026-12-24T12:00:00Z",
        }
        with (
            patch.object(queue_client, "gh", return_value={"jobs": [job]}),
            patch.object(
                subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    [], 0, stdout=b"private Reconnecting... 1/5"
                ),
            ),
        ):
            job["completed_at"] = "2026-12-24T12:30:01Z"
            error = queue_client.explain_failure("12", "1")
            self.assertIn("Codex TZ", error)
            self.assertIn("vaqt tugadi", error)
            self.assertIn("qayta ulanish", error)
            self.assertNotIn("private", error)
            job["completed_at"] = "2026-12-24T12:01:01Z"
            self.assertIn("bekor qilindi", queue_client.explain_failure("12", "1"))
