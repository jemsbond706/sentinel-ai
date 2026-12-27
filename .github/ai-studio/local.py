"""Run AI Studio stages from WSL, with private checkpoints and no GitHub runner."""

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

import yaml

import guard

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def git(*args, cwd=ROOT):
    return subprocess.check_output(["git", *args], cwd=cwd)


@contextmanager
def snapshot(base):
    # Export tracked files only. Never copy .env, working tree edits, Git history or uploads.
    with tempfile.TemporaryDirectory(prefix="nazar-source-") as name:
        src = Path(name)
        subprocess.run(
            ["tar", "-x", "-C", name], input=git("archive", base), check=True
        )
        git("init", "-q", cwd=src)
        git("add", "-f", ".", cwd=src)
        git(
            "-c",
            "user.name=Studio",
            "-c",
            "user.email=studio@example.invalid",
            "commit",
            "-qm",
            "Local review baseline",
            cwd=src,
        )
        yield src


def stage_config(workflow, name):
    path = HERE.parent / "workflows" / f"ai-studio-{workflow}.yml"
    steps = yaml.safe_load(path.read_text())["jobs"][name]["steps"]
    return next(s["with"] for s in steps if "prompt" in s.get("with", {}))


def run_stage(workflow, name, src, values):
    config = stage_config(workflow, name)
    prompt = re.sub(
        r"\$\{\{ ([\w.]+) \}\}", lambda m: guard.compact(values[m[1]]), config["prompt"]
    )
    prompt += "\nLocal snapshot only. Stay in this directory. Read small relevant excerpts. No remote operations, commits, agents, or deployment."
    print(f"AI Studio — {name}", flush=True)
    if "claude_args" in config:
        command = [
            "claude",
            "-p",
            "--output-format",
            "json",
            "--no-session-persistence",
        ]
        args = shlex.split(config["claude_args"])
        if "--strict-mcp-config" not in args:
            args.append("--strict-mcp-config")
        result = subprocess.run(
            command + args,
            cwd=src,
            text=True,
            input=prompt,
            stdout=subprocess.PIPE,
            check=False,
        )
        try:
            response = json.loads(result.stdout)
        except ValueError:
            raise SystemExit(
                f"{name}: Claude returned no JSON. Check CLI login and connectivity."
            ) from None
        if result.returncode or response.get("is_error"):
            issue = response.get("subtype")
            reason = (
                "turn limit reached"
                if issue == "error_max_turns"
                else "check model access, connection and credits"
            )
            raise SystemExit(f"{name}: {reason}. Earlier stages are saved.")
        return response["structured_output"] if workflow == "plan" else None

    with tempfile.TemporaryDirectory() as tmp:
        schema = Path(tmp) / "schema.json"
        schema.write_text(config["output-schema"])
        output = Path(tmp) / "result.json"
        command = [
            "codex",
            "exec",
            "--ephemeral",
            "--no-subagents",
            "--sandbox",
            "read-only",
            "-m",
            config["model"],
            "-c",
            f"model_reasoning_effort={config['effort']}",
            "--output-schema",
            str(schema),
            "-o",
            str(output),
            "-",
        ]
        subprocess.run(command, cwd=src, text=True, input=prompt, check=True)
        return json.loads(output.read_text())


def checkpoint(path, validate, produce):
    if path.exists():
        return validate(json.loads(path.read_text()))
    value = validate(produce())
    temp = path.with_suffix(".tmp")
    temp.write_text(guard.compact(value))
    temp.replace(path)
    return value


def plan(folder, base, request):
    values = {"inputs.task": request}
    with snapshot(base) as src:
        for proposal, review in (("propose", "review"), ("revise", "review_again")):
            p = checkpoint(
                folder / f"{proposal}.json",
                guard.validate_plan,
                lambda: run_stage("plan", proposal, src, values),
            )
            values[f"needs.{proposal}.outputs.plan"] = p
            r = checkpoint(
                folder / f"{review}.json",
                guard.validate_review,
                lambda: run_stage("plan", review, src, values),
            )
            print(p["summary"], p["spec"], *p["questions"], r["feedback"], sep="\n")
            if p["questions"]:
                raise SystemExit("Resolve questions and start a fresh plan.")
            if r["approved"]:
                return p
            values["needs.review.outputs.review"] = r
    raise SystemExit("Plan rejected. No code generated.")


def patch_guard(src, command, path):
    env = dict(os.environ, BASE_SHA=git("rev-parse", "HEAD", cwd=src).decode().strip())
    subprocess.run(
        [sys.executable, str(HERE / "guard.py"), command, str(path)],
        cwd=src,
        env=env,
        check=True,
    )


def build(folder, base, request, approved):
    values = {
        "needs.prepare.outputs.request": request,
        "needs.prepare.outputs.plan": approved,
    }
    previous = None
    for implement, audit in (("implement", "audit"), ("repair", "audit_again")):
        candidate = folder / f"{implement}.patch"
        if not candidate.exists():
            with snapshot(base) as src:
                if previous:
                    patch_guard(src, "verify", previous)
                head = git("rev-parse", "HEAD", cwd=src)
                run_stage("build", implement, src, values)
                if git("rev-parse", "HEAD", cwd=src) != head:
                    raise ValueError("Agent changed HEAD")
                patch_guard(src, "capture", candidate)
        with snapshot(base) as src:
            patch_guard(src, "verify", candidate)
            # Re-audit if this step was interrupted. Never trust a cached approval for a changed diff.
            result = guard.validate_review(run_stage("build", audit, src, values))
        print(result["feedback"])
        if result["approved"]:
            print(f"Review the patch and run CI before merging: {candidate}")
            return
        values["needs.audit.outputs.review"] = result
        previous = candidate
    raise SystemExit("Audit rejected. No changes applied.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "folder",
        type=Path,
        help="A new private directory outside Git, or one to resume",
    )
    parser.add_argument(
        "--approve", help="Exact identifier of the plan reviewed by the owner"
    )
    args = parser.parse_args()
    os.umask(0o077)
    folder = args.folder.resolve()
    if folder.is_relative_to(ROOT):
        parser.error("Choose a private location outside the repository")
    base = git("rev-parse", "HEAD").decode().strip()
    if not folder.exists():
        if args.approve:
            parser.error("Plan first")
        request = sys.stdin.read().strip()
        guard.request_json(request)
        folder.mkdir(parents=True, mode=0o700)
        (folder / "task.json").write_text(
            guard.compact({"base": base, "request": request})
        )
    if folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
        parser.error("Use an owner-only session directory (mode 700)")
    with (folder / "task.json").open() as session:
        try:
            fcntl.flock(session, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("This task is already running")
        resume(folder, base, json.load(session), args.approve, parser)


def resume(folder, base, task, approval, parser):
    if task["base"] != base:
        parser.error("HEAD changed. Plan in a new directory.")
    approved = plan(folder, base, task["request"])
    token = hashlib.sha256(guard.compact([task, approved]).encode()).hexdigest()
    if not approval:
        print(f"Owner approval required before implementation. Plan ID {token}")
        return
    if approval != token:
        parser.error("Wrong plan ID")
    build(folder, base, task["request"], approved)


if __name__ == "__main__":
    main()
