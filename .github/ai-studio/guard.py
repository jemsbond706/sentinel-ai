"""Validate agent outputs and constrain the patch before publishing."""
import json, os, sys, subprocess
from html import escape
from pathlib import Path

def git(*args):
    return subprocess.check_output(["git", *args])

def validate_plan(data):
    if not isinstance(data, dict) or set(data) != {"summary", "spec", "questions"}:
        raise ValueError("Invalid plan object")
    if not isinstance(data["summary"], str) or not data["summary"].strip():
        raise ValueError("Missing summary")
    if not isinstance(data["spec"], str) or not data["spec"].strip():
        raise ValueError("Missing technical specification")
    if not isinstance(data["questions"], list) or not all(isinstance(q,str) for q in data["questions"]):
        raise ValueError("Invalid questions")
    if len(json.dumps(data,ensure_ascii=False).encode()) > 50000:
        raise ValueError("Plan too large; split task")
    return data

def validate_review(data):
    if not isinstance(data,dict) or set(data) != {"approved","feedback"}:
        raise ValueError("Invalid review")
    if type(data["approved"]) is not bool or not isinstance(data["feedback"],str) or not data["feedback"].strip():
        raise ValueError("Invalid review fields")
    if len(data["feedback"].encode()) > 30000:
        raise ValueError("Review too large")
    return data

def emit(name, value):
    # Single-line values: JSON escapes internal newline characters.
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
        f.write(f"{name}={value}\n")

def compact(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))

def guard_path(path):
    p=Path(path)
    parts=[x.lower() for x in p.parts]
    if not parts or p.is_absolute() or ".." in parts:
        raise ValueError("Unsafe path")
    if any(x in {".git", ".github", ".claude", ".codex", ".mcp.json", ".gitmodules", "agents.md", "claude.md", "codeowners", ".gitattributes", ".gitconfig"} for x in parts):
        raise ValueError("Protected configuration: "+path)
    name=parts[-1]
    if name==".env" or name.startswith(".env.") or name in {"id_rsa", "id_ed25519", "credentials.json"} or name.endswith((".pem",".key",".pfx",".p12")):
        raise ValueError("Potential credential path: "+path)

def check_staged(base):
    if git("rev-parse","HEAD").decode().strip()!=base:
        raise ValueError("HEAD moved; agent must not commit or change branch")
    names=git("diff","--cached","--no-renames","--name-only","-z").split(b"\0")
    paths=[os.fsdecode(n) for n in names if n]
    if not paths or len(paths)>150:
        raise ValueError("Empty or overly large change set")
    for path in paths:
        guard_path(path)
    for record in git("diff","--cached","--no-renames","--raw","-z").split(b"\0"):
        if record.startswith(b":"):
            modes=record.split(b" ",2)[:2]
            if b"120000" in modes[0] or b"120000" in modes[1] or b"160000" in modes[0] or b"160000" in modes[1]:
                raise ValueError("Symlink/submodule changes are not allowed")
    subprocess.run(["git","diff","--cached","--check"],check=True)
    patch=git("diff","--cached","--binary","--no-ext-diff","HEAD")
    if len(patch)>2_000_000:
        raise ValueError("Patch exceeds two MB")
    return patch

def request_json(value):
    if not isinstance(value, str) or not value.strip() or len(compact(value).encode()) > 50000:
        raise ValueError("Missing or oversized original request")
    return compact(value)


def main():
    cmd=sys.argv[1]
    if cmd=="plan":
        p=validate_plan(json.loads(os.environ["RAW_PLAN"]))
        emit("plan",compact(p))
    elif cmd=="review":
        r=validate_review(json.loads(os.environ["RAW_REVIEW"]))
        if os.environ.get("REVIEW_STAGE") == "codex":
            verdict = "Ma’qullandi" if r["approved"] else "Tuzatish kerak"
            with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
                summary.write(f"## Codex auditi — {verdict}\n\n<pre>{escape(r['feedback'])}</pre>\n")
        emit("review",compact(r))
        emit("approved","true" if r["approved"] else "false")
    elif cmd=="save-plan":
        p=validate_plan(json.loads(os.environ["PLAN"]))
        r=validate_review(json.loads(os.environ["REVIEW"]))
        summary=Path(os.environ["GITHUB_STEP_SUMMARY"])
        with summary.open("a",encoding="utf-8") as f:
            f.write("# Codex: loyiha taklifi\n\n"+p["summary"]+"\n\n# Texnik topshiriq\n\n"+p["spec"]+"\n\n# Claude ekspertizasi\n\n"+r["feedback"]+"\n")
            if p["questions"]:
                f.write("\n# Aniqlashtirish kerak\n" + "\n".join("- "+q for q in p["questions"])+"\n")
        if not r["approved"] or p["questions"]:
            raise ValueError("Plan not approved or questions remain. Submit a new task.")
        payload={"base_sha":os.environ["BASE_SHA"],"run_id":os.environ["GITHUB_RUN_ID"],"attempt":os.environ["GITHUB_RUN_ATTEMPT"],"plan":p,"review":r}
        request_json(os.environ["ORIGINAL_REQUEST"])
        payload["request"] = os.environ["ORIGINAL_REQUEST"]
        Path(sys.argv[2]).write_text(compact(payload),encoding="utf-8")
        with summary.open("a",encoding="utf-8") as f:
            f.write("\n## Tasdiqlash\nBuild workflow'ga Plan Run ID `"+payload["run_id"]+"` va tasdiq belgisi bilan o'ting.\n")
    elif cmd=="load-plan":
        payload=json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
        if payload["base_sha"]!=os.environ["BASE_SHA"] or str(payload["run_id"])!=os.environ["PLAN_RUN"] or str(payload["attempt"])!=os.environ["PLAN_ATTEMPT"]:
            raise ValueError("Stale or mismatched plan; create a new plan")
        p=validate_plan(payload["plan"])
        r=validate_review(payload["review"])
        if not r["approved"] or p["questions"]:
            raise ValueError("Plan not approved")
        emit("request", request_json(payload.get("request")))
        emit("plan",compact(p))
    elif cmd=="capture":
        subprocess.run(["git","add","-A"],check=True)
        Path(sys.argv[2]).write_bytes(check_staged(os.environ["BASE_SHA"]))
    elif cmd=="verify":
        # Apply in a pristine checkout; never execute generated project code here.
        patch=Path(sys.argv[2])
        if patch.stat().st_size>2_000_000:
            raise ValueError("Oversized patch")
        subprocess.run(["git","apply","--check","--index",str(patch)],check=True)
        subprocess.run(["git","apply","--index",str(patch)],check=True)
        check_staged(os.environ["BASE_SHA"])
    else:
        raise ValueError("Unknown command")
if __name__=="__main__":
    main()
