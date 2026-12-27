"""Trusted GitHub Actions worker: no long-lived credentials, no secret logging."""
import json
import base64
from datetime import datetime
import os
import sys
import urllib.request
import urllib.parse
import urllib.error
import uuid
import time
import subprocess
from pathlib import Path

QUEUE = "https://nazar-ai-studio-queue-api.bakedivy1.chatgpt.site/api/queue"
AUDIENCE = "nazar-ai-studio-queue"
REPO = "jemsbond706/sentinel-ai"

def fetch(url, headers, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=40) as resp:
            return json.loads(resp.read(200000))
    except urllib.error.HTTPError as e:
        # Do not dump requests/headers or private response bodies into public logs.
        try:
            result=json.loads(e.read(2048));err=result.get("error","");reason=result.get("reason","")
            if err not in ("Unauthorized OIDC","Authentication required","Unauthorized","Queue request failed"):err="unrecognized response"
            if reason in ("header","issuer-audience","expired","token-time","claims","jwks-network","jwks-json","jwks-key","import-key","signature","invalid") or str(reason).startswith("jwks-http-"):err+=" / "+reason
        except (ValueError,AttributeError):
            err="non-JSON response"
        raise RuntimeError(f"Cloud request failed: HTTP {e.code} ({err})") from None

def oidc():
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    sep = "&" if "?" in url else "?"
    value = fetch(url + sep + urllib.parse.urlencode({"audience": AUDIENCE}), {
        "Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    })["value"]
    if not isinstance(value,str): raise SystemExit("Invalid OIDC response")
    # Do not log the token. Report equality checks for issuer claims only.
    b=value.split(".")[1]
    c=json.loads(base64.urlsafe_b64decode(b+"="*(-len(b)%4)))
    checks={"iss":c.get("iss")=="https://token.actions.githubusercontent.com","aud":c.get("aud")==AUDIENCE,
      "repo":c.get("repository")==REPO,"repo_id":str(c.get("repository_id"))=="1467895621",
      "owner_id":str(c.get("repository_owner_id"))=="190495035","actor_id":str(c.get("actor_id"))=="190495035",
      "workflow":c.get("workflow_ref")==REPO+"/.github/workflows/ai-studio-queue.yml@refs/heads/main",
      "ref":c.get("ref")=="refs/heads/main","event":c.get("event_name") in ("schedule","workflow_dispatch","push"),
      "run_id":isinstance(c.get("run_id"),str),"run_attempt":isinstance(c.get("run_attempt"),str),
      "sha":isinstance(c.get("sha"),str),"iat":isinstance(c.get("iat"),int),"nbf":isinstance(c.get("nbf"),int),"exp":isinstance(c.get("exp"),int)}
    print("OIDC claim checks:", ",".join(k+":"+str(v) for k,v in checks.items()))
    return value

def queue(payload):
    return fetch(QUEUE, {"X-AI-Studio-OIDC":oidc(),"Content-Type":"application/json","User-Agent":"NAZAR-AI-Studio-Worker"},payload)

def write_output(key, value):
    # Multiline output uses unpredictable delimiter, not shell interpolation.
    marker = "out_"+uuid.uuid4().hex
    with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as f:
        f.write(f"{key}<<{marker}\n{value}\n{marker}\n")

def claim():
    if os.environ["GITHUB_EVENT_NAME"] == "push":
        queue({"action":"ping"})
        print("Verified OIDC connection to protected queue.")
        return
    job=queue({"action":"claim"}).get("job")
    if not job:
        print("Queue is empty or another run is active.")
        return
    if job["action"] not in ("plan","build"): raise SystemExit("Invalid job")
    for key in ("id","action","request","plan_run","plan_attempt"):
        write_output(key, job.get(key) or "")
    print("Authenticated task claimed.")

def gh(path):
    return fetch("https://api.github.com/repos/"+REPO+path,{
      "Authorization":"Bearer "+os.environ["GH_TOKEN"],"Accept":"application/vnd.github+json",
      "X-GitHub-Api-Version":"2026-03-10","User-Agent":"NAZAR-AI-Studio-Worker"
    })

def safe_jobs(run):
    jobs=gh(f"/actions/runs/{run}/jobs?per_page=50")["jobs"]
    return [{**{k:j.get(k) for k in ("name","status","conclusion","html_url")},
             "steps":[{k:s.get(k) for k in ("name","status","conclusion")} for s in j.get("steps",[])[:35]]}
            for j in jobs[:40]]

def cancel_current_run(run):
    # This credential belongs only to the monitor, not to either model.
    # The URL uses the runner's own ID, never a browser-supplied run ID.
    if not run.isdigit() or os.environ["GITHUB_REPOSITORY"] != REPO:
        raise RuntimeError("Invalid run identity")
    req=urllib.request.Request("https://api.github.com/repos/"+REPO+"/actions/runs/"+run+"/cancel",
        data=b"", method="POST", headers={"Authorization":"Bearer "+os.environ["GH_TOKEN"],
        "Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2026-03-10",
        "User-Agent":"NAZAR-AI-Studio-Worker"})
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            if response.status!=202: raise RuntimeError("Cancellation not accepted")
    except urllib.error.HTTPError as exc:
        if exc.code!=409: raise RuntimeError(f"Cancellation HTTP {exc.code}") from None
    print("Cancellation requested for this run.")

def monitor():
    run=os.environ["GITHUB_RUN_ID"]
    failure_count=0
    for _ in range(1000):
        try:
            jobs=safe_jobs(run)
            result=queue({"action":"progress","id":os.environ["TASK_ID"],"phase":os.environ["PHASE"],"jobs":jobs})
            control=result.get("control")
            if control in ("pause","stop"):
                cancel_current_run(run)
                return
            if control=="done": return
            if control!="continue": raise RuntimeError("Invalid monitor response")
            if any(j["name"]=="report" and j["status"]=="completed" for j in jobs):
                return
            failure_count=0
        except Exception as exc:
            failure_count+=1
            print("Progress update failed:",type(exc).__name__)
            if failure_count>=8:
                raise RuntimeError("Monitor failed repeatedly; use GitHub run page if cancellation is needed") from None
        time.sleep(12)

def explain_failure(run, attempt):
    """Return only allowlisted diagnostics, never raw log data or credentials."""
    jobs=gh(f"/actions/runs/{run}/attempts/{attempt}/jobs?per_page=50")["jobs"]
    failed=[j for j in jobs if j.get("conclusion") in ("failure","timed_out","action_required")]
    if not failed:
        failed = [j for j in jobs if j.get("conclusion") == "cancelled" and j.get("started_at")]
    if not failed:
        return "Workflow yakunlanmadi. GitHub loglarini tekshiring."
    job=failed[0]
    labels={"propose":"Codex TZ", "review":"Claude TZ tekshiruvi", "review_again":"Claude qayta tekshiruvi",
            "implement":"Claude kod yozish", "audit":"Codex kod auditi", "audit_again":"Codex qayta auditi",
            "revise":"Codex TZ tuzatish", "repair":"Claude kod tuzatish", "finalize":"TZ saqlash",
            "prepare":"TZ tayyorlash", "publish":"PR yaratish"}
    stage=job["name"].split("/")[-1].strip()
    label=labels.get(stage,"GitHub job")
    cancelled = job.get("conclusion") == "cancelled"
    timeout = job.get("conclusion") == "timed_out"
    # GitHub may mark a timed-out runner as cancelled instead of timed_out.
    if cancelled and stage in labels:
        try:
            elapsed = datetime.fromisoformat(job["completed_at"]) - datetime.fromisoformat(job["started_at"])
            minutes = 45 if stage in ("implement", "repair") else 30
            timeout = elapsed.total_seconds() >= minutes * 60
        except (KeyError, TypeError, ValueError):
            pass
    reconnect = False
    try:
        job_id=int(job["id"])
        # gh handles GitHub's temporary log download redirect. Never print log content.
        log=subprocess.run(["gh","api",f"repos/{REPO}/actions/jobs/{job_id}/logs"],
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20,check=True).stdout[-2000000:].lower()
        reconnect = b"reconnecting..." in log or b"stream disconnected" in log
        if any(v in log for v in (b"invalid api key",b"invalid x-api-key",b"authentication_error",b"invalid bearer token")):
            return label+": API kaliti yoki token rad etildi. GitHub Secrets'da yangilang."
        if any(v in log for v in (b"insufficient_quota",b"credit balance is too low",b"billing_error",b"out of credits")):
            return label+": API kvotasi yoki balans yetarli emas."
        if any(v in log for v in (b"rate_limit_error",b"rate limit exceeded",b"rate_limit_exceeded")):
            return label+": API tezlik limiti. Biroz kutib qayta urinib ko'ring."
        if b"model_not_found" in log or b"model not found" in log:
            return label+": tanlangan model topilmadi yoki unga ruxsat yo'q."
    except (ValueError,KeyError,OSError,subprocess.SubprocessError):
        pass
    if timeout:
        detail = " Model bilan qayta ulanishga urinish qayd etildi." if reconnect else ""
        return label + ": ajratilgan vaqt tugadi." + detail
    if cancelled:
        return label + ": ish bekor qilindi."
    return label+": xatolik. Aniq tafsilotlar uchun shu bosqichning GitHub logini oching."

def report():
    phase=os.environ["PHASE"]
    status=os.environ["PHASE_RESULT"]
    payload={"action":"report","id":os.environ["TASK_ID"],"phase":phase,"success":status=="success",
             "error":"GitHub workflow yakuni: "+status+". Run loglarini tekshiring."}
    run=os.environ["GITHUB_RUN_ID"];attempt=os.environ["GITHUB_RUN_ATTEMPT"]
    try:
        payload["jobs"]=safe_jobs(run)
        if not payload["success"]:
            payload["error"]=explain_failure(run, attempt)
    except Exception:
        payload["jobs"]=[]
    if phase=="plan" and payload["success"]:
        try:
            approved = Path(os.environ["RUNNER_TEMP"]) / "studio-approved" / "approved-plan.json"
            payload["plan"] = json.loads(approved.read_text(encoding="utf-8"))
            # The queue already holds the request. Keep the existing plan response shape.
            payload["plan"].pop("request", None)
        except (OSError,ValueError):
            payload["success"]=False;payload["error"]="Claude tasdiqlagan TZ artefakti olinmadi."
    if phase=="build" and payload["success"]:
        branch="ai-studio/"+run+"-"+attempt
        q=urllib.parse.urlencode({"state":"all","head":"jemsbond706:"+branch})
        prs=gh("/pulls?"+q)
        if prs:payload["pr_url"]=prs[0]["html_url"]
        else:payload["success"]=False;payload["error"]="Pull Request topilmadi."
    result=queue(payload)
    print("Queue result recorded:",result.get("state","unknown"))
    if not result.get("ok"):raise SystemExit("Report rejected")

if __name__=="__main__":
    if sys.argv[1]=="claim":claim()
    elif sys.argv[1]=="report":report()
    elif sys.argv[1]=="monitor":monitor()
    else:raise SystemExit("Unknown command")
