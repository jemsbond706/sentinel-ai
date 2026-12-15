// Incidents, vulnerabilities, playbooks and MITRE coverage end to end against a running stack.
// Accounts: smoke-user and smoke-approver (admins of lab-one), smoke-viewer (viewer of lab-one), smoke-user-other (lab-two).
import assert from "node:assert/strict";
import test from "node:test";

const api = process.env.API_URL ?? "http://127.0.0.1:8000";
const password = process.env.SMOKE_PASSWORD;
const run = Date.now().toString(36);

async function call(path, token, { method = "GET", body } = {}) {
  const response = await fetch(api + path, {
    method, signal: AbortSignal.timeout(15000),
    headers: { ...(token && { Authorization: "Bearer " + token }), ...(body !== undefined && { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, json: text ? JSON.parse(text) : null };
}
// One login per account for the whole file. Earlier suites may have used up the per-account login budget
// (10 per minute); in that case wait out the window the API announces instead of loosening the limit.
const tokens = new Map();
async function login(username) {
  if (tokens.has(username)) return tokens.get(username);
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const response = await fetch(api + "/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }),
      signal: AbortSignal.timeout(15000),
    });
    if (response.status === 429 && attempt === 0) {
      const wait = Math.min(Number(response.headers.get("retry-after")) || 61, 120);
      await new Promise((resolve) => setTimeout(resolve, wait * 1000));
      continue;
    }
    assert.equal(response.status, 200, username);
    const token = (await response.json()).access_token;
    tokens.set(username, token);
    return token;
  }
}

test("incident lifecycle with playbook, MITRE tags, assignee, tenant isolation and audit", { skip: !password }, async () => {
  const admin = await login("smoke-user"), viewer = await login("smoke-viewer"), outsider = await login("smoke-user-other");
  const base = (await call("/incidents", admin)).json.stats;

  const body = { title: `Phishing wave ${run}`, severity: "high", description: "Reported by finance", techniques: ["t1566", "T1078"] };
  assert.equal((await call("/incidents", viewer, { method: "POST", body })).status, 403);
  const bad = await call("/incidents", admin, { method: "POST", body: { ...body, techniques: ["T0000"] } });
  assert.deepEqual([bad.status, bad.json.detail.code], [422, "unknown_technique"]);

  const created = await call("/incidents", admin, { method: "POST", body });
  assert.equal(created.status, 201);
  const { id, ref } = created.json;
  assert.match(ref, /^INC-\d{4,}$/);
  assert.deepEqual(created.json.techniques, ["T1566", "T1078"]);
  assert.equal(created.json.status, "open");

  const stats = (await call("/incidents", admin)).json.stats;
  assert.equal(stats.active, base.active + 1);
  assert.equal(stats.high, base.high + 1);

  // Viewers read; other organizations see nothing.
  assert.equal((await call(`/incidents/${id}`, viewer)).status, 200);
  assert.equal((await call(`/incidents/${id}`, outsider)).status, 404);
  assert.ok(!(await call("/incidents", outsider)).json.incidents.some((i) => i.id === id));
  assert.equal((await call(`/incidents/${id}/status`, outsider, { method: "POST", body: { status: "investigating" } })).status, 404);

  // Lifecycle rules.
  const skip = await call(`/incidents/${id}/status`, admin, { method: "POST", body: { status: "closed" } });
  assert.deepEqual([skip.status, skip.json.detail.code], [409, "invalid_transition"]);
  assert.equal((await call(`/incidents/${id}/status`, admin, { method: "POST", body: { status: "investigating" } })).status, 200);

  // Assignee must belong to the organization.
  const foreign = await call(`/incidents/${id}`, admin, { method: "PATCH", body: { assignee: "smoke-user-other" } });
  assert.deepEqual([foreign.status, foreign.json.detail.code], [422, "unknown_assignee"]);
  const assigned = await call(`/incidents/${id}`, admin, { method: "PATCH", body: { assignee: "smoke-approver", severity: "critical" } });
  assert.deepEqual([assigned.json.assignee, assigned.json.severity], ["smoke-approver", "critical"]);

  // Playbook checklist.
  assert.equal((await call(`/incidents/${id}/playbooks/phishing`, admin, { method: "POST" })).status, 201);
  const again = await call(`/incidents/${id}/playbooks/phishing`, admin, { method: "POST" });
  assert.deepEqual([again.status, again.json.detail.code], [409, "playbook_already_started"]);
  let step = await call(`/incidents/${id}/playbooks/phishing/steps`, admin, { method: "POST", body: { step: 0, done: true } });
  assert.deepEqual(step.json.completed, [0]);
  step = await call(`/incidents/${id}/playbooks/phishing/steps`, admin, { method: "POST", body: { step: 2, done: true } });
  assert.deepEqual(step.json.completed, [0, 2]);
  step = await call(`/incidents/${id}/playbooks/phishing/steps`, admin, { method: "POST", body: { step: 0, done: false } });
  assert.deepEqual(step.json.completed, [2]);
  const beyond = await call(`/incidents/${id}/playbooks/phishing/steps`, admin, { method: "POST", body: { step: 40, done: true } });
  assert.equal(beyond.json.detail.code, "unknown_step");

  // Resolve needs a note; close; reopen needs a note.
  const silent = await call(`/incidents/${id}/status`, admin, { method: "POST", body: { status: "resolved" } });
  assert.deepEqual([silent.status, silent.json.detail.code], [422, "note_required"]);
  const resolved = await call(`/incidents/${id}/status`, admin, { method: "POST", body: { status: "resolved", note: "Mail purged, passwords reset" } });
  assert.ok(resolved.json.resolved_at);
  const closed = await call(`/incidents/${id}/status`, admin, { method: "POST", body: { status: "closed" } });
  assert.ok(closed.json.closed_at);
  const reopened = await call(`/incidents/${id}/status`, admin, { method: "POST", body: { status: "investigating", note: "Second wave" } });
  assert.deepEqual([reopened.json.status, reopened.json.resolved_at, reopened.json.closed_at], ["investigating", null, null]);
  assert.equal((await call(`/incidents/${id}/notes`, admin, { method: "POST", body: { text: "Header analysis attached" } })).status, 201);

  const detail = (await call(`/incidents/${id}`, admin)).json;
  assert.deepEqual(detail.events.map((e) => e.kind),
    ["created", "status", "updated", "playbook", "step", "step", "step", "status", "status", "status", "note"]);
  assert.equal(detail.playbooks[0].total, 7);
  assert.deepEqual(detail.playbooks[0].completed, [2]);
  assert.ok(detail.members.includes("smoke-approver") && !detail.members.includes("smoke-user-other"));

  // MITRE coverage and playbook usage reflect the incident; other tenants are unaffected.
  const matrix = (await call("/mitre", admin)).json;
  assert.equal(matrix.tactics.length, 15); // ATT&CK v20 adds Defense Impairment (TA0112)
  const phishing = matrix.techniques.find((t) => t.id === "T1566");
  assert.ok(phishing.incidents >= 1 && phishing.active >= 1 && phishing.playbooks.includes("phishing"));
  const other = (await call("/mitre", outsider)).json.techniques.find((t) => t.id === "T1566");
  assert.equal(other.incidents, 0);
  const library = (await call("/playbooks", admin)).json;
  assert.ok(library.find((b) => b.key === "phishing").runs >= 1);

  // The activity log recorded it.
  const log = (await call("/activity?category=incidents&limit=50", admin)).json.events;
  assert.ok(log.some((e) => e.action === "incident.created" && e.message.includes(ref)));
});

test("vulnerability register: CVSS severity, SLA, deduplication, risk acceptance, isolation", { skip: !password }, async () => {
  const admin = await login("smoke-user"), viewer = await login("smoke-viewer"), outsider = await login("smoke-user-other");
  const cve = `CVE-2026-${String(10000 + Math.floor(Math.random() * 89999))}`;
  const body = { title: `xz backdoor ${run}`, cvss: 9.8, cve: [cve.toLowerCase()], cwe: "cwe-506",
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", remediation: "Upgrade xz-utils" };

  assert.equal((await call("/vulnerabilities", viewer, { method: "POST", body })).status, 403);
  const created = await call("/vulnerabilities", admin, { method: "POST", body: { ...body, severity: "low" } });
  assert.equal(created.status, 201);
  const v = created.json;
  assert.deepEqual([v.severity, v.cve, v.cwe, v.duplicate, v.status], ["critical", [cve], "CWE-506", false, "open"]);
  const days = (Date.parse(v.due_at) - Date.parse(v.first_seen)) / 86400000;
  assert.ok(Math.abs(days - 7) < 0.01, `critical SLA is 7 days, got ${days}`);

  // Same CVE reported again with other wording: merged, not duplicated.
  const again = await call("/vulnerabilities", admin, { method: "POST", body: { ...body, title: `liblzma ${run}` } });
  assert.deepEqual([again.json.id, again.json.duplicate, again.json.occurrences], [v.id, true, 2]);

  assert.equal((await call(`/vulnerabilities/${v.id}`, outsider)).status, 404);
  assert.ok(!(await call("/vulnerabilities", outsider)).json.vulnerabilities.some((x) => x.id === v.id));
  assert.ok((await call("/vulnerabilities?severity=critical&active=true", viewer)).json.vulnerabilities.some((x) => x.id === v.id));

  const until = new Date(Date.now() + 30 * 86400000).toISOString();
  const noNote = await call(`/vulnerabilities/${v.id}/status`, admin, { method: "POST", body: { status: "accepted", accepted_until: until } });
  assert.equal(noNote.json.detail.code, "note_required");
  const accepted = await call(`/vulnerabilities/${v.id}/status`, admin,
    { method: "POST", body: { status: "accepted", note: "Isolated host, compensating control", accepted_until: until } });
  assert.deepEqual([accepted.status, accepted.json.status], [200, "accepted"]);
  const wrong = await call(`/vulnerabilities/${v.id}/status`, admin, { method: "POST", body: { status: "false_positive", note: "nope" } });
  assert.deepEqual([wrong.status, wrong.json.detail.code], [409, "invalid_transition"]);
  const fixed = await call(`/vulnerabilities/${v.id}/status`, admin, { method: "POST", body: { status: "fixed", note: "Upgraded to 5.6.2" } });
  assert.ok(fixed.json.resolved_at && fixed.json.accepted_until === null);
  const reopened = await call(`/vulnerabilities/${v.id}/status`, admin, { method: "POST", body: { status: "open" } });
  assert.deepEqual([reopened.json.status, reopened.json.resolved_at], ["open", null]);

  const detail = (await call(`/vulnerabilities/${v.id}`, admin)).json;
  assert.deepEqual(detail.events.map((e) => e.kind), ["created", "seen_again", "status", "status", "status"]);
  const log = (await call("/activity?category=vulns&limit=50", admin)).json.events;
  assert.ok(log.some((e) => e.action === "vulnerability.created" && e.level === "security"));
});

test("security dashboard summary: posture follows the register, tenant isolation", { skip: !password }, async () => {
  const admin = await login("smoke-user"), viewer = await login("smoke-viewer"), outsider = await login("smoke-user-other");
  assert.equal((await call("/dashboard/security", "")).status, 401);
  const before = (await call("/dashboard/security", viewer)).json;
  const theirs = (await call("/dashboard/security", outsider)).json;
  for (const summary of [before, theirs]) {
    const { score, grade, factors } = summary.posture;
    assert.equal(score, Math.max(0, 100 - factors.reduce((sum, f) => sum + f.penalty, 0)));
    assert.equal(grade, score >= 85 ? "good" : score >= 60 ? "fair" : "poor");
    assert.ok(Array.isArray(summary.events.by_hour) && Array.isArray(summary.risk_matrix));
  }
  const factor = (summary, key) => summary.posture.factors.find((f) => f.key === key);

  const asset = await call("/assets", admin, { method: "POST", body: { name: `Risk ${Date.now().toString(36)}`, address: `10.250.${Math.floor(Math.random() * 250)}.9`, kind: "server" } });
  assert.equal(asset.status, 201);
  const vuln = await call("/vulnerabilities", admin, { method: "POST", body: {
    title: `Dashboard critical ${Date.now().toString(36)}`, severity: "critical", cvss: "9.1", asset_id: asset.json.id } });
  assert.equal(vuln.status, 201);
  const after = (await call("/dashboard/security", viewer)).json;
  assert.equal(factor(after, "critical_vulns").count, factor(before, "critical_vulns").count + 1);
  assert.deepEqual(after.risk_matrix.find((row) => row.asset_id === asset.json.id)?.critical, 1);
  assert.equal(factor((await call("/dashboard/security", outsider)).json, "critical_vulns").count, factor(theirs, "critical_vulns").count,
    "another organization's register does not move this score");

  assert.equal((await call(`/assets/${asset.json.id}`, admin, { method: "DELETE" })).status, 204);
});
