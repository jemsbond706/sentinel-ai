// Real collectors end to end (the test plays the agent over HTTP; no packet is sent): enrollment token used once,
// targets only inside an approved scope, results only for assigned assets, alerts, scope and collector revocation,
// tenant isolation. Accounts: smoke-user and smoke-approver (admins of lab-one), smoke-viewer, smoke-user-other (lab-two).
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
async function login(username) {
  for (let attempt = 0; ; attempt += 1) {
    const response = await fetch(api + "/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }),
      signal: AbortSignal.timeout(15000),
    });
    if (response.status === 429 && attempt === 0) {
      await new Promise((resolve) => setTimeout(resolve, Math.min(Number(response.headers.get("retry-after")) || 61, 120) * 1000));
      continue;
    }
    assert.equal(response.status, 200, username);
    return (await response.json()).access_token;
  }
}

test("collectors: enrollment, scope-bound targets, results, alerts, revocation and isolation", { skip: !password }, async () => {
  const [admin, approver, viewer, outsider] = await Promise.all(
    ["smoke-user", "smoke-approver", "smoke-viewer", "smoke-user-other"].map(login));
  const net = `10.${30 + Math.floor(Math.random() * 200)}.${Math.floor(Math.random() * 250)}`;
  const now = Date.now();

  // An approved authorization covers the /24 except .1 (four eyes: drafted by one admin, approved by another).
  const draft = await call("/scope/authorizations", admin, { method: "POST", body: {
    title: `Collector ${run}`, target_owner: "IT department", legal_basis: "own_assets",
    valid_from: new Date(now - 60000).toISOString(), valid_to: new Date(now + 86400000).toISOString(),
    max_rps: 5, include: [`${net}.0/24`], exclude: [`${net}.1`], attestation: true,
  } });
  assert.equal(draft.status, 201);
  const authorization = draft.json.id;
  assert.equal((await call(`/scope/authorizations/${authorization}/approve`, approver, { method: "POST", body: { attestation: true } })).status, 200);

  const asset = async (name, address) => {
    const r = await call("/assets", admin, { method: "POST", body: { name: `${name} ${run}`, address, kind: "server" } });
    assert.equal(r.status, 201, address);
    return r.json.id;
  };
  const inside = await asset("Inside", `${net}.7`);
  const second = await asset("Second", `${net}.8`);
  const excluded = await asset("Excluded", `${net}.1`);
  const outside = await asset("Outside", `10.${net.split(".")[1]}.${(Number(net.split(".")[2]) + 1) % 256}.5`);

  // Only administrators create collectors; the token is shown once.
  assert.equal((await call("/collectors", viewer, { method: "POST", body: { name: `Branch ${run}` } })).status, 403);
  const created = await call("/collectors", admin, { method: "POST", body: { name: `Branch ${run}`, interval_seconds: 60 } });
  assert.equal(created.status, 201);
  const { id, enrollment_token: token } = created.json;
  assert.match(token, /^nze_/);
  assert.equal((await call("/collectors", admin, { method: "POST", body: { name: `Branch ${run}` } })).json.detail.code, "name_taken");
  const listed = (await call("/collectors", viewer)).json.collectors.find((c) => c.id === id);
  assert.deepEqual([listed.state, listed.enrollment_open], ["pending", true]);
  assert.ok(!JSON.stringify(listed).includes(token.slice(4)), "the token is never listed");

  // Targets must be inside the approved scope.
  const put = (ids, who = admin) => call(`/collectors/${id}/targets`, who, { method: "PUT", body: { asset_ids: ids } });
  let r = await put([inside, outside]);
  assert.deepEqual([r.status, r.json.detail.code, r.json.detail.reason], [422, "out_of_scope", "not_in_scope"]);
  r = await put([excluded]);
  assert.deepEqual([r.json.detail.code, r.json.detail.reason], ["out_of_scope", "excluded"]);
  assert.equal((await put([inside], outsider)).status, 404);
  assert.equal((await put([inside, second])).status, 200);

  // Enrollment: the token works once; a session token is not a collector secret.
  const enrolled = await call("/collector-agent/enroll", "", { method: "POST", body: { token, host: "branch-gw", version: "smoke" } });
  assert.equal(enrolled.status, 200);
  const secret = enrolled.json.secret;
  assert.match(secret, /^nzc_/);
  assert.equal((await call("/collector-agent/enroll", "", { method: "POST", body: { token } })).status, 401);
  assert.equal((await call("/collector-agent/tasks", admin)).status, 401);
  assert.equal((await call(`/collectors/${id}/token`, admin, { method: "POST" })).json.detail.code, "not_pending");

  const tasks = (await call("/collector-agent/tasks", secret)).json;
  assert.deepEqual(tasks.targets.map((t) => t.address).sort(), [`${net}.7`, `${net}.8`]);

  // Results: down opens an alert, a resend is a duplicate, unassigned or stale results are rejected, up resolves.
  const at = (ms = 0) => new Date(Date.now() + ms).toISOString();
  const down = { asset_id: inside, reachable: false, observed_at: at(-2000), error: "timeout" };
  r = await call("/collector-agent/results", secret, { method: "POST", body: { results: [
    down,
    { asset_id: second, reachable: true, latency_ms: 4, observed_at: at(-2000), snmp: {
      ok: true, version: "v3", sys_name: "branch-gw", sys_descr: "RouterOS RB4011", sys_object_id: "1.3.6.1.4.1.14988.1", uptime_seconds: 3600 } },
    { asset_id: outside, reachable: true, latency_ms: 1, observed_at: at() },
    { asset_id: inside, reachable: true, latency_ms: 1, observed_at: at(-2 * 3600 * 1000) },
  ] } });
  assert.deepEqual(r.json, { accepted: 2, duplicates: 0, rejected: 2 });
  assert.deepEqual((await call("/collector-agent/results", secret, { method: "POST", body: { results: [down] } })).json,
    { accepted: 0, duplicates: 1, rejected: 0 });
  const open = (await call("/monitoring/alerts", viewer)).json.find((a) => a.asset_id === inside);
  assert.ok(open && !open.resolved_at, "an unreachable asset opens an alert");
  await call("/collector-agent/results", secret, { method: "POST", body: { results: [
    { asset_id: inside, reachable: true, latency_ms: 2, observed_at: at(-1000) }] } });
  const closed = (await call("/monitoring/alerts", viewer)).json.find((a) => a.id === open.id);
  assert.ok(closed.resolved_at, "a reachable sample resolves it");

  const view = (await call("/collectors", viewer)).json.collectors.find((c) => c.id === id);
  assert.deepEqual([view.state, view.online, view.targets.length], ["active", true, 2]);
  assert.equal(view.targets.find((t) => t.asset_id === second).latency_ms, 4);
  // SNMP values the agent read are kept with the vendor Nazar recognised; a failed read keeps the last good values.
  const snmp = view.targets.find((t) => t.asset_id === second);
  assert.deepEqual([snmp.snmp_ok, snmp.snmp_version, snmp.sys_name, snmp.vendor, snmp.vendor_label], [true, "v3", "branch-gw", "mikrotik", "MikroTik"]);
  await call("/collector-agent/results", secret, { method: "POST", body: { results: [
    { asset_id: second, reachable: true, latency_ms: 3, observed_at: at(-500), snmp: { ok: false, version: "v3", error: "auth" } }] } });
  const failed = (await call("/collectors", viewer)).json.collectors.find((c) => c.id === id).targets.find((t) => t.asset_id === second);
  assert.deepEqual([failed.snmp_ok, failed.snmp_error, failed.sys_name], [false, "auth", "branch-gw"]);
  assert.equal((await call("/collector-agent/results", secret, { method: "POST", body: { results: [
    { asset_id: second, reachable: true, observed_at: at(), snmp: { ok: true, version: "v3", community: "x" } }] } })).status, 422);
  assert.ok(!(await call("/collectors", outsider)).json.collectors.some((c) => c.id === id));
  assert.equal((await call(`/collectors/${id}/revoke`, outsider, { method: "POST" })).status, 404);

  // Live maps: the channel map shows this collector alive and its devices answering; the radar and coverage
  // see the same devices; another organization sees none of them.
  const system = (await call("/live/system", viewer)).json;
  assert.ok(system.collectors.find((c) => c.id === id)?.alive, "the collector link is alive");
  for (const asset of [inside, second]) {
    const device = system.devices.find((d) => d.id === asset);
    assert.deepEqual([device.state, device.via], ["up", id]);
  }
  const radar = (await call("/live/red", viewer)).json;
  assert.ok(radar.targets.some((t) => t.id === second) && radar.totals.assets >= 2);
  const cover = (await call("/live/coverage", viewer)).json;
  assert.ok(cover.assets >= 2 && cover.layers.monitoring >= 2 && cover.score >= 0 && cover.score <= 100);
  assert.ok(!cover.gaps.some((g) => g.id === second && g.missing.includes("monitoring")));
  for (const path of ["/live/system", "/live/red", "/live/coverage"]) {
    const other = (await call(path, outsider)).json;
    assert.ok(!JSON.stringify(other).includes(second), `${path} stays inside the organization`);
  }

  // Revoking the scope stops the work at once; revoking the collector kills its secret.
  await call(`/scope/authorizations/${authorization}/revoke`, admin, { method: "POST", body: { reason: "Pilot finished" } });
  assert.deepEqual((await call("/collector-agent/tasks", secret)).json.targets, []);
  assert.equal((await call("/collector-agent/results", secret, { method: "POST", body: { results: [
    { asset_id: inside, reachable: true, latency_ms: 1, observed_at: at() }] } })).json.rejected, 1);
  assert.equal((await call(`/collectors/${id}/revoke`, viewer, { method: "POST" })).status, 403);
  assert.equal((await call(`/collectors/${id}/revoke`, admin, { method: "POST" })).json.state, "revoked");
  assert.equal((await call("/collector-agent/tasks", secret)).status, 401);

  const actions = (await call("/collectors/events", admin)).json.filter((e) => e.collector_id === id).map((e) => e.action).reverse();
  assert.deepEqual(actions, ["created", "targets", "enrolled", "refused", "refused", "revoked"]);
  const log = (await call("/activity?category=collector&limit=50", viewer)).json.events.map((e) => e.action);
  for (const action of ["collector.created", "collector.enrolled", "collector.revoked"]) assert.ok(log.includes(action), action);

  // Leave lab-one's inventory as it was for the suites that run after this one.
  for (const asset of [inside, second, excluded, outside]) {
    assert.equal((await call(`/assets/${asset}`, admin, { method: "DELETE" })).status, 204);
  }
});
