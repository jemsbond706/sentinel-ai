import assert from "node:assert/strict";
import test from "node:test";

const api = process.env.API_URL ?? "http://127.0.0.1:8000";
const password = process.env.SMOKE_PASSWORD;

async function request(path, code, options = {}) {
  const response = await fetch(api + path, { signal: AbortSignal.timeout(15000), ...options });
  const body = response.status === 204 ? null : await response.json();
  assert.equal(response.status, code, `${options.method ?? "GET"} ${path} ${JSON.stringify(body)}`);
  return body;
}

const send = (method, token, body) => ({
  method,
  headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
  body: body === undefined ? undefined : JSON.stringify(body),
});

async function login(username) {
  return (await request("/auth/login", 200, send("POST", "", { username, password }))).access_token;
}

test("blue team detections, IOC, AI explanation, attack surface, coverage and map isolation", { skip: !password }, async () => {
  const admin = await login("smoke-user");
  const other = await login("smoke-user-other");
  const viewer = await login("smoke-viewer");

  assert.equal((await request("/iocs", 422, send("POST", admin, { value: "10.0.0.1" }))).detail.code, "ioc_private");
  assert.equal((await request("/iocs", 422, send("POST", admin, { value: "not a domain" }))).detail.code, "ioc_invalid");
  await request("/iocs", 403, send("POST", viewer, { value: "198.18.0.1" }));
  await request("/iocs", 201, send("POST", admin, { value: "Bad-Host.Example", note: "ci" }));

  for (const scenario of ["bruteforce", "port_scan", "ips_threat", "config_change", "ioc"]) {
    await request("/simulations", 403, send("POST", viewer, { scenario }));
    const result = await request("/simulations", 200, send("POST", admin, { scenario }));
    assert.equal(result.detected, true, scenario);
  }

  const incidents = await request("/incidents", 200, send("GET", viewer));
  const rules = new Set(incidents.map((incident) => incident.rule_key));
  for (const rule of ["auth_bruteforce", "port_scan", "ips_threat", "config_change", "ioc_match"]) assert.ok(rules.has(rule), rule);
  assert.ok(incidents.every((incident) => incident.simulated));
  assert.deepEqual(await request("/incidents", 200, send("GET", other)), []);

  const brute = incidents.find((incident) => incident.rule_key === "auth_bruteforce");
  await request(`/incidents/${brute.id}`, 404, send("GET", other));
  const explained = await request(`/incidents/${brute.id}/explain`, 200, send("POST", viewer, { locale: "uz" }));
  assert.equal(explained.provider, "builtin");
  assert.match(explained.summary, /Nima bo‘ldi/);
  await request(`/incidents/${brute.id}`, 403, send("PATCH", viewer, { status: "resolved" }));
  const resolved = await request(`/incidents/${brute.id}`, 200, send("PATCH", admin, { status: "resolved", note: "ci check" }));
  assert.equal(resolved.status, "resolved");
  assert.ok(resolved.events.some((event) => event.kind === "note"));
  // A closed incident is not reopened by the same old events.
  await request("/simulations", 200, send("POST", admin, { scenario: "config_change" }));
  const after = await request("/incidents?status=active", 200, send("GET", admin));
  assert.ok(!after.some((incident) => incident.id === brute.id));

  const overview = await request("/security/overview", 200, send("GET", admin));
  assert.equal(overview.score, 100, "simulated incidents must not lower the score");
  const coverage = await request("/security/coverage", 200, send("GET", admin));
  assert.ok(coverage.find((row) => row.technique === "T1110").validated);

  const map = await request("/geo/traffic?minutes=60", 200, send("GET", admin));
  assert.ok(map.events.length >= 30 && map.events.every((event) => event.simulated));
  assert.equal((await request("/geo/traffic?minutes=60", 200, send("GET", other))).events.length, 0);

  const rule = (await request("/detection-rules", 200, send("GET", admin))).find((item) => item.key === "port_scan");
  await request("/detection-rules/port_scan", 200, send("PUT", admin, { enabled: true, threshold: 25, window_seconds: 120 }));
  await request("/detection-rules/port_scan", 403, send("PUT", viewer, { enabled: false, threshold: 25, window_seconds: 120 }));
  await request("/detection-rules/port_scan", 200, send("PUT", admin, { enabled: rule.enabled, threshold: rule.threshold, window_seconds: rule.window_seconds }));

  await request("/exposure/scan", 403, send("POST", viewer));
  await request("/exposure/scan", 202, send("POST", admin));
  const status = await request("/ai/status", 200, send("GET", viewer));
  assert.equal(status.mode, "builtin");
  const answer = await request("/ai/ask", 200, send("POST", viewer, { question: "Holat qanday?", locale: "uz" }));
  assert.match(answer.answer, /Ochiq hodisalar/);
  await request("/security/settings", 403, send("PUT", viewer, { site_name: "x", site_lat: 0, site_lon: 0, ai_mode: "off" }));
  // Claude stays off without a server key and without explicit consent.
  const claudeMode = { site_name: "HQ", site_lat: 41.31, site_lon: 69.28, ai_mode: "claude" };
  const refused = await fetch(api + "/security/settings", send("PUT", admin, claudeMode));
  assert.ok([409, 422].includes(refused.status));
  assert.ok(["claude_key", "claude_consent"].includes((await refused.json()).detail.code));
  const claudeStatus = (await request("/ai/status", 200, send("GET", admin))).claude;
  assert.deepEqual(claudeStatus.routing.map((row) => row.model), ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"]);
  assert.ok((await request("/ai/status", 200, send("GET", admin))).usage.some((row) => row.provider === "builtin"));
});
