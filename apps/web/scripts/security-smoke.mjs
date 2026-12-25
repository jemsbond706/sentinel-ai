// Security regression tests against a running Compose stack (authorized local test environment only).
// Accounts: smoke-user (admin, lab-one), smoke-user-other (admin, lab-two), smoke-viewer (viewer, lab-one),
// smoke-nomember (no organization). Each test states the attack it guards against.
import assert from "node:assert/strict";
import test from "node:test";

const api = process.env.API_URL ?? "http://127.0.0.1:8000";
const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const password = process.env.SMOKE_PASSWORD;
const skip = !password;
const run = Date.now().toString(36);

async function call(path, token, { method = "GET", body, type = "application/json", raw = false } = {}) {
  const response = await fetch(api + path, {
    method, signal: AbortSignal.timeout(15000),
    headers: { ...(token && { Authorization: "Bearer " + token }), ...(body !== undefined && { "Content-Type": type }) },
    body: body === undefined ? undefined : type === "application/json" && !raw ? JSON.stringify(body) : body,
  });
  const text = await response.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { /* non-JSON body */ }
  return { status: response.status, json, text, headers: response.headers };
}
const tokens = new Map();
async function login(username) {
  if (!tokens.has(username)) {
    const r = await call("/auth/login", "", { method: "POST", body: { username, password } });
    assert.equal(r.status, 200, `login ${username}`);
    tokens.set(username, r.json.access_token);
  }
  return tokens.get(username);
}

// Logout is idempotent: revoking an unknown token is a no-op (204), not an access grant.
// Collector enrollment carries its one-time token in the body (collectors-smoke.mjs covers refusals).
const PUBLIC = new Set(["/health", "/health/ready", "/auth/login", "/auth/logout", "/collector-agent/enroll"]);

test("every non-public API route rejects anonymous and forged tokens", { skip }, async () => {
  const spec = (await call("/openapi.json", "")).json;
  const zero = "00000000-0000-0000-0000-000000000000";
  let checked = 0;
  for (const [template, operations] of Object.entries(spec.paths)) {
    if (PUBLIC.has(template)) continue;
    const path = template.replace(/\{[^}]+\}/g, zero);
    for (const method of Object.keys(operations)) {
      for (const token of ["", "A".repeat(43), "not-a-token"]) {
        const r = await call(path, token, { method: method.toUpperCase(), body: method === "get" || method === "delete" ? undefined : {} });
        assert.equal(r.status, 401, `${method.toUpperCase()} ${template} with token "${token.slice(0, 5)}"`);
      }
      checked += 1;
    }
  }
  assert.ok(checked >= 25, `expected to probe many routes, probed ${checked}`);
});

test("an account without organization membership gets no tenant data", { skip }, async () => {
  const token = await login("smoke-nomember");
  for (const path of ["/assets", "/topology", "/monitoring", "/monitoring/alerts", "/collector", "/knowledge/documents", "/ai/status", "/ai/usage"]) {
    assert.equal((await call(path, token)).status, 403, path);
  }
});

test("viewer cannot perform any administrative write", { skip }, async () => {
  const viewer = await login("smoke-viewer");
  const zero = "00000000-0000-0000-0000-000000000000";
  const writes = [
    ["POST", "/assets", { name: "x", address: "198.51.100.1", kind: "server" }],
    ["PUT", `/assets/${zero}`, { name: "x", address: "198.51.100.1", kind: "server" }],
    ["DELETE", `/assets/${zero}`],
    ["POST", "/discovery", { cidr: "192.0.2.0/24", dry_run: true }],
    ["PUT", "/monitoring/schedule", { enabled: true, interval_seconds: 60 }],
    ["POST", `/monitoring/alerts/${zero}/acknowledge`],
    ["PUT", "/collector", { enabled: false, targets: [] }],
    ["GET", "/collector/audit"],
    ["GET", "/discovery/audit"],
    ["GET", "/inventory/audit"],
    ["PUT", "/ai/settings", { chat_model: "qwen3:4b", embedding_model: "bge-m3" }],
    ["GET", "/ai/audit"],
    ["POST", "/knowledge/reindex"],
    ["DELETE", `/knowledge/documents/${zero}`],
  ];
  for (const [method, path, body] of writes) {
    assert.equal((await call(path, viewer, { method, body })).status, 403, `${method} ${path}`);
  }
  const upload = await call("/knowledge/documents?filename=a.txt&category=devsecops", viewer, { method: "POST", body: "x", type: "text/plain" });
  assert.equal(upload.status, 403);
});

test("objects of one organization are invisible and immutable to another (IDOR)", { skip }, async () => {
  const owner = await login("smoke-user");
  const other = await login("smoke-user-other");
  const asset = await call("/assets", owner, { method: "POST", body: { name: `idor-${run}`, address: `198.51.100.${Math.floor(Math.random() * 200) + 20}`, kind: "server" } });
  assert.equal(asset.status, 201);
  const id = asset.json.id;
  assert.equal((await call(`/assets/${id}`, other)).status, 404);
  assert.equal((await call(`/assets/${id}/history`, other)).status, 404);
  assert.equal((await call(`/assets/${id}`, other, { method: "PUT", body: { name: "pwned", address: "198.51.100.250", kind: "vm" } })).status, 404);
  assert.equal((await call(`/assets/${id}`, other, { method: "DELETE" })).status, 404);
  assert.ok(!(await call(`/assets?q=idor-${run}`, other)).json.length);
  const doc = await call(`/knowledge/documents?filename=idor-${run}.txt&category=devsecops`, owner, { method: "POST", body: `idor${run} secret runbook`, type: "text/plain" });
  assert.equal(doc.status, 202);
  assert.equal((await call(`/knowledge/documents/${doc.json.id}`, other)).status, 404);
  assert.equal((await call(`/knowledge/documents/${doc.json.id}`, other, { method: "DELETE" })).status, 404);
  const search = await call("/knowledge/search", other, { method: "POST", body: { query: `idor${run} runbook` } });
  assert.ok(!search.json.results.some((r) => r.document_id === doc.json.id));
  assert.equal((await call(`/assets/${id}`, owner)).json.name, `idor-${run}`);
  await call(`/knowledge/documents/${doc.json.id}`, owner, { method: "DELETE" });
  await call(`/assets/${id}`, owner, { method: "DELETE" });
  // Every manual inventory change is audited, and audits stay inside the organization.
  const trail = (await call("/inventory/audit", owner)).json.filter((e) => e.asset_id === id).map((e) => e.action);
  assert.deepEqual(trail, ["deleted", "created"]);
  assert.ok(!(await call("/inventory/audit", other)).json.some((e) => e.asset_id === id));
});

test("injection strings are treated as data (SQL, path traversal, header smuggling)", { skip }, async () => {
  const owner = await login("smoke-user");
  for (const q of ["' OR '1'='1", "%' --", "\\", "_", "%", "'; DROP TABLE assets; --"]) {
    const r = await call(`/assets?${new URLSearchParams({ q })}`, owner);
    assert.equal(r.status, 200, q);
    assert.ok(Array.isArray(r.json));
  }
  const search = await call("/knowledge/search", owner, { method: "POST", body: { query: "x') | (y:* & !z <-> w" } });
  assert.equal(search.status, 200);
  assert.equal((await call("/assets?kind=server' OR 1=1", owner)).status, 422);
  const traversal = await call(`/knowledge/documents?filename=${encodeURIComponent("../../../etc/passwd.txt")}&category=devsecops`, owner, { method: "POST", body: `traversal ${run}`, type: "text/plain" });
  assert.equal(traversal.status, 202);
  const stored = await call(`/knowledge/documents/${traversal.json.id}`, owner);
  assert.equal(stored.json.filename, "passwd.txt");
  await call(`/knowledge/documents/${traversal.json.id}`, owner, { method: "DELETE" });
  assert.ok((await call("/health", "")).status === 200, "API still healthy after injection attempts");
});

test("oversized and malformed bodies are rejected without echoing input", { skip }, async () => {
  const owner = await login("smoke-user");
  const big = await call("/assets", owner, { method: "POST", body: JSON.stringify({ name: "x".repeat(20000), address: "198.51.100.9", kind: "server" }), raw: true });
  assert.equal(big.status, 413);
  const malformed = await call("/monitoring/schedule", owner, { method: "PUT", body: "{not json", raw: true });
  assert.equal(malformed.status, 422);
  const secret = `canary-${run}`;
  const rejected = await call("/auth/login", "", { method: "POST", body: { username: "x", password: secret, extra: secret } });
  assert.equal(rejected.status, 422);
  assert.ok(!rejected.text.includes(secret), "login validation must not echo the password");
});

test("discovery scope cannot escape the RFC 5737 allowlist", { skip }, async () => {
  const owner = await login("smoke-user");
  for (const cidr of ["0.0.0.0/0", "10.0.0.0/8", "::ffff:192.0.2.0/120", "192.0.2.0/16", "127.0.0.1/32", "192.0.2.0/24\n10.0.0.0/8"]) {
    const r = await call("/discovery", owner, { method: "POST", body: { cidr, dry_run: true } });
    assert.ok([422, 429].includes(r.status), `${JSON.stringify(cidr)} → ${r.status}`);
  }
});

test("logout revokes the bearer token server-side", { skip }, async () => {
  const r = await call("/auth/login", "", { method: "POST", body: { username: "smoke-viewer", password } });
  const token = r.json.access_token;
  assert.equal((await call("/auth/me", token)).status, 200);
  assert.equal((await call("/auth/logout", token, { method: "POST" })).status, 204);
  assert.equal((await call("/auth/me", token)).status, 401);
  assert.equal((await call("/assets", token)).status, 401);
});

test("stored markup in user data is escaped in rendered pages", { skip }, async () => {
  const owner = await login("smoke-user");
  const payload = `<img src=x onerror=alert(${run})>`;
  const asset = await call("/assets", owner, { method: "POST", body: { name: payload, address: `198.51.100.${Math.floor(Math.random() * 200) + 20}`, kind: "server" } });
  assert.equal(asset.status, 201);
  try {
    const page = await fetch(web + "/en/assets", { headers: { Cookie: `sentinel_session=${owner}` }, signal: AbortSignal.timeout(15000) });
    const html = await page.text();
    assert.equal(page.status, 200);
    assert.ok(html.includes(`&lt;img src=x onerror=alert(${run})&gt;`), "payload should appear escaped");
    assert.ok(!html.includes(payload), "payload must not appear as raw markup");
  } finally {
    await call(`/assets/${asset.json.id}`, owner, { method: "DELETE" });
  }
});

test("web responses carry browser security headers", { skip }, async () => {
  for (const path of ["/en", "/en/sign-in"]) {
    const response = await fetch(web + path, { signal: AbortSignal.timeout(15000), redirect: "manual" });
    const csp = response.headers.get("content-security-policy") ?? "";
    assert.match(csp, /frame-ancestors 'none'/, `${path} CSP frame-ancestors`);
    assert.match(csp, /object-src 'none'/, `${path} CSP object-src`);
    assert.match(csp, /base-uri 'self'/, `${path} CSP base-uri`);
    // Every script of the page carries the word of this answer; nothing else may run.
    const nonce = /script-src [^;]*'nonce-([^']+)'/.exec(csp)?.[1];
    assert.ok(nonce, `${path} CSP nonce`); assert.doesNotMatch(/script-src [^;]*/.exec(csp)[0], /unsafe-inline/, path);
    for (const [tag] of (await response.text()).matchAll(/<script[^>]*>/g)) assert.ok(tag.includes(nonce), `${path} ${tag.slice(0, 80)}`);
    assert.equal(response.headers.get("x-content-type-options"), "nosniff", path);
    assert.equal(response.headers.get("x-frame-options"), "DENY", path);
    assert.equal(response.headers.get("referrer-policy"), "strict-origin-when-cross-origin", path);
    assert.ok(response.headers.get("permissions-policy"), `${path} Permissions-Policy`);
    assert.equal(response.headers.get("x-powered-by"), null, path);
  }
});

test("API responses carry security headers and do not allow cross-origin reads", { skip }, async () => {
  const r = await fetch(api + "/health", { headers: { Origin: "https://evil.example" }, signal: AbortSignal.timeout(5000) });
  assert.equal(r.headers.get("access-control-allow-origin"), null);
  assert.equal(r.headers.get("x-content-type-options"), "nosniff");
  assert.equal(r.headers.get("x-frame-options"), "DENY");
  const pre = await fetch(api + "/assets", { method: "OPTIONS", headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "GET" }, signal: AbortSignal.timeout(5000) });
  assert.equal(pre.headers.get("access-control-allow-origin"), null);
});
