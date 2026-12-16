// Platform administration end to end: operator-only access, organizations, accounts with one-time passwords,
// forced password change, systems and their tenant isolation, disabling (ends sessions) and password reset.
// Accounts: smoke-operator (granted with `accounts grant-operator`), smoke-user (admin of lab-one),
// smoke-viewer (viewer of lab-one).
import assert from "node:assert/strict";
import test from "node:test";

const api = process.env.API_URL ?? "http://127.0.0.1:8000";
const password = process.env.SMOKE_PASSWORD;
const run = Date.now().toString(36);

async function call(path, token, { method = "GET", body } = {}) {
  for (let attempt = 0; ; attempt += 1) {
    const response = await fetch(api + path, {
      method, signal: AbortSignal.timeout(15000),
      headers: { ...(token && { Authorization: "Bearer " + token }), ...(body !== undefined && { "Content-Type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    // Password changes share the login limiter (30 per minute for the whole instance). The smoke suites that run
    // before this one use part of that budget, so wait out the window once, as login() does.
    if (response.status === 429 && attempt === 0) {
      await new Promise((resolve) => setTimeout(resolve, Math.min(Number(response.headers.get("retry-after")) || 61, 120) * 1000));
      continue;
    }
    const text = await response.text();
    return { status: response.status, json: text ? JSON.parse(text) : null };
  }
}
async function login(username, secret = password, expect = 200) {
  for (let attempt = 0; ; attempt += 1) {
    const response = await fetch(api + "/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password: secret }),
      signal: AbortSignal.timeout(15000),
    });
    if (response.status === 429 && attempt === 0) {
      await new Promise((resolve) => setTimeout(resolve, Math.min(Number(response.headers.get("retry-after")) || 61, 120) * 1000));
      continue;
    }
    assert.equal(response.status, expect, username);
    return expect === 200 ? response.json() : null;
  }
}

test("platform operators manage organizations, accounts and systems; nobody else can", { skip: !password }, async () => {
  const operator = (await login("smoke-operator")).access_token;
  const admin = (await login("smoke-user")).access_token;
  const viewer = (await login("smoke-viewer")).access_token;

  // Operator flag comes from the server CLI only; an organization admin is not an operator.
  assert.equal((await call("/auth/me", operator)).json.platform_operator, true);
  assert.equal((await call("/auth/me", admin)).json.platform_operator, false);
  for (const token of [admin, viewer, null]) {
    const denied = await call("/platform/overview", token);
    assert.ok([401, 403].includes(denied.status), `overview without operator: ${denied.status}`);
    const create = await call("/platform/accounts", token, { method: "POST", body: { username: `x-${run}` } });
    assert.ok([401, 403].includes(create.status));
  }
  // Extra fields cannot smuggle the operator flag in.
  assert.equal((await call("/platform/accounts", operator, { method: "POST", body: { username: `x-${run}`, platform_operator: true } })).status, 422);

  // Organization.
  const slug = `qa-${run}`;
  const org = await call("/platform/organizations", operator, { method: "POST", body: { slug, display_name: "QA Org " + run } });
  assert.equal(org.status, 201);
  assert.equal((await call("/platform/organizations", operator, { method: "POST", body: { slug, display_name: "again" } })).json.detail.code, "duplicate_slug");

  // Account with a one-time password.
  const username = `qa-${run}-user`;
  const created = await call("/platform/accounts", operator, { method: "POST", body: { username, org_id: org.json.id, role: "admin", mode: "easy" } });
  assert.equal(created.status, 201);
  const otp = created.json.one_time_password;
  assert.match(otp, /^[A-Za-z0-9]{20}$/);
  assert.equal((await call("/platform/accounts", operator, { method: "POST", body: { username } })).json.detail.code, "duplicate_username");

  // First sign-in: the session only opens the password form.
  const first = await login(username, otp);
  assert.equal(first.password_change_required, true);
  assert.equal(first.mode, "easy");
  const fresh = first.access_token;
  for (const path of ["/assets", "/systems", "/incidents"]) {
    const blocked = await call(path, fresh);
    assert.equal(blocked.status, 403, path);
    assert.equal(blocked.json.detail.code, "password_change_required");
  }
  assert.equal((await call("/auth/password", fresh, { method: "POST", body: { current_password: "wrong-" + otp, new_password: password + "-new" } })).status, 403);
  assert.equal((await call("/auth/password", fresh, { method: "POST", body: { current_password: otp, new_password: otp } })).status, 422);
  assert.equal((await call("/auth/password", fresh, { method: "POST", body: { current_password: otp, new_password: "short" } })).status, 422);
  assert.equal((await call("/auth/password", fresh, { method: "POST", body: { current_password: otp, new_password: password + "-new" } })).status, 204);
  assert.equal((await call("/auth/me", fresh)).json.password_change_required, false);
  assert.equal((await call("/systems", fresh)).status, 200);

  // Systems: assigned by the operator, visible only inside the organization.
  const system = await call("/platform/systems", operator, { method: "POST",
    body: { org_id: org.json.id, name: "Portal " + run, kind: "web_app", location: "https://portal.example.internal", environment: "staging" } });
  assert.equal(system.status, 201);
  assert.ok((await call("/systems", fresh)).json.systems.some((s) => s.id === system.json.id));
  assert.ok(!(await call("/systems", admin)).json.systems.some((s) => s.id === system.json.id), "another tenant sees nothing");
  assert.equal((await call(`/systems/${system.json.id}`, admin, { method: "DELETE" })).status, 404, "cross-tenant delete");
  assert.equal((await call("/systems", viewer, { method: "POST", body: { name: "x", kind: "other", location: "y" } })).status, 403);
  const own = await call("/systems", fresh, { method: "POST", body: { name: "Office LAN " + run, kind: "network", location: "10.20.0.0/24" } });
  assert.equal(own.status, 201, "an organization admin registers its own system");
  assert.equal((await call(`/systems/${own.json.id}`, fresh, { method: "DELETE" })).status, 204);

  // Operators cannot lock themselves out.
  const me = (await call("/auth/me", operator)).json;
  assert.equal((await call(`/platform/accounts/${me.id}`, operator, { method: "PATCH", body: { disabled: true } })).json.detail.code, "self_change");

  // Disabling ends every session at once and refuses sign-in with the same answer as a wrong password.
  const userId = created.json.id;
  assert.equal((await call(`/platform/accounts/${userId}`, operator, { method: "PATCH", body: { disabled: true } })).status, 204);
  assert.equal((await call("/auth/me", fresh)).status, 401);
  await login(username, password + "-new", 401);

  // Re-enable and reset: a new one-time password, old sessions gone, change required again.
  assert.equal((await call(`/platform/accounts/${userId}`, operator, { method: "PATCH", body: { disabled: false, mode: "expert" } })).status, 204);
  const second = (await login(username, password + "-new")).access_token;
  const reset = await call(`/platform/accounts/${userId}/reset-password`, operator, { method: "POST" });
  assert.equal(reset.status, 200);
  assert.notEqual(reset.json.one_time_password, otp);
  assert.equal((await call("/auth/me", second)).status, 401, "reset ends existing sessions");
  const third = await login(username, reset.json.one_time_password);
  assert.equal(third.password_change_required, true);
  assert.equal(third.mode, "expert");

  // Moving to no organization removes data access; the audit records actions but never a password.
  assert.equal((await call(`/platform/accounts/${userId}`, operator, { method: "PATCH", body: { detach: true } })).status, 204);
  const overview = await call("/platform/overview", operator);
  assert.equal(overview.status, 200);
  const row = overview.json.accounts.find((a) => a.id === userId);
  assert.equal(row.org_id, null);
  const audit = JSON.stringify(overview.json.audit);
  for (const action of ["organization.created", "account.created", "account.updated", "account.password_reset", "system.assigned"]) assert.ok(audit.includes(action), action);
  assert.ok(!audit.includes(otp) && !audit.includes(reset.json.one_time_password), "no password in the audit");
});
