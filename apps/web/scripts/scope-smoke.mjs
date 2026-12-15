// Scope Manager end to end: draft, four-eyes approval, scope decisions, tenant isolation, revocation.
// Accounts: smoke-user and smoke-approver (both admins of lab-one), smoke-viewer, smoke-user-other (lab-two).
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
// Earlier suites may have used up the per-account login budget (10 per minute); wait out the window the API
// announces instead of loosening the limit for tests.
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
const check = async (token, target) => (await call("/scope/check", token, { method: "POST", body: { target } })).json;

test("scope manager enforces four-eyes approval, exclusions, isolation and revocation", { skip: !password }, async () => {
  const [drafter, approver, viewer, outsider] = await Promise.all(
    ["smoke-user", "smoke-approver", "smoke-viewer", "smoke-user-other"].map(login));
  const octet = 20 + Math.floor(Math.random() * 200);
  const net = `10.${octet}.${Math.floor(Math.random() * 250)}`;
  const now = Date.now();
  const draft = {
    title: `Lab review ${run}`, target_owner: "IT department", legal_basis: "own_assets",
    valid_from: new Date(now - 60000).toISOString(), valid_to: new Date(now + 7 * 86400000).toISOString(),
    max_rps: 5, include: [`${net}.0/24`, `app-${run}.lab.internal`], exclude: [`${net}.1`], attestation: true,
  };

  const refused = await call("/scope/authorizations", drafter, { method: "POST", body: { ...draft, include: ["8.8.8.0/24"] } });
  assert.deepEqual([refused.status, refused.json.detail.code], [422, "public_address"]);
  assert.equal((await call("/scope/authorizations", viewer, { method: "POST", body: draft })).status, 403);

  const created = await call("/scope/authorizations", drafter, { method: "POST", body: draft });
  assert.equal(created.status, 201);
  const id = created.json.id;
  assert.equal(created.json.status, "draft");
  assert.equal((await check(viewer, `${net}.7`)).reason, "not_approved");

  // Four-eyes: the drafter and a viewer cannot approve; a second administrator can.
  const self = await call(`/scope/authorizations/${id}/approve`, drafter, { method: "POST", body: { attestation: true } });
  assert.deepEqual([self.status, self.json.detail.code], [409, "four_eyes"]);
  assert.equal((await call(`/scope/authorizations/${id}/approve`, viewer, { method: "POST", body: { attestation: true } })).status, 403);
  const approved = await call(`/scope/authorizations/${id}/approve`, approver, { method: "POST", body: { attestation: true } });
  assert.equal(approved.status, 200);
  assert.equal(approved.json.status, "active");
  assert.equal(approved.json.approved_by, "smoke-approver");

  assert.deepEqual(await check(viewer, `${net}.7`), { target: `${net}.7`, allowed: true, reason: "authorized", authorization_id: id });
  assert.equal((await check(viewer, `db.app-${run}.lab.internal`)).allowed, true);
  assert.equal((await check(viewer, `${net}.1`)).reason, "excluded");
  assert.equal((await check(viewer, `${net}.0/23`)).reason, "not_in_scope");
  assert.equal((await check(viewer, "8.8.8.8")).reason, "public_address");

  // Another organization neither sees nor inherits this authorization.
  assert.equal((await check(outsider, `${net}.7`)).allowed, false);
  assert.ok(!(await call("/scope/authorizations", outsider)).json.authorizations.some((a) => a.id === id));
  assert.equal((await call(`/scope/authorizations/${id}/revoke`, outsider, { method: "POST", body: { reason: "not mine" } })).status, 404);

  // Approved records are evidence: they can be revoked, never deleted.
  assert.equal((await call(`/scope/authorizations/${id}`, drafter, { method: "DELETE" })).json.detail.code, "not_draft");
  const revoked = await call(`/scope/authorizations/${id}/revoke`, drafter, { method: "POST", body: { reason: "Engagement finished" } });
  assert.equal(revoked.json.status, "revoked");
  assert.equal((await check(viewer, `${net}.7`)).reason, "revoked");

  const events = (await call("/scope/events", drafter)).json.filter((e) => e.authorization_id === id).map((e) => e.action);
  assert.deepEqual(events.slice().reverse().filter((a) => a !== "checked"), ["created", "approved", "revoked"]);
  assert.equal((await call("/scope/events", viewer)).status, 403);
  const log = (await call("/activity?category=scope&limit=50", viewer)).json.events;
  assert.ok(log.some((e) => e.action === "authorization.approved" && e.actor === "smoke-approver"));
});
