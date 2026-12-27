// Activity log end to end against a running Compose stack (synthetic accounts only).
import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout } from "node:timers/promises";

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
  return { status: response.status, json: text ? JSON.parse(text) : null, text };
}
const login = async (username) => {
  const r = await call("/auth/login", "", { method: "POST", body: { username, password } });
  assert.equal(r.status, 200, username);
  return r.json.access_token;
};
const events = async (token, query = "") => (await call(`/activity?limit=500${query}`, token)).json;

test("activity log records actions, isolates organizations, hides secrets and can be deleted", { skip: !password }, async () => {
  const admin = await login("smoke-user");
  const viewer = await login("smoke-viewer");
  const outsider = await login("smoke-user-other");

  // A wrong password is logged as a security event without the password itself.
  const wrong = `wrong-${run}-password`;
  assert.equal((await call("/auth/login", "", { method: "POST", body: { username: "smoke-user", password: wrong } })).status, 401);

  const address = `198.51.100.${Math.floor(Math.random() * 200) + 20}`;
  const created = await call("/assets", admin, { method: "POST", body: { name: `log-${run}`, address, kind: "server" } });
  assert.equal(created.status, 201);
  await call(`/assets/${created.json.id}`, admin, { method: "DELETE" });

  const log = await events(viewer);
  const mine = log.events.filter((e) => e.message.includes(`log-${run}`));
  assert.deepEqual(mine.map((e) => e.action), ["asset.deleted", "asset.created"]);
  assert.ok(mine.every((e) => e.actor === "smoke-user"));
  assert.ok(log.events.some((e) => e.action === "sign_in.failed" && e.level === "security"));
  assert.ok(!JSON.stringify(log).includes(wrong), "password must never reach the log");
  assert.ok(log.stats.exists && log.stats.bytes > 0);
  assert.equal(log.role, "viewer");

  // Filters.
  const security = await events(viewer, "&level=security");
  assert.ok(security.events.length && security.events.every((e) => e.level === "security"));
  const found = await events(viewer, `&q=log-${run}`);
  assert.equal(found.events.length, 2);

  // Another organization never sees these entries.
  assert.ok(!JSON.stringify(await events(outsider)).includes(`log-${run}`));

  // Only an administrator can delete; deletion empties the log and is itself recorded in PostgreSQL.
  assert.equal((await call("/activity", viewer, { method: "DELETE" })).status, 403);
  assert.equal((await call("/activity", admin, { method: "DELETE" })).status, 204);
  const cleared = await events(viewer);
  assert.ok(!cleared.events.some((e) => e.message.includes(`log-${run}`)));
  // Cleared is not gone: the traces stay readable in the archive.
  const kept = await events(viewer, `&archived=true&q=log-${run}`);
  assert.equal(kept.events.length, 2);
  const resets = (await call("/activity/resets", admin)).json;
  assert.ok(resets[0].bytes_removed > 0);
  assert.equal(resets[0].actor, "smoke-user");
  assert.equal((await call("/activity/resets", viewer)).status, 403);

  // The next event starts a new file.
  await call("/monitoring/schedule", admin, { method: "PUT", body: { enabled: false, interval_seconds: 60 } });
  await setTimeout(200);
  const again = await events(viewer);
  assert.ok(again.stats.exists);
  assert.ok(again.events.some((e) => e.action === "schedule.saved"));
});
