// Server-side preferences end to end: an account's mode and theme are stored by the API, come back at the next
// sign-in from any browser, are validated, and belong to that account only.
// Accounts: smoke-prefs (created for this test only, so other suites keep their defaults) and smoke-viewer.
import assert from "node:assert/strict";
import test from "node:test";

const api = process.env.API_URL ?? "http://127.0.0.1:8000";
const password = process.env.SMOKE_PASSWORD;

async function send(path, token, { method = "GET", body } = {}) {
  for (let attempt = 0; ; attempt += 1) {
    const response = await fetch(api + path, {
      method, signal: AbortSignal.timeout(15000),
      headers: { ...(token && { Authorization: "Bearer " + token }), ...(body !== undefined && { "Content-Type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    // Sign-ins share a per-instance limiter with the suites that ran before; wait out the window once.
    if (response.status === 429 && attempt === 0) {
      await new Promise((resolve) => setTimeout(resolve, Math.min(Number(response.headers.get("retry-after")) || 61, 120) * 1000));
      continue;
    }
    const text = await response.text();
    return { status: response.status, headers: response.headers, json: text ? JSON.parse(text) : null };
  }
}
const login = async (username) => {
  const response = await send("/auth/login", null, { method: "POST", body: { username, password } });
  assert.equal(response.status, 200, username);
  return response.json;
};

test("preferences are saved on the account and return at the next sign-in", { skip: !password }, async () => {
  const first = await login("smoke-prefs");
  const token = first.access_token;
  // Start from "nothing saved" so reruns against the same stack behave the same.
  assert.equal((await send("/preferences", token, { method: "PUT", body: { mode: null, theme: null } })).status, 200);
  try {
    assert.equal((await send("/preferences")).status, 401);
    const initial = await send("/preferences", token);
    assert.equal(initial.status, 200);
    assert.deepEqual(initial.json, { mode: "professional", mode_saved: false, theme: null });
    assert.equal(initial.headers.get("cache-control"), "no-store");

    for (const body of [{}, { mode: "admin" }, { theme: "hacker" }, { theme: "graphite", account_id: "x" }]) {
      assert.equal((await send("/preferences", token, { method: "PUT", body })).status, 422, JSON.stringify(body));
    }

    assert.deepEqual((await send("/preferences", token, { method: "PUT", body: { theme: "graphite" } })).json,
      { mode: "professional", mode_saved: false, theme: "graphite" });
    // Saving one field keeps the other.
    assert.deepEqual((await send("/preferences", token, { method: "PUT", body: { mode: "expert" } })).json,
      { mode: "expert", mode_saved: true, theme: "graphite" });

    const again = await login("smoke-prefs");
    assert.deepEqual([again.mode, again.mode_saved, again.theme], ["expert", true, "graphite"]);

    // Another account is untouched.
    const viewer = await login("smoke-viewer");
    assert.notEqual(viewer.theme, "graphite");
    assert.equal((await send("/preferences", viewer.access_token)).json.theme ?? null, viewer.theme ?? null);

    // An explicit null clears a field: the mode falls back to the assigned one.
    assert.deepEqual((await send("/preferences", token, { method: "PUT", body: { mode: null } })).json,
      { mode: "professional", mode_saved: false, theme: "graphite" });
  } finally {
    await send("/preferences", token, { method: "PUT", body: { mode: null, theme: null } });
  }
});
