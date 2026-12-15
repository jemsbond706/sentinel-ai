import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";

const api = process.env.API_URL ?? "http://127.0.0.1:8000";
const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";

async function request(url, options = {}, status = 200) {
  const response = await fetch(url, { signal: AbortSignal.timeout(8000), ...options });
  assert.equal(response.status, status, url);
  return response;
}

test("API liveness and real dependency readiness", async () => {
  assert.deepEqual(await (await request(api + "/health")).json(), { status: "ok" });
  assert.deepEqual(await (await request(api + "/health/ready")).json(), {
    status: "ready",
    checks: { postgres: "up", redis: "up" },
  });
});

test("dashboard identifies demo data in every locale and exposes web health", async () => {
  assert.deepEqual(await (await request(web + "/health")).json(), { status: "ok" });
  const landing = await request(web, { redirect: "manual" }, 307);
  assert.equal(landing.headers.get("location"), "/uz");

  for (const [locale, title, demo, signIn] of [
    ["uz", "Infratuzilma holati", "Demo ma’lumotlari", "Nazar hisobiga kiring"],
    ["ru", "Обзор инфраструктуры", "Демо-данные", "Вход в Nazar"],
    ["en", "Infrastructure overview", "Demo data", "Sign in to Nazar"],
  ]) {
    const html = await (await request(web + "/" + locale)).text();
    assert.match(html, new RegExp(`<html lang="${locale}"`));
    assert.ok(html.includes(`<h1>${title}</h1>`));
    assert.ok(html.includes(demo));
    const form = await (await request(web + "/" + locale + "/sign-in")).text();
    assert.ok(form.includes(signIn));
    assert.match(form, /autocomplete="current-password"/i);
  }
});

const password = process.env.SMOKE_PASSWORD;
const username = process.env.SMOKE_USERNAME ?? "smoke-user";

test("local account login, isolation and Redis-backed logout", { skip: !password }, async () => {
  const login = (name, secret, status) => request(api + "/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: name, password: secret }),
  }, status);
  const bearer = (token) => ({ headers: { Authorization: "Bearer " + token } });
  await request(api + "/auth/me", {}, 401);
  await login(username, "incorrect synthetic password", 401);
  const response = await login(username, password, 200);
  assert.equal(response.headers.get("cache-control"), "no-store");
  const session = await response.json();
  assert.equal(session.expires_in, 8 * 60 * 60);
  const headers = bearer(session.access_token);
  const account = await (await request(api + "/auth/me", headers)).json();
  assert.equal(account.username, username);

  const second = await (await login(username + "-other", password, 200)).json();
  const otherHeaders = bearer(second.access_token);
  const otherAccount = await (await request(api + "/auth/me", otherHeaders)).json();
  assert.notEqual(otherAccount.id, account.id);
  assert.equal(otherAccount.username, username + "-other");

  await request(api + "/auth/logout", { ...headers, method: "POST" }, 204);
  await request(api + "/auth/me", headers, 401);
  await request(api + "/auth/me", otherHeaders);
  await request(api + "/auth/logout", { ...otherHeaders, method: "POST" }, 204);

  const missingUser = "missing-" + randomUUID();
  for (let count = 0; count < 10; count += 1) {
    await login(missingUser, password, 401);
  }
  const limited = await login(missingUser, password, 429);
  assert.equal(limited.headers.get("retry-after"), "60");
});
