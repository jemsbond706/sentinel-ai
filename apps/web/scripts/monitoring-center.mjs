// Browser tests of the Monitoring centre against a synthetic API (scripts/monitoring-mock-api.mjs).
// Nothing here touches a real account, a working database or an external service.
//
// The web server must read the mock as its API. Two ways to run:
//   1. Built app present (.next/BUILD_ID): the test starts `next start` itself on MONITORING_WEB_PORT (default
//      3217) with SENTINEL_API_URL pointing at the mock.
//   2. MONITORING_WEB_URL + MONITORING_MOCK_PORT: a web server you started yourself with
//      SENTINEL_API_URL=http://127.0.0.1:<MONITORING_MOCK_PORT>. MONITORING_WEB_URL must be a plain loopback
//      origin (http://127.0.0.1:<port>, http://localhost:<port> or http://[::1]:<port>); anything else is refused.
// In both cases the run first proves that the web server really reads the synthetic mock (a feed request with a
// synthetic token must reach the mock and come back with its invented data). If it does not, the run fails
// before any test, so no form is ever submitted to a server wired to something else.
// Tests are skipped, with the reason, only when a local prerequisite is absent: no build and no
// MONITORING_WEB_URL, `next` not installed, or no local browser executable. Anything else that goes wrong while
// starting (the mock cannot listen, the web server does not answer, the browser crashes, a half-set
// environment) is a failure, not a skip. The mock imitates the API contracts only; it is not proof of the
// backend's tenant isolation (see monitoring-smoke.mjs).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { after, before, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { A_MARKERS, B_MARKERS, HTML_NAME, IDS, LONG_NAME, TOKENS, startMockApi } from "./monitoring-mock-api.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const shots = process.env.MONITORING_ARTIFACT_DIR ?? resolve(here, "../../../artifacts/monitoring/screenshots");
const STORAGE_KEY = "nazar.monitoring.refreshSeconds";
const THEMES = ["cyber-dark", "cyber-blue", "cyber-green", "cyber-purple", "graphite", "enterprise-light", "oled-black", "command-center", "cyberpunk"];
const TITLES = { uz: "Monitoring", ru: "Мониторинг", en: "Monitoring" };

let browser, mock, web, server, unavailable = null;

async function reachable(url) {
  for (let i = 0; i < 120; i += 1) {
    try {
      const response = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(2000) });
      if (response.status < 500) return true;
    } catch { /* not up yet */ }
    await sleep(500);
  }
  return false;
}

/** The reason a local prerequisite is absent, or null when everything needed to start is there. */
function missingPrerequisite() {
  let executable = process.env.BROWSER_BIN;
  if (!executable) {
    try { executable = chromium.executablePath(); } catch { executable = ""; }
  }
  if (!executable || !existsSync(executable)) return "no local browser executable (set BROWSER_BIN; browsers are not downloaded)";
  if (process.env.MONITORING_WEB_URL) return null;
  if (!existsSync(join(root, ".next", "BUILD_ID"))) return "no build (.next/BUILD_ID): run `npm run build` or set MONITORING_WEB_URL";
  if (!existsSync(join(root, "node_modules", "next", "dist", "bin", "next"))) return "next is not installed locally";
  return null;
}

before(async () => {
  const missing = missingPrerequisite();
  if (missing) {
    unavailable = `monitoring UI tests skipped: ${missing}`;
    return;
  }
  // From here on every error is unexpected and fails the run: it is thrown, never turned into a skip.
  if (process.env.MONITORING_WEB_URL) {
    // These tests sign in with invented tokens and submit forms. They may only ever talk to a web server on
    // this machine: anything but a plain-http loopback address is refused before a single request is made.
    web = loopbackOrigin(process.env.MONITORING_WEB_URL);
    if (!process.env.MONITORING_MOCK_PORT) throw new Error("MONITORING_WEB_URL needs MONITORING_MOCK_PORT (the port its SENTINEL_API_URL points at)");
    mock = await startMockApi(Number(process.env.MONITORING_MOCK_PORT));
  } else {
    mock = await startMockApi(0);
    const port = Number(process.env.MONITORING_WEB_PORT ?? 3217);
    web = `http://127.0.0.1:${port}`;
    server = spawn(process.execPath, [join(root, "node_modules", "next", "dist", "bin", "next"), "start", "-p", String(port), "-H", "127.0.0.1"], {
      cwd: root, stdio: "ignore",
      env: { ...process.env, NODE_ENV: "production", SENTINEL_API_URL: mock.url, SESSION_COOKIE_SECURE: "false" },
    });
  }
  if (!(await reachable(web + "/en/sign-in"))) throw new Error(`web server did not answer at ${web}`);
  // Before any test (and so before any write): prove that this web server reads the synthetic mock as its API.
  await confirmSyntheticApi();
  browser = await chromium.launch({ executablePath: process.env.BROWSER_BIN || undefined });
});

/** The origin of a web server on this machine, or an error. Only `http://127.0.0.1`, `http://localhost` and
 * `http://[::1]` (with any port, without credentials, path or query) are accepted. */
function loopbackOrigin(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error("MONITORING_WEB_URL is not a URL"); }
  const local = ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname);
  if (url.protocol !== "http:" || !local || url.username || url.password || (url.pathname !== "/" && url.pathname !== "") || url.search || url.hash) {
    throw new Error("MONITORING_WEB_URL must be a plain loopback origin such as http://127.0.0.1:3217 (no other host, scheme, credentials or path)");
  }
  return url.origin;
}

/**
 * Asks the web server for the monitoring feed with a synthetic token and checks two things: the mock received
 * that very request (same token, right now), and the feed carries the mock's invented data. A web server wired
 * to any other API fails here, so no test, and in particular no write action, ever runs against it.
 */
async function confirmSyntheticApi() {
  mock.reset();
  const response = await fetch(`${web}/api/monitoring/overview`, {
    headers: { Cookie: `sentinel_session=${TOKENS.aAdmin}`, Accept: "application/json" }, redirect: "manual", signal: AbortSignal.timeout(20_000),
  });
  const body = response.status === 200 ? await response.text() : "";
  const seen = mock.hits.some((hit) => hit.token === TOKENS.aAdmin && hit.path === "/siem/summary");
  const synthetic = A_MARKERS.every((marker) => body.includes(marker));
  mock.reset();
  if (!seen || !synthetic) {
    throw new Error(`the web server at ${web} is not connected to the synthetic mock API at ${mock.url} `
      + `(status ${response.status}, mock saw the request: ${seen}, synthetic data in the answer: ${synthetic}); nothing was written`);
  }
}

after(async () => {
  await browser?.close();
  server?.kill();
  await mock?.close();
});

/** A fresh browser context signed in with a synthetic token (or anonymous), with the wanted mode and theme. */
async function open(token, { width = 1366, height = 768, mode = "professional", theme = "cyber-dark", locale = "en", path = "/monitoring", scale = 1, clock = false, wait = true } = {}) {
  const context = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: scale });
  const cookies = [{ name: "sentinel_mode", value: mode, url: web }, { name: "sentinel_theme", value: theme, url: web }];
  if (token) cookies.push({ name: "sentinel_session", value: token, url: web, httpOnly: true, sameSite: "Lax" });
  await context.addCookies(cookies);
  const page = await context.newPage();
  const problems = [];
  page.on("pageerror", (error) => problems.push("pageerror: " + error.message));
  if (clock) await page.clock.install();
  await page.goto(`${web}/${locale}${path}`);
  if (wait) await ready(page);
  return { context, page, problems };
}
const ready = (page) => page.locator('[data-testid="mon-center"][data-ready="true"]').waitFor();
const rows = (page) => page.locator('[data-testid="mon-feed"] button[data-key]');
const keys = (page) => rows(page).evaluateAll((list) => list.map((item) => item.dataset.key));
/** Keys of every page of the feed, leaving it on the page it was on last. */
async function allKeys(page) {
  const pager = page.locator('[data-testid="mon-feed-pager"]');
  const found = await keys(page);
  while (await pager.getByRole("button").last().isEnabled()) {
    const height = await page.locator('[data-testid="mon-feed"]').evaluate((e) => e.offsetHeight);
    await pager.getByRole("button").last().click();
    found.push(...await keys(page));
    assert.equal(await page.locator('[data-testid="mon-feed"]').evaluate((e) => e.offsetHeight), height, "a short page changed the height of the block");
  }
  return found;
}
/** Opens the page of the feed that holds this signal. */
async function findRow(page, key) {
  const next = page.locator('[data-testid="mon-feed-pager"]').getByRole("button").last();
  while (!(await rows(page).and(page.locator(`[data-key="${key}"]`)).count()) && await next.isEnabled()) await next.click();
}
const dialog = (page) => page.locator('[data-testid="mon-details"]');
const refreshButton = (page) => page.locator(".refresh-controls button");
const interval = (page) => page.locator(".refresh-controls select");
const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
const kpi = (page, id) => page.locator(`[data-kpi="${id}"] dd`).innerText();
const sourceState = (page, name) => page.locator(`[data-testid="mon-sources"] [data-source="${name}"]`).getAttribute("data-state");
const firstNumber = (text) => Number(/\d+/.exec(text)?.[0] ?? NaN);
const UTC_TEXT = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/;
/** [datetime attribute, shown text] of every audit row in the open panel. */
const auditTimes = (page) => page.locator('[data-testid="mon-audit"] time').evaluateAll((list) => list.map((item) => [item.getAttribute("datetime"), item.textContent]));
const alertLink = (page, id) => page.locator(`[data-block="alerts"] li[data-alert="${id}"]`).getByRole("link", { name: "Audit events" });
const until = async (check, message, timeout = 8000) => {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    if (await check()) return;
    await sleep(100);
  }
  assert.fail(message);
};

/** Every write control found inside `scope` (exact names: a feed row of an acknowledged alert is a button whose
 * name contains "Acknowledged"). An empty list means nothing can be written from there. */
const writeControlsIn = async (scope) => {
  const found = [];
  for (const name of ["Save schedule", "Acknowledge", "Save collector settings"]) if (await scope.getByRole("button", { name, exact: true }).count()) found.push(name);
  if (await scope.getByRole("link", { name: "Open incident", exact: true }).count()) found.push("Open incident");
  if (await scope.locator('input[name="interval"], input[name="enabled"], select[name^="target:"]').count()) found.push("form fields");
  return found;
};
const bell = (page) => page.locator('[data-testid="notifications"]');
/** Opens the shell's notification menu, reads it, and closes it again. */
const notifications = async (page) => {
  await bell(page).locator("> button").click();
  await bell(page).locator(".popover").waitFor();
  const result = {
    text: await bell(page).innerText(),
    links: await bell(page).locator('a[data-notification-id]').evaluateAll((list) => list.map((item) => item.dataset.notificationId)),
    unavailable: await bell(page).locator('[data-testid="notifications-unavailable"]').count(),
    label: await bell(page).locator("> button").getAttribute("aria-label"),
    revoked: await bell(page).getAttribute("data-revoked"),
  };
  await bell(page).locator("> button").click();
  await bell(page).locator(".popover").waitFor({ state: "detached" });
  return result;
};
const searchBox = (page) => page.locator('[data-block="signals"] input[type="search"]');
const gateRerender = async (page) => {
  // Holds back the server re-render of the page (RSC requests), so a test sees what the open page does on its own.
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  await page.route("**/en/monitoring**", async (route) => {
    if (route.request().headers().rsc) await gate;
    await route.continue();
  });
  return () => release();
};

test("S01 block order, single title, and the first screen at 1366x768 (with alerts and empty)", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  for (const [token, level] of [[TOKENS.aAdmin, "critical"], [TOKENS.eAdmin, "normal"]]) {
    const { context, page, problems } = await open(token);
    try {
      const order = await page.evaluate(() => [...document.querySelectorAll('[data-testid="mon-center"] > [data-block]')].map((item) => item.dataset.block));
      assert.deepEqual(order, ["toolbar", "overview", "signals", "activity-devices", "synthetic-devices", "alerts", "schedule", "collector"]);
      assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll('[data-block="activity-devices"] > [data-block]')].map((item) => item.dataset.block)), ["activity", "devices"]);
      assert.equal(await page.getByRole("heading", { level: 1, name: "Monitoring", exact: true }).count(), 1, "one page title");
      assert.equal(await page.getByRole("heading", { name: "Monitoring", exact: true }).count(), 1, "no repeated title");
      const headings = await page.locator('[data-testid="mon-center"]').getByRole("heading").allInnerTexts();
      assert.equal(new Set(headings.map((text) => text.trim())).size, headings.length, "no repeated section heading");
      assert.equal(await page.locator('[data-block="overview"]').getAttribute("data-level"), level);

      // Without scrolling: the verdict, every indicator and the first row of the feed are fully visible.
      assert.equal(await page.evaluate(() => window.scrollY), 0);
      const inside = async (locator, what) => {
        const box = await locator.boundingBox();
        assert.ok(box && box.y >= 0 && box.x >= 0 && box.y + box.height <= 768 && box.x + box.width <= 1366, `${what} is not fully on the first screen`);
      };
      await inside(page.locator('[data-block="overview"]'), "overview");
      for (const item of await page.locator("[data-kpi]").all()) await inside(item, "indicator");
      assert.equal(await page.locator("[data-kpi]").count(), 6);
      if (token === TOKENS.aAdmin) await inside(rows(page).first(), "the most important signal");
      else {
        await inside(page.locator('[data-testid="mon-feed-empty"]'), "empty feed message");
        // Confirmed zeros are zeros, not "no data".
        assert.match(await kpi(page, "devices-down"), /^\D*0/);
        assert.match(await kpi(page, "severe"), /^\D*0/);
      }
      assert.deepEqual(problems, []);
    } finally { await context.close(); }
  }
});

test("S02 indicators match their sources, period and coverage", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.match(await kpi(page, "devices-up"), /1[\s\S]*of 3/);
    assert.match(await kpi(page, "devices-down"), /1/);
    assert.match(await kpi(page, "channels"), /1[\s\S]*of 2/);
    assert.match(await kpi(page, "signals"), /12/);
    assert.match(await kpi(page, "severe"), /9[\s\S]*critical: 4 · high: 5/);
    assert.match(await kpi(page, "open-alerts"), /2[\s\S]*1 not acknowledged/);
    assert.ok(await page.locator('[data-kpi="open-alerts"]').getByText("Simulation").isVisible(), "simulated data is labelled");
    const summary = await page.locator('[data-testid="mon-summary"]').innerText();
    assert.match(summary, /Devices responding · 1 of 3/);
    assert.match(summary, /Security signals in 24 hours · 12 total, 9 critical or high/);
  } finally { await context.close(); }

  // 100 alerts returned: the coverage is stated. Truncated device list: stated, and the total is not the list length.
  mock.reset();
  const a = mock.org("a");
  a.alerts = Array.from({ length: 100 }, (_, i) => ({ id: `aaaaaaaa-2222-4000-8000-${String(i).padStart(12, "0")}`, asset_id: IDS.aBuildVm, device_name: `Bulk device ${i}`, opened_at: mock.ago(i + 1), acknowledged_at: null, resolved_at: null }));
  a.system = { ...a.system, truncated: true, totals: { ...a.system.totals, devices: 4000, up: 3990, down: 9, unknown: 1 } };
  a.counts = undefined;
  a.events = Array.from({ length: 60 }, (_, i) => mock.event(1000 - i, "low", `Bulk signal ${i}`, i));
  const second = await open(TOKENS.aAdmin);
  try {
    // The coverage says how the API really picks the rows; it promises no "newest".
    assert.match(await second.page.locator('[data-testid="mon-scope"]').innerText(), /100 loaded alerts: open ones first, then closed ones/);
    const feedScope = await second.page.locator('[data-testid="mon-feed-scope"]').innerText();
    assert.match(feedScope, /the 50 most recently recorded signals are loaded \(by record number, not by event time\)/);
    assert.match(feedScope, /100 loaded alerts: open ones first/);
    assert.doesNotMatch(await second.page.locator('[data-testid="mon-center"]').innerText(), /newest/i);
    assert.match(await second.page.locator('[data-testid="mon-truncated"]').innerText(), /3 of 4000/);
    assert.match(await kpi(second.page, "devices-up"), /3990[\s\S]*of 4000/);
    assert.equal(await second.page.getByTestId("mon-fleet").innerText(), "4000");
    // A missing severity breakdown is "no data", never zero.
    assert.match(await kpi(second.page, "severe"), /No data available/);
    assert.match(await kpi(second.page, "signals"), /No data available/);
  } finally { await second.context.close(); }
});

test("S03 signal feed: important first, eight rows, no duplicates, closed alerts are not active", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  a.events.push({ ...a.events[0] });
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.equal(await page.locator('[data-tab="important"]').getAttribute("aria-pressed"), "true");
    const important = await keys(page);
    assert.deepEqual(important, ["siem:112", "siem:111", "siem:110", "siem:109", "siem:108", "siem:107", "siem:106", "siem:105"]);
    assert.match(await page.locator('[data-testid="mon-feed-scope"]').innerText(), /Showing 8 of 10/);
    assert.match(await page.locator('[data-testid="mon-feed-scope"]').innerText(), /not a confirmed intrusion/);
    await page.locator('[data-tab="latest"]').click();
    assert.equal((await keys(page)).length, 8, "one page, not a growing list");
    const latest = await allKeys(page);
    assert.equal(latest.length, 15);
    const pager = page.locator('[data-testid="mon-feed-pager"]');
    assert.match(await pager.innerText(), /Total: 15[\s\S]*2 \/ 2/);
    await pager.getByRole("button", { name: "Previous" }).click();
    assert.equal(await pager.getByRole("button", { name: "Previous" }).isDisabled(), true);
    await page.locator('[data-block="signals"]').getByRole("button", { name: "Full screen" }).click();
    assert.ok((await keys(page)).length > 8, "full screen shows more rows");
    await page.keyboard.press("Escape");
    assert.equal((await keys(page)).length, 8);
    assert.equal(new Set(latest).size, latest.length, "no duplicate rows");
    assert.equal(latest[0], "siem:112");
    assert.ok(latest.includes(`alert:${IDS.aClosed}`) && !important.includes(`alert:${IDS.aClosed}`));
    await findRow(page, `alert:${IDS.aClosed}`);
    assert.equal(await page.locator(`button[data-key="alert:${IDS.aClosed}"] [data-status]`).getAttribute("data-status"), "resolved");
    // The title follows the state: a closed alert is not announced as a device that "is not answering".
    const rowTitle = (id) => page.locator(`button[data-key="alert:${id}"] strong`).innerText();
    const closedTitle = await rowTitle(IDS.aClosed);
    await page.locator('[data-filter="device"]').click();
    assert.equal(await rowTitle(IDS.aOpen), "Build VM is not answering");
    assert.equal(await rowTitle(IDS.aAcked), "Core switch is not answering");
    assert.equal(closedTitle, "Application server: unreachability alert closed");
    assert.equal(await page.locator(`button[data-key="alert:${IDS.aOpen}"] [data-severity]`).count(), 0, "an alert gets no invented level");
    assert.ok(await page.locator('[data-block="signals"]').getByRole("link", { name: "Open SIEM" }).isVisible());
    assert.ok(await page.locator('[data-block="signals"]').getByRole("link", { name: "Alerts page" }).isVisible());
  } finally { await context.close(); }

  // Nothing important: the feed opens on "Latest".
  mock.reset();
  const calm = mock.org("a");
  calm.events = calm.events.filter((row) => row.severity === "medium" || row.severity === "low");
  calm.alerts = calm.alerts.filter((row) => row.acknowledged_at);
  const second = await open(TOKENS.aAdmin);
  try {
    assert.equal(await second.page.locator('[data-tab="latest"]').getAttribute("aria-pressed"), "true");
    assert.equal((await keys(second.page)).length, 5);
  } finally { await second.context.close(); }
});

test("S04 details panel: selection, focus, Escape, Tab, late answers, direct links", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page, problems } = await open(TOKENS.aAdmin, { width: 1920, height: 1080 });
  try {
    await page.locator('[data-filter="high"]').click();
    await page.locator('[data-block="signals"] input[type="search"]').fill("sql");
    assert.deepEqual(await keys(page), ["siem:112"]);
    await rows(page).first().scrollIntoViewIfNeeded();
    const scrolled = await page.evaluate(() => window.scrollY);
    const posts = mock.hits.filter((hit) => hit.method !== "GET").length;

    await rows(page).first().click();
    await dialog(page).getByRole("heading", { name: "SQL injection attempt" }).waitFor();
    const box = await dialog(page).boundingBox();
    assert.ok(box && box.width < 600 && Math.round(box.x + box.width) === 1920 && Math.round(box.height) === 1080, "a side panel on a wide screen");
    const text = await dialog(page).innerText();
    for (const expected of ["fortinet", "edge-fw-1", "edge-syslog", "198.51.100.7:51112", "192.0.2.10:443", "blocked", "ips"]) assert.ok(text.includes(expected), expected);
    assert.ok(!text.includes("MOCK-RAW-LOG-LINE"), "the raw log line is not opened");
    assert.equal(mock.count("/monitoring/alerts/*"), 0, "a SIEM signal loads no audit");

    // Tab stays inside the panel; Escape closes it and gives focus, filter and scroll position back.
    // Strictly inside: focus on the page body (or anywhere else outside the panel) is a failure. The panel has
    // fewer controls than Tab presses here, so the focus has to wrap around, forwards and backwards.
    const focusInPanel = () => page.evaluate(() => {
      const active = document.activeElement;
      const panel = document.querySelector('[data-testid="mon-details"]');
      return Boolean(active && panel && active !== panel && panel.contains(active));
    });
    const controls = await dialog(page).locator("a[href], button:not([disabled])").count();
    assert.ok(controls >= 2, "the panel has controls to move between");
    assert.ok(await focusInPanel(), "the panel did not take the focus when it opened");
    const visited = new Set();
    for (let i = 0; i < controls + 3; i += 1) {
      await page.keyboard.press("Tab");
      assert.ok(await focusInPanel(), `Tab ${i + 1}: focus left the panel`);
      visited.add(await page.evaluate(() => document.activeElement?.textContent?.trim() || document.activeElement?.getAttribute("aria-label")));
    }
    assert.ok(visited.size >= 2 && visited.size <= controls, `Tab moves between the controls of the panel and wraps around (${[...visited].join(" | ")})`);
    for (let i = 0; i < controls + 3; i += 1) {
      await page.keyboard.press("Shift+Tab");
      assert.ok(await focusInPanel(), `Shift+Tab ${i + 1}: focus left the panel`);
    }
    await page.keyboard.press("Escape");
    await dialog(page).waitFor({ state: "hidden" });
    assert.equal(await page.evaluate(() => document.activeElement?.getAttribute("data-key")), "siem:112");
    assert.equal(await page.evaluate(() => window.scrollY), scrolled);
    assert.deepEqual(await keys(page), ["siem:112"]);
    assert.equal(await page.locator('[data-filter="high"]').getAttribute("aria-pressed"), "true");
    assert.equal(mock.hits.filter((hit) => hit.method !== "GET").length, posts, "selecting changes nothing on the server");

    // Missing fields are shown as a dash.
    await page.locator('[data-block="signals"]').getByRole("button", { name: "Clear" }).click();
    await page.locator('[data-tab="latest"]').click();
    await page.locator('button[data-key="siem:104"]').click();
    await dialog(page).getByRole("heading", { name: "Bare signal" }).waitFor();
    assert.ok((await dialog(page).innerText()).split("—").length > 6);
    await dialog(page).getByRole("button", { name: "Close" }).click();
    await dialog(page).waitFor({ state: "hidden" });

    // Quick consecutive selection: the slow answer of the first alert must not replace the second alert's audit.
    mock.behaviour.set(`/monitoring/alerts/${IDS.aAcked}/events`, { delayMs: 1500 });
    const alertLink = (id) => page.locator(`[data-block="alerts"] li[data-alert="${id}"]`).getByRole("link", { name: "Audit events" });
    await alertLink(IDS.aAcked).click();
    await dialog(page).getByRole("heading", { name: "Audit events" }).waitFor();
    await until(async () => page.url().includes("ref=") && !page.url().includes(IDS.aAcked), "the address does not name the selected alert");
    await page.keyboard.press("Escape");
    await dialog(page).waitFor({ state: "hidden" });
    await alertLink(IDS.aOpen).click();
    await page.locator('[data-testid="mon-audit"] li').first().waitFor();
    assert.equal(await page.locator('[data-testid="mon-audit"] li').count(), 1);
    await sleep(2200);
    assert.equal(await page.locator('[data-testid="mon-audit"] li').count(), 1, "a late answer replaced the newer one");
    assert.ok(await dialog(page).getByRole("heading", { name: "Build VM is not answering" }).isVisible());
    await until(async () => page.url().includes("ref=") && !page.url().includes(IDS.aOpen), "the address does not name the selected alert");
    const alertText = await dialog(page).innerText();
    for (const expected of ["Build VM", "192.0.2.9", "Not answering", "Opened", "Acknowledged", "Closed"]) assert.ok(alertText.includes(expected), expected);
    assert.ok(await dialog(page).getByRole("link", { name: "Open device" }).isVisible());
    assert.ok(await dialog(page).getByRole("link", { name: "Open incident" }).isVisible());
    await page.keyboard.press("Escape");
    await dialog(page).waitFor({ state: "hidden" });
    await until(async () => !/[?&](alert|ref)=/.test(page.url()), "the address still names a closed alert");
    assert.deepEqual(problems, []);
  } finally { await context.close(); }

  // Direct link: the audit comes with the page (no second request from the browser).
  mock.reset();
  const direct = await open(TOKENS.aAdmin, { path: `/monitoring?alert=${IDS.aClosed}`, wait: false });
  try {
    const calls = [];
    direct.page.on("request", (request) => { if (request.url().includes("/api/monitoring/alerts/")) calls.push(request.url()); });
    await ready(direct.page);
    await direct.page.locator('[data-testid="mon-audit"] li').first().waitFor();
    assert.equal(await direct.page.locator('[data-testid="mon-audit"] li').count(), 3);
    assert.equal(mock.count(`/monitoring/alerts/${IDS.aClosed}/events`), 1);
    assert.deepEqual(calls, []);

    // The audit shows real times, the ones the API returned, and not a dash.
    const expected = mock.org("a").audits[IDS.aClosed].map((row) => row.occurred_at);
    const fromLink = await auditTimes(direct.page);
    assert.deepEqual(fromLink.map(([stamp]) => stamp), expected);
    for (const [stamp, shownText] of fromLink) {
      assert.ok(Number.isFinite(Date.parse(stamp)), `not a time: ${stamp}`);
      assert.match(shownText, UTC_TEXT);
    }

    // The same alert opened by a click inside the page (through this application's audit route) shows exactly
    // the same times as the direct link did.
    await dialog(direct.page).getByRole("button", { name: "Close" }).click();
    await dialog(direct.page).waitFor({ state: "hidden" });
    await alertLink(direct.page, IDS.aClosed).click();
    await direct.page.locator('[data-testid="mon-audit"] li').nth(2).waitFor();
    assert.equal(calls.length, 1, "a click loads the audit through the route, once");
    assert.equal(mock.count(`/monitoring/alerts/${IDS.aClosed}/events`), 2);
    assert.deepEqual(await auditTimes(direct.page), fromLink, "clicked and directly linked audit times differ");
    const route = await direct.context.request.get(`${web}/api/monitoring/alerts/${IDS.aClosed}/events`);
    const body = await route.json();
    assert.deepEqual(body.events.map((item) => item.occurredAt), expected, "the route answers in the browser contract (occurredAt)");
    assert.match(body.scope, /^[0-9a-f]{16}$/);
    assert.ok(!JSON.stringify(body).includes("mock-actor"));
  } finally { await direct.context.close(); }

  // An alert that exists but is outside the loaded list: its real audit trail is shown, with its times.
  mock.reset();
  mock.org("a").alerts = mock.org("a").alerts.filter((row) => row.id !== IDS.aOld);
  const old = await open(TOKENS.aAdmin, { path: `/monitoring?alert=${IDS.aOld}` });
  try {
    await old.page.locator('[data-testid="mon-audit"] li').nth(1).waitFor();
    assert.equal(await old.page.locator('[data-testid="mon-audit"] li').count(), 2);
    assert.equal(await old.page.locator(`[data-block="alerts"] li[data-alert="${IDS.aOld}"]`).count(), 0, "the alert is not in the loaded list");
    const times = await auditTimes(old.page);
    assert.deepEqual(times.map(([stamp]) => stamp), mock.org("a").audits[IDS.aOld].map((row) => row.occurred_at));
    for (const [, shownText] of times) assert.match(shownText, UTC_TEXT);
    const panel = await dialog(old.page).innerText();
    assert.ok(panel.includes(IDS.aOld), "the identifier is the title of an alert outside the list");
    assert.ok(panel.includes("This alert is not in the loaded list"));
    assert.ok(panel.includes("Opened") && panel.includes("Recovered"));
    assert.equal(await dialog(old.page).getByRole("button", { name: "Acknowledge" }).count(), 0, "no write action without the alert itself");
    assert.deepEqual(old.problems, []);
  } finally { await old.context.close(); }
  // The same identifier asked by another organization does not exist for it.
  const foreign = await open(TOKENS.bAdmin, { path: `/monitoring?alert=${IDS.aOld}` });
  try {
    await foreign.page.locator('[data-testid="mon-details"] [data-audit="missing"]').waitFor();
    assert.equal(await foreign.page.locator('[data-testid="mon-audit"]').count(), 0);
    assert.ok(!foreign.page.url().includes("ref=") && !foreign.page.url().includes(IDS.aOld));
    assert.ok(!(await dialog(foreign.page).innerText()).includes(IDS.aOld));
    await foreign.page.reload();
    await ready(foreign.page);
    assert.equal(mock.count("/monitoring/alerts/" + IDS.aOld + "/events", "GET"), 2);
  } finally { await foreign.context.close(); }

  // An identifier outside the list (unknown, or another organization's): the panel explains, nothing leaks.
  for (const id of [IDS.missing, IDS.bOpen]) {
    mock.reset();
    const other = await open(TOKENS.aAdmin, { path: `/monitoring?alert=${id}` });
    try {
      await other.page.locator('[data-testid="mon-details"] [data-audit="missing"]').waitFor();
      assert.ok(!(await other.page.content()).includes(B_MARKERS[0]));
    } finally { await other.context.close(); }
  }

  // Not a UUID: said plainly, never sent to the API, no panel.
  for (const bad of ["abc", "------------------------------------", `${IDS.aOpen}x`, "..%2F..%2Fadmin"]) {
    mock.reset();
    const invalid = await open(TOKENS.aAdmin, { path: `/monitoring?alert=${bad}` });
    try {
      await invalid.page.locator('[data-testid="mon-invalid-alert"]').waitFor();
      assert.equal(await dialog(invalid.page).isVisible(), false);
      assert.equal(mock.count("/monitoring/alerts/*"), 0);
    } finally { await invalid.context.close(); }
  }
});

test("S04 phone: the details panel takes the whole screen", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin, { width: 390, height: 844 });
  try {
    await rows(page).first().click();
    await dialog(page).getByRole("heading", { name: "SQL injection attempt" }).waitFor();
    const box = await dialog(page).boundingBox();
    assert.ok(box && Math.round(box.x) === 0 && Math.round(box.width) === 390 && Math.round(box.height) === 844);
    assert.ok((await overflow(page)) <= 0);
  } finally { await context.close(); }
});

test("S05 refresh: one control, stored interval, one timer, hidden tab, slow answers", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page, problems } = await open(TOKENS.aAdmin, { clock: true });
  try {
    assert.equal(await page.locator(".refresh-controls").count(), 1, "one refresh control");
    assert.equal(await refreshButton(page).count(), 1);
    assert.equal(await interval(page).inputValue(), "0", "manual by default");
    assert.deepEqual(await interval(page).locator("option").evaluateAll((list) => list.map((item) => item.value)), ["0", "30", "60", "300"]);
    const polls = () => mock.count("/siem/summary");
    const start = polls();

    // Manual mode never polls.
    await page.clock.fastForward(600_000);
    await sleep(400);
    assert.equal(polls(), start);

    await interval(page).selectOption("30");
    assert.equal(await page.evaluate((key) => window.sessionStorage.getItem(key), STORAGE_KEY), "30");
    await page.clock.fastForward(29_000);
    await sleep(400);
    assert.equal(polls(), start, "no request before the interval");
    await page.clock.fastForward(1_000);
    await until(async () => polls() === start + 1, "the 30 s tick did not refresh");

    // Switching the interval leaves exactly one timer.
    await interval(page).selectOption("60");
    await page.clock.fastForward(30_000);
    await sleep(400);
    assert.equal(polls(), start + 1, "the old 30 s timer is still running");
    await page.clock.fastForward(30_000);
    await until(async () => polls() === start + 2, "the 60 s tick did not refresh");
    await sleep(400);
    assert.equal(polls(), start + 2);

    // A hidden tab does not poll; a visible one resumes on the next tick.
    await page.evaluate(() => Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" }));
    await page.clock.fastForward(60_000);
    await sleep(400);
    assert.equal(polls(), start + 2, "polled while hidden");
    await page.evaluate(() => Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" }));
    await page.clock.fastForward(60_000);
    await until(async () => polls() === start + 3, "did not resume when visible");

    // While an answer is slow, neither a click nor a tick starts another request.
    await until(async () => !(await refreshButton(page).isDisabled()), "last timer refresh did not finish");
    // Start just before the next tick. Jumping a full minute during a request also
    // fires its 15 s AbortSignal timeout and tests cancellation instead of overlap.
    await page.clock.fastForward(58_000);
    mock.behaviour.set("/live/system", { delayMs: 2500 });
    await refreshButton(page).click();
    await until(async () => polls() === start + 4, "manual refresh did not start");
    await page.evaluate(() => { for (let i = 0; i < 3; i += 1) document.querySelector(".refresh-controls button")?.click(); });
    await page.clock.fastForward(2_000);
    await sleep(600);
    assert.equal(polls(), start + 4, "a second refresh started while the first was running");
    assert.equal(await refreshButton(page).isDisabled(), true);
    await until(async () => !(await refreshButton(page).isDisabled()), "the slow refresh never finished");
    mock.behaviour.clear();

    // The choice survives a reload in this browser session; monitoring data is never stored.
    await page.reload();
    await ready(page);
    await until(async () => (await interval(page).inputValue()) === "60", "the stored interval was not restored");
    const stored = await page.evaluate(() => JSON.stringify([Object.entries(window.sessionStorage), Object.entries(window.localStorage)]));
    for (const secret of ["SQL injection", "Build VM", "198.51.100.7", IDS.aOpen]) assert.ok(!stored.includes(secret), `${secret} was written to browser storage`);
    assert.deepEqual(problems, []);
  } finally { await context.close(); }

  // A stored value outside 0/30/60/300 is ignored.
  for (const bad of ["7", "-30", "30abc", "3000", "{}"]) {
    const other = await open(TOKENS.aAdmin);
    try {
      await other.page.evaluate(([key, value]) => window.sessionStorage.setItem(key, value), [STORAGE_KEY, bad]);
      await other.page.reload();
      await ready(other.page);
      await sleep(200);
      assert.equal(await interval(other.page).inputValue(), "0", bad);
    } finally { await other.context.close(); }
  }

  // Storage that throws: the choice still works from memory.
  const blocked = await open(TOKENS.aAdmin, { wait: false });
  try {
    await blocked.page.addInitScript(() => {
      // Only the session storage is blocked, so unrelated parts of the shell are not disturbed.
      for (const name of ["getItem", "setItem"]) {
        const original = Storage.prototype[name];
        Storage.prototype[name] = function (...args) {
          if (this === window.sessionStorage) throw new Error("storage blocked");
          return original.apply(this, args);
        };
      }
    });
    await blocked.page.reload();
    await ready(blocked.page);
    assert.equal(await interval(blocked.page).inputValue(), "0");
    await interval(blocked.page).selectOption("300");
    assert.equal(await interval(blocked.page).inputValue(), "300");
    assert.deepEqual(blocked.problems, []);
  } finally { await blocked.context.close(); }
});

test("S05 outage, recovery, new-signal counter, and what a refresh must not disturb", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page, problems } = await open(TOKENS.aAdmin);
  try {
    const updated = () => page.locator('[data-testid="mon-updated"]').innerText();
    const first = await updated();
    assert.match(first, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/);
    assert.equal(await page.locator('[data-testid="mon-new"]').count(), 0, "the first answer is the baseline");

    // The form being edited survives a refresh.
    const field = page.locator('[data-block="schedule"] input[name="interval"]');
    await field.fill("45");

    // Outage: the last successful time stays and the data is marked as old.
    await page.route("**/api/monitoring/overview", (route) => route.abort());
    await sleep(1100);
    await refreshButton(page).click();
    await page.locator('[data-testid="mon-stale"]').waitFor();
    assert.equal(await updated(), first);
    assert.equal(await sourceState(page, "events"), "offline");
    assert.equal(await rows(page).count(), 8, "the last good rows stay on screen");
    assert.match(await kpi(page, "severe"), /9/);
    assert.ok(await page.locator('[data-kpi="severe"]').getByText("Outdated").isVisible());

    // Recovery, with one new signal and one new alert that arrived meanwhile.
    await page.unroute("**/api/monitoring/overview");
    const a = mock.org("a");
    a.events.unshift(mock.event(200, "critical", "Fresh signal", 0));
    a.alerts.unshift({ id: "aaaaaaaa-0000-4000-8000-000000000077", asset_id: IDS.aCore, device_name: "Core switch", opened_at: mock.ago(0), acknowledged_at: null, resolved_at: null });
    await refreshButton(page).click();
    await page.locator('[data-testid="mon-stale"]').waitFor({ state: "detached" });
    assert.notEqual(await updated(), first);
    assert.match(await page.locator('[data-testid="mon-new"]').innerText(), /2 new signals/);
    assert.equal((await keys(page))[0], "siem:200");

    const menu = page.locator('[data-testid="notifications"]');
    assert.equal(await menu.locator(".badge").innerText(), "3");
    await menu.locator("button").click();
    assert.equal(await menu.locator('a[data-notification-id="aaaaaaaa-0000-4000-8000-000000000077"] strong').innerText(), "Core switch");
    await menu.locator("button").click();
    a.alerts[0].resolved_at = mock.ago(0);
    // The same ids again are not counted again.
    await refreshButton(page).click();
    await until(async () => !(await refreshButton(page).isDisabled()), "refresh did not finish");
    assert.match(await page.locator('[data-testid="mon-new"]').innerText(), /2 new signals/);
    assert.equal(await menu.locator(".badge").innerText(), "2");
    await page.locator('[data-testid="mon-new"]').click();
    assert.equal(await page.locator('[data-testid="mon-new"]').count(), 0);
    assert.equal(await page.locator('[data-tab="latest"]').getAttribute("aria-pressed"), "true");
    assert.equal(await field.inputValue(), "45", "the edited form was reset by a refresh");
    assert.deepEqual(problems, []);
  } finally { await context.close(); }

  // An open panel survives automatic refreshes.
  mock.reset();
  const timed = await open(TOKENS.aAdmin, { clock: true });
  try {
    await interval(timed.page).selectOption("30");
    await rows(timed.page).first().click();
    await dialog(timed.page).getByRole("heading", { name: "SQL injection attempt" }).waitFor();
    const before = mock.count("/siem/summary");
    await timed.page.clock.fastForward(30_000);
    await until(async () => mock.count("/siem/summary") === before + 1, "no automatic refresh");
    await sleep(500);
    assert.ok(await dialog(timed.page).getByRole("heading", { name: "SQL injection attempt" }).isVisible());
  } finally { await timed.context.close(); }
});

test("S04/S05 an open alert that changes state or leaves the loaded list", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page, problems } = await open(TOKENS.aAdmin, { clock: true });
  try {
    const panel = dialog(page);
    const auditRows = () => page.locator('[data-testid="mon-audit"] li').count();
    const tick = async () => {
      const before = mock.count("/siem/summary");
      await page.clock.fastForward(30_000);
      await until(async () => mock.count("/siem/summary") === before + 1, "no automatic refresh");
    };
    await interval(page).selectOption("30");
    await alertLink(page, IDS.aOpen).click();
    await page.locator('[data-testid="mon-audit"] li').first().waitFor();
    assert.equal(await auditRows(), 1);
    assert.equal(await panel.locator('[data-status]').first().getAttribute("data-status"), "open");
    assert.equal(await panel.getByRole("button", { name: "Acknowledge", exact: true }).count(), 1);
    assert.equal(await panel.getAttribute("data-detached"), "false");

    // Somebody else acknowledges the alert. The next refresh shows the new state, and the audit trail of the
    // open panel is loaded again (it would otherwise still show one event).
    const a = mock.org("a");
    const alert = a.alerts.find((row) => row.id === IDS.aOpen);
    alert.acknowledged_at = mock.ago(0);
    a.audits[IDS.aOpen].push({ kind: "acknowledged", occurred_at: alert.acknowledged_at, actor_id: "mock-actor" });
    const audits = mock.count(`/monitoring/alerts/${IDS.aOpen}/events`);
    await tick();
    await until(async () => (await auditRows()) === 2, "the audit trail of the open panel was not refreshed");
    assert.equal(mock.count(`/monitoring/alerts/${IDS.aOpen}/events`), audits + 1, "the audit is reloaded once, when the state changes");
    assert.equal(await panel.locator('[data-status]').first().getAttribute("data-status"), "acknowledged");
    assert.equal(await panel.getByRole("button", { name: "Acknowledge", exact: true }).count(), 0);

    // Nothing changed: the audit is not asked for again.
    await tick();
    await sleep(400);
    assert.equal(mock.count(`/monitoring/alerts/${IDS.aOpen}/events`), audits + 1, "an unchanged alert reloads its audit");

    // The panel keeps the last device details and applies the confirmed closure without restoring write actions.
    a.audits[IDS.aOpen].push({ kind: "recovered", occurred_at: mock.ago(0), actor_id: null });
    a.alerts = a.alerts.filter((row) => row.id !== IDS.aOpen);
    await tick();
    await page.locator('[data-testid="mon-detached"]').waitFor();
    await until(async () => (await auditRows()) === 3, "the audit trail was not refreshed when the alert left the list");
    assert.equal(await panel.getAttribute("data-detached"), "true");
    assert.equal(await panel.locator('a[href*="/incidents?"]').count(), 0);
    assert.equal(await panel.locator('[data-status]').first().getAttribute("data-status"), "resolved", "the audit confirmed closure after removal");
    assert.equal(await panel.getByRole("button", { name: "Acknowledge", exact: true }).count(), 0, "a write action on an unconfirmed copy");
    assert.ok((await panel.innerText()).includes("Recovered"), "the refreshed audit shows the recovery");
    assert.equal(await page.locator(`[data-block="alerts"] li[data-alert="${IDS.aOpen}"]`).count(), 0);
    const scrollBeforeEscape = await page.evaluate(() => window.scrollY);
    assert.ok(scrollBeforeEscape > 0);
    await page.keyboard.press("Escape");
    await until(() => page.evaluate(() => !!document.activeElement?.matches('[data-tab][aria-pressed="true"]')), "lost focus after removal");
    assert.equal(await page.evaluate(() => window.scrollY), scrollBeforeEscape);
    assert.deepEqual(problems, []);
  } finally { await context.close(); }

  // Closed and gone in one step, while the panel still showed it as open: the copy on screen is unconfirmed,
  // so "Acknowledge" must not be offered for it.
  mock.reset();
  const gone = await open(TOKENS.aAdmin, { clock: true });
  try {
    await interval(gone.page).selectOption("30");
    await alertLink(gone.page, IDS.aOpen).click();
    await gone.page.locator('[data-testid="mon-audit"] li').first().waitFor();
    assert.equal(await dialog(gone.page).getByRole("button", { name: "Acknowledge", exact: true }).count(), 1);
    const a = mock.org("a");
    a.audits[IDS.aOpen].push({ kind: "recovered", occurred_at: mock.ago(0), actor_id: null });
    a.alerts = a.alerts.filter((row) => row.id !== IDS.aOpen);
    const writes = mock.hits.filter((hit) => hit.method !== "GET").length;
    await gone.page.clock.fastForward(30_000);
    await gone.page.locator('[data-testid="mon-detached"]').waitFor();
    assert.equal(await dialog(gone.page).getByRole("button", { name: "Acknowledge", exact: true }).count(), 0);
    await until(async () => (await gone.page.locator('[data-testid="mon-audit"] li').count()) === 2, "the audit trail was not refreshed");
    assert.equal(await dialog(gone.page).locator("[data-status]").first().getAttribute("data-status"), "resolved");
    assert.match(await dialog(gone.page).locator("dt").filter({ hasText: "Recovered" }).locator("..").locator("dd").innerText(), UTC_TEXT);
    assert.equal(mock.hits.filter((hit) => hit.method !== "GET").length, writes, "nothing was written");
    assert.deepEqual(gone.problems, []);
  } finally { await gone.context.close(); }
});

test("S06 chart and table agree; filters, search and reset; indicators do not move", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin, { height: 1400 });
  try {
    const chart = page.locator('[data-block="activity"]');
    assert.equal(await chart.locator(".hourly-col").count(), 25, "25 hourly columns for the rolling 24 hours");
    const legend = await chart.locator(".hourly-legend").innerText();
    assert.match(legend, /High-risk signals\s*9/);
    assert.match(legend, /Other security signals\s*3/);
    assert.match(legend, /System problems\s*3/);
    const inLegend = (name) => Number(new RegExp(`${name}\\s*(\\d+)`).exec(legend)?.[1] ?? NaN);

    // What every hour must show, worked out here from the very events and problem stamps the mock serves
    // (the mock derives its `/siem/summary` from the same rows). Sums alone would not notice a wrong hour.
    const HOUR = 3_600_000;
    const expected = new Map();
    const bucket = (stamp) => {
      const at = new Date(Math.floor(Date.parse(stamp) / HOUR) * HOUR).toISOString();
      if (!expected.has(at)) expected.set(at, { severe: 0, other: 0, problems: 0 });
      return expected.get(at);
    };
    const fixture = mock.org("a");
    for (const row of fixture.events) bucket(row.occurred_at)[row.severity === "critical" || row.severity === "high" ? "severe" : "other"] += 1;
    for (const stamp of fixture.problems) bucket(stamp).problems += 1;
    assert.ok(expected.size >= 4, "the fixture spreads its activity over several separate hours");
    const stampOf = (iso) => `${iso.slice(0, 10)} ${iso.slice(11, 13)}:00`;

    // The 25 columns are 25 consecutive clock hours ending in the current one, and each of them, the quiet
    // ones included, shows exactly the figures of its own hour.
    const columns = await chart.locator(".hourly-col").evaluateAll((list) => list.map((item) => ({ hour: item.dataset.hour, label: item.getAttribute("aria-label") })));
    for (let i = 1; i < columns.length; i += 1) assert.equal(Date.parse(columns[i].hour) - Date.parse(columns[i - 1].hour), HOUR, `column ${i} is not the next hour`);
    assert.ok(Math.abs(Math.floor(Date.now() / HOUR) * HOUR - Date.parse(columns[24].hour)) <= HOUR, "the last column is the current hour");
    for (const at of expected.keys()) assert.ok(columns.some((column) => column.hour === at), `the hour ${at} of the fixture has no column`);
    for (const column of columns) {
      const want = expected.get(column.hour) ?? { severe: 0, other: 0, problems: 0 };
      assert.equal(column.label, `${stampOf(column.hour)} UTC: High-risk signals ${want.severe}, Other security signals ${want.other}, System problems ${want.problems}`);
    }
    // The first and the last column are the same clock hour of two different days: the date tells them apart.
    assert.equal(columns[0].hour.slice(11, 13), columns[24].hour.slice(11, 13));
    assert.notEqual(columns[0].label.split(" UTC")[0], columns[24].label.split(" UTC")[0], "the first and the last column look the same");
    const range = await chart.locator('[data-testid="hourly-range"]').innerText();
    assert.ok(range.includes(stampOf(columns[0].hour)) && range.includes(stampOf(columns[24].hour)), "the axis names the first and the last hour with their dates");

    // The table lists the hours with activity, oldest first, each with its date and the same figures.
    await chart.locator("summary").click();
    const table = await chart.locator("tbody tr").evaluateAll((list) => list.map((row) => ({ hour: row.dataset.hour, cells: [...row.querySelectorAll("td")].map((cell) => cell.textContent) })));
    const active = [...expected.entries()].sort(([x], [y]) => (x < y ? -1 : 1));
    assert.deepEqual(table.map((row) => row.hour), active.map(([at]) => at), "only hours with activity are listed, in order");
    for (const [index, [at, want]] of active.entries()) {
      assert.deepEqual(table[index].cells, [stampOf(at), String(want.severe), String(want.other), String(want.problems), String(want.severe + want.other + want.problems)], `table row of ${at}`);
    }
    assert.match(table[0].cells[0], /^\d{4}-\d{2}-\d{2} \d{2}:00$/);
    assert.equal(new Set(table.map((row) => row.cells[0])).size, table.length, "two table rows carry the same time");
    const cells = table.map((row) => row.cells.slice(1).map(Number));
    const sum = (index) => cells.reduce((total, row) => total + row[index], 0);
    assert.deepEqual([sum(0), sum(1), sum(2), sum(3)], [9, 3, 3, 15], "the table adds up to the chart legend");
    // Chart, table and indicators describe the same 24 hours, so their sums are equal to one another.
    const severeKpi = firstNumber(await kpi(page, "severe"));
    const signalsKpi = firstNumber(await kpi(page, "signals"));
    assert.equal(inLegend("High-risk signals"), sum(0), "legend and table: high-risk");
    assert.equal(inLegend("Other security signals"), sum(1), "legend and table: other");
    assert.equal(inLegend("System problems"), sum(2), "legend and table: problems");
    assert.equal(sum(0), severeKpi, "chart high-risk total and the critical + high indicator");
    assert.equal(sum(0) + sum(1), signalsKpi, "chart security total and the signals indicator");
    assert.deepEqual([severeKpi, signalsKpi], [9, 12]);

    await page.locator('[data-tab="latest"]').click();
    const search = page.locator('[data-block="signals"] input[type="search"]');
    const pressed = (id) => page.locator(`[data-filter="${id}"]`).getAttribute("aria-pressed");
    assert.equal(await pressed("all"), "true");
    assert.equal((await allKeys(page)).length, 15);
    await page.locator('[data-filter="security"]').click();
    const security = await allKeys(page);
    assert.ok(security.every((key) => key.startsWith("siem:")));
    assert.equal(security.length, 12);
    await page.locator('[data-filter="device"]').click();
    assert.deepEqual((await keys(page)).sort(), [IDS.aOpen, IDS.aAcked, IDS.aClosed].map((id) => `alert:${id}`).sort());
    await search.fill("build");
    assert.deepEqual(await keys(page), [`alert:${IDS.aOpen}`]);
    await page.locator('[data-filter="high"]').click();
    assert.equal(await rows(page).count(), 0);
    assert.match(await page.locator('[data-testid="mon-feed-empty"]').innerText(), /Nothing matches the filter/);
    await search.fill("edge-fw-1");
    assert.equal((await keys(page)).length, 8);
    assert.match(await kpi(page, "severe"), /9/, "filters never change the indicators");
    assert.match(await kpi(page, "signals"), /12/);
    await page.locator('[data-block="signals"]').getByRole("button", { name: "Clear" }).click();
    assert.equal(await search.inputValue(), "");
    assert.equal(await pressed("all"), "true");
    assert.equal((await keys(page)).length, 15);
  } finally { await context.close(); }
});

test("S07 roles, organizations and untrusted text", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();

  // Anonymous: the feeds answer 401 and the page leads to the existing sign-in.
  assert.equal((await fetch(web + "/api/monitoring/overview")).status, 401);
  assert.equal((await fetch(`${web}/api/monitoring/alerts/${IDS.aOpen}/events`)).status, 401);
  assert.equal((await fetch(`${web}/api/monitoring/alerts/not-a-uuid/events`)).status, 404);
  const anonymous = await open(null, { wait: false });
  try { await anonymous.page.waitForURL(/\/en\/sign-in/); } finally { await anonymous.context.close(); }
  const expired = await open("mock-token-expired", { wait: false });
  try { await expired.page.waitForURL(/\/en\/sign-in/); } finally { await expired.context.close(); }

  // Organization A never receives organization B's data: not in the page, not in the feed, not in a panel.
  const admin = await open(TOKENS.aAdmin);
  try {
    await admin.page.locator('[data-tab="latest"]').click();
    const html = await admin.page.content();
    const feed = await admin.context.request.get(web + "/api/monitoring/overview");
    assert.equal(feed.status(), 200);
    const body = await feed.text();
    for (const marker of B_MARKERS) {
      assert.ok(!html.includes(marker), `page contains ${marker}`);
      assert.ok(!body.includes(marker), `feed contains ${marker}`);
    }
    assert.ok(!html.includes("MOCK-RAW-LOG-LINE") && !body.includes("MOCK-RAW-LOG-LINE"), "raw log lines are not carried to the browser");
    assert.ok(!body.includes("mock-actor"), "audit actors are not carried to the browser");
    assert.equal((await admin.context.request.get(`${web}/api/monitoring/alerts/${IDS.bOpen}/events`)).status(), 404);
    assert.equal((await admin.context.request.get(`${web}/api/monitoring/alerts/${IDS.aOpen}/events`)).status(), 200);

    // Hostile HTML in a signal name is plain text.
    await admin.page.locator('button[data-key="siem:111"]').click();
    await dialog(admin.page).getByRole("heading", { name: HTML_NAME }).waitFor();
    assert.equal(await admin.page.locator('img[src="x"]').count(), 0);
    assert.equal(await admin.page.evaluate(() => window.__monitoringXss), undefined);
    await admin.page.keyboard.press("Escape");

    // The administrator can act, and only the explicit action writes.
    assert.equal(mock.hits.filter((hit) => hit.method !== "GET").length, 0);
    assert.ok(await admin.page.getByRole("button", { name: "Save schedule" }).isVisible());
    await admin.page.locator(`[data-block="alerts"] li[data-alert="${IDS.aOpen}"]`).getByRole("button", { name: "Acknowledge" }).click();
    await admin.page.waitForURL(/result=acknowledged/);
    await ready(admin.page);
    await until(async () => (await admin.page.locator('[data-testid="mon-audit"] li').count()) === 2, "the audit trail does not show the acknowledgement");
    assert.equal(mock.count(`/monitoring/alerts/${IDS.aOpen}/acknowledge`, "POST"), 1);
  } finally { await admin.context.close(); }

  // B sees its own data, so the absence above is isolation and not an empty fixture.
  const b = await open(TOKENS.bAdmin);
  try { assert.ok((await b.page.content()).includes(B_MARKERS[1])); } finally { await b.context.close(); }

  // A viewer only looks, in every mode. The mock, like the API, refuses a viewer's write with 403.
  mock.reset();
  for (const mode of ["easy", "professional", "expert"]) {
    const viewer = await open(TOKENS.aViewer, { mode });
    try {
      await viewer.page.getByRole("heading", { name: "Check schedule" }).waitFor();
      for (const name of ["Save schedule", "Acknowledge", "Save collector settings"]) assert.equal(await viewer.page.getByRole("button", { name }).count(), 0, `${mode}: ${name}`);
      assert.equal(await viewer.page.getByRole("link", { name: "Open incident" }).count(), 0);
      await viewer.page.locator(`[data-block="alerts"] li[data-alert="${IDS.aOpen}"]`).getByRole("link", { name: "Audit events" }).click();
      await viewer.page.locator('[data-testid="mon-audit"] li').first().waitFor();
      assert.equal(await dialog(viewer.page).getByRole("button", { name: "Acknowledge" }).count(), 0);
      assert.equal(await dialog(viewer.page).getByRole("link", { name: "Open incident" }).count(), 0);
    } finally { await viewer.context.close(); }
  }
  assert.equal(mock.hits.filter((hit) => hit.method !== "GET").length, 0, "a viewer session wrote something");
  const refused = await fetch(`${mock.url}/monitoring/alerts/${IDS.aOpen}/acknowledge`, { method: "POST", headers: { Authorization: `Bearer ${TOKENS.aViewer}` } });
  assert.equal(refused.status, 403);
});

test("S07 one open page: the admin of A becomes a viewer of B", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page, problems } = await open(TOKENS.aAdmin, { clock: true });
  try {
    const center = page.locator('[data-testid="mon-center"]');
    const writeControls = async (scope) => {
      const found = [];
      // Exact names: a feed row of an acknowledged alert is a button whose name contains "Acknowledged".
      for (const name of ["Save schedule", "Acknowledge", "Save collector settings"]) if (await scope.getByRole("button", { name, exact: true }).count()) found.push(name);
      if (await scope.getByRole("link", { name: "Open incident", exact: true }).count()) found.push("Open incident");
      if (await scope.locator('input[name="interval"], input[name="enabled"], select[name^="target:"]').count()) found.push("form fields");
      return found;
    };

    // A's administrator: write controls are there, a form is being edited, an alert panel with its audit is open.
    assert.deepEqual(await writeControls(center), ["Save schedule", "Acknowledge", "Save collector settings", "Open incident", "form fields"]);
    await interval(page).selectOption("30");
    await page.locator('[data-block="schedule"] input[name="interval"]').fill("45");
    // A searches for one of its devices and narrows the feed; the shell's menu lists A's open alerts.
    await page.locator('[data-tab="latest"]').click();
    await page.locator('[data-filter="device"]').click();
    await searchBox(page).fill("Build VM");
    assert.deepEqual(await keys(page), [`alert:${IDS.aOpen}`]);
    const menuOfA = await notifications(page);
    assert.ok(menuOfA.links.some((href) => href.includes(IDS.aOpen)) && menuOfA.text.includes("Build VM"), "A's notification menu lists A's open alerts");
    await alertLink(page, IDS.aAcked).click();
    await page.locator('[data-testid="mon-audit"] li').nth(1).waitFor();
    await until(async () => page.url().includes("ref=") && !page.url().includes(IDS.aAcked), "the address does not name the open alert");

    // The same browser signs in to organization B as a viewer (for example in another tab). The re-render of
    // the page is held back, so what follows is what the open page does on its own.
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    await page.route("**/en/monitoring**", async (route) => {
      if (route.request().headers().rsc) await gate;
      await route.continue();
    });
    await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    const writes = mock.hits.filter((hit) => hit.method !== "GET").length;
    await page.clock.fastForward(30_000);

    await until(async () => (await page.locator('[data-block="collector"]').getAttribute("data-current")) === "false", "the page did not notice the new session");
    await dialog(page).waitFor({ state: "hidden" });
    assert.equal(await page.locator('[data-testid="mon-audit"]').count(), 0, "A's audit trail is still in the page");
    assert.ok(!/[?&](alert|ref)=/.test(page.url()), "the address still names A's alert");
    assert.equal(await page.locator(".account-btn, [aria-label*='mock-a-admin']").count(), 0);
    assert.ok(!(await page.locator(".topbar").innerText()).includes("mock-a-admin"));
    const held = await center.innerText();
    for (const marker of A_MARKERS) assert.ok(!held.includes(marker), `A's "${marker}" is still shown to B's viewer`);
    assert.ok(!held.includes(B_MARKERS[0]), "no second load while the new render is held");
    assert.ok(await refreshButton(page).isDisabled());
    await refreshButton(page).evaluate((button) => button.click());
    await page.clock.fastForward(30_000);
    assert.equal(mock.hits.filter((hit) => hit.token === TOKENS.bViewer && hit.path === "/monitoring").length, 0);
    assert.deepEqual(await writeControls(center), [], "write controls of A's administrator are still there");
    assert.equal(await page.locator(`[data-alert="${IDS.aAcked}"], [data-alert="${IDS.aOpen}"], button[data-key="siem:112"]`).count(), 0);
    assert.equal(await page.locator('[data-testid="mon-new"]').count(), 0, "B's rows are a new baseline, not \"new signals\"");
    // "Outdated check" is a device category even on a fresh page. Check the
    // actual stale-data flags and the exact badge, including collapsed panels.
    assert.equal(await center.locator('[data-outdated="true"], [data-stale="true"]').count(), 0);
    assert.equal(await center.getByText("Outdated", { exact: true }).count(), 0, "nothing of A is kept as outdated data");
    assert.equal(await page.locator('[data-testid="mon-stale"]').count(), 0);
    // What A typed into the search box and the filter A chose are not B's to see. `innerText` does not cover
    // the value of an input, so the value itself is read.
    assert.equal(await searchBox(page).inputValue(), "", "A's search text is shown to B");
    assert.equal(await page.locator('[data-filter="all"]').getAttribute("aria-pressed"), "true", "A's filter is still applied");

    // The shell still holds what the server rendered for A (its re-render is held back), and shows none of it.
    const menuHeld = await notifications(page);
    assert.deepEqual(menuHeld.links, [], "A's alerts can still be opened from the notification menu");
    for (const marker of A_MARKERS) assert.ok(!menuHeld.text.includes(marker), `the notification menu still shows A's "${marker}"`);
    assert.equal(menuHeld.revoked, "true");
    assert.equal(menuHeld.label, "Notifications", "the bell still counts A's alerts");

    // The page is rendered again for the new session: B's read-only blocks, and still nothing of A anywhere.
    release();
    await until(async () => (await page.locator('[data-block="collector"]').getAttribute("data-current")) === "true", "the page was not rendered again for the new session");
    await ready(page);
    const settled = await page.locator("body").innerText();
    for (const marker of A_MARKERS) assert.ok(!settled.includes(marker), `A's "${marker}" survived the re-render`);
    assert.ok(settled.includes(B_MARKERS[0]));
    for (const path of ["/monitoring", "/monitoring/alerts", "/live/system", "/siem/summary", "/siem/events", "/collector"]) {
      assert.equal(mock.hits.filter((hit) => hit.path === path && hit.token === TOKENS.bViewer).length, 1, path);
    }
    assert.equal(await page.locator('[data-tab="important"]').getAttribute("aria-pressed"), "true", "A's tab is still chosen");
    assert.equal(await page.locator('[data-block="overview"]').getAttribute("data-level"), "critical", "the verdict is B's (its device is down)");
    assert.match(await kpi(page, "devices-up"), /0[\s\S]*of 1/);
    assert.match(await kpi(page, "signals"), /1/);

    assert.equal(await searchBox(page).inputValue(), "");
    const menuOfB = await notifications(page);
    assert.ok(menuOfB.links.length === 1 && menuOfB.links[0].includes(IDS.bOpen), "B's menu lists B's own alert and nothing else");
    assert.deepEqual(await writeControls(page), [], "a viewer got a write control");
    assert.equal(await dialog(page).isVisible(), false);
    assert.equal(mock.hits.filter((hit) => hit.method !== "GET").length, writes, "the switch wrote something");
    assert.equal(mock.hits.filter((hit) => hit.token === TOKENS.bViewer && hit.path.includes(IDS.aAcked)).length, 0, "A's alert was asked for with B's session");
    assert.deepEqual(problems, []);
  } finally { await context.close(); }

  // An audit answer that arrives for another session than the page shows is not displayed.
  mock.reset();
  const late = await open(TOKENS.aAdmin);
  try {
    await late.context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    await alertLink(late.page, IDS.aOpen).click();
    await until(async () => (await late.page.locator("body").innerText()).includes(B_MARKERS[0]), "the page did not move to the new session");
    await until(async () => (await late.page.locator('[data-block="collector"]').getAttribute("data-current")) === "true", "the page was not rendered again");
    assert.equal(await dialog(late.page).isVisible(), false);
    assert.equal(await late.page.locator('[data-testid="mon-audit"]').count(), 0);
    assert.ok(!mock.hits.some((hit) => hit.token === TOKENS.bViewer && hit.path.includes(IDS.aOpen)));
    const text = await late.page.locator("body").innerText();
    for (const marker of A_MARKERS) assert.ok(!text.includes(marker), `A's "${marker}" is still shown`);
    assert.equal(await late.page.getByRole("button", { name: "Acknowledge", exact: true }).count(), 0);
  } finally { await late.context.close(); }
});

test("S07 a late answer of session A and an audit answer of session B at the same time", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page, problems } = await open(TOKENS.aAdmin);
  try {
    const center = page.locator('[data-testid="mon-center"]');
    const SLOW = 5000;
    assert.ok((await writeControlsIn(center)).length > 0, "A's administrator starts with write controls");
    await searchBox(page).fill("Build VM");
    const release = await gateRerender(page);

    // A's own refresh is slow: only requests made with A's token are delayed, so this round is still running
    // when the session changes.
    const systemOfA = () => mock.hits.filter((hit) => hit.token === TOKENS.aAdmin && hit.path === "/live/system").length;
    const before = systemOfA();
    mock.behaviour.set("/live/system", { delayMs: SLOW, token: TOKENS.aAdmin });
    await refreshButton(page).click();
    await until(async () => systemOfA() === before + 1, "A's refresh did not start");
    const started = Date.now();

    // The browser becomes B's viewer, and an audit request (asked with B's session) is what tells the page.
    await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    const writes = mock.hits.filter((hit) => hit.method !== "GET").length;
    await alertLink(page, IDS.aOpen).click();

    // At once, while A's request is still on its way: nothing of A is shown, nothing can be written, the panel
    // is closed, A's search text is gone and the notification menu is empty. The old request does not hold
    // the new session back: B's own data arrives long before A's slow round could have answered.
    await until(async () => await page.locator('[data-testid="mon-switching"]').isVisible(), "A was not cleared before the new render", SLOW - 1500);
    const during = await center.innerText();
    for (const marker of A_MARKERS) assert.ok(!during.includes(marker), `A's "${marker}" is shown to B while A's request is still running`);
    assert.deepEqual(await writeControlsIn(center), [], "A's write controls are still there");
    assert.equal(await dialog(page).isVisible(), false);
    assert.equal(await page.locator('[data-testid="mon-audit"]').count(), 0);
    assert.ok(!/[?&](alert|ref)=/.test(page.url()));
    assert.equal(await searchBox(page).inputValue(), "", "A's search text is shown to B");
    assert.equal(await page.locator('[data-block="collector"]').getAttribute("data-current"), "false");
    const menu = await notifications(page);
    assert.deepEqual(menu.links, []);
    for (const marker of A_MARKERS) assert.ok(!menu.text.includes(marker), `the notification menu still shows A's "${marker}"`);

    assert.ok(await refreshButton(page).isDisabled());
    // One render fetches B's shell and data together. A's delayed request must not affect it.
    release();
    await until(async () => (await center.innerText()).includes(B_MARKERS[0]), "B did not load", SLOW - 500);
    assert.ok(Date.now() - started < SLOW, "B waited for A's slow request");
    for (const path of ["/monitoring", "/monitoring/alerts", "/live/system", "/siem/summary", "/siem/events", "/collector"]) {
      assert.equal(mock.hits.filter((hit) => hit.path === path && hit.token === TOKENS.bViewer).length, 1, path);
    }
    await sleep(Math.max(0, SLOW + 1500 - (Date.now() - started)));
    const after = await center.innerText();
    for (const marker of A_MARKERS) assert.ok(!after.includes(marker), `A's late answer put "${marker}" back on the page`);
    assert.ok(after.includes(B_MARKERS[0]), "B's data was replaced by A's late answer");
    assert.deepEqual(await writeControlsIn(center), [], "A's late answer brought write controls back");
    assert.equal(await page.locator(`[data-alert="${IDS.aOpen}"], button[data-key="siem:112"]`).count(), 0);
    assert.equal(await center.locator('[data-outdated="true"], [data-stale="true"]').count(), 0, "A's data is kept as outdated data");
    assert.equal(await page.locator('[data-testid="mon-stale"]').count(), 0);
    await until(async () => !(await refreshButton(page).isDisabled()), "the refresh control stayed busy after the cancelled request");

    await until(async () => (await page.locator('[data-block="collector"]').getAttribute("data-current")) === "true", "the page was not rendered again for the new session");
    await ready(page);
    const settled = await page.locator("body").innerText();
    for (const marker of A_MARKERS) assert.ok(!settled.includes(marker), `A's "${marker}" survived the re-render`);
    assert.deepEqual(await writeControlsIn(page), [], "a viewer got a write control");
    assert.equal(mock.hits.filter((hit) => hit.method !== "GET").length, writes, "the switch wrote something");
    assert.deepEqual(problems, []);
  } finally { await context.close(); }
});

test("S07 a 403 removes the refused data, the open panel and the write controls", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page, problems } = await open(TOKENS.aAdmin, { clock: true });
  try {
    await interval(page).selectOption("30");
    await alertLink(page, IDS.aOpen).click();
    await page.locator('[data-testid="mon-audit"] li').first().waitFor();

    // The alert list is refused from now on. Its rows, its figures and the panel opened from it must go; they
    // are not kept as "outdated" data. The sources that still answer stay.
    mock.behaviour.set("/monitoring/alerts", { status: 403 });
    await page.clock.fastForward(30_000);
    await until(async () => (await sourceState(page, "alerts")) === "forbidden", "the refusal did not arrive");
    await dialog(page).waitFor({ state: "hidden" });
    assert.ok(!/[?&](alert|ref)=/.test(page.url()));
    assert.equal(await page.locator('[data-testid="mon-audit"]').count(), 0);
    assert.equal(await page.locator('[data-block="alerts"] li[data-alert]').count(), 0, "refused alerts are still listed");
    // The same goes for the shell: its notification menu was rendered while the alerts were readable. After
    // the refusal it offers none of them, neither names nor links, and the bell counts nothing.
    const refusedMenu = await notifications(page);
    assert.deepEqual(refusedMenu.links, [], "refused alerts can still be opened from the notification menu");
    for (const name of ["Build VM", "Core switch"]) assert.ok(!refusedMenu.text.includes(name), `the notification menu still shows "${name}"`);
    assert.equal(refusedMenu.label, "Notifications", "the bell still counts refused alerts");
    assert.equal(await bell(page).getAttribute("data-revoked"), "true");
    const renderedMenu = await notifications(page);
    assert.deepEqual(renderedMenu.links, []);
    assert.equal(renderedMenu.unavailable, 1, "the menu does not say that alerts are unavailable");
    assert.ok(!renderedMenu.text.includes("Build VM"));
    assert.equal(await page.locator('[data-testid="mon-denied"]').count(), 1, "the refusal has its own notice");
    assert.equal(await page.locator('[data-testid="mon-stale"]').count(), 0, "a refusal is announced as outdated data");
    assert.match(await kpi(page, "open-alerts"), /No data available/);
    assert.equal(await page.locator('[data-kpi="open-alerts"]').getByText("Outdated").count(), 0, "refused data is shown as outdated");
    await page.locator('[data-tab="latest"]').click();
    assert.equal(await page.locator('button[data-key^="alert:"]').count(), 0, "refused alerts are still in the feed");
    assert.ok(await page.locator('button[data-key="siem:112"]').isVisible(), "SIEM signals keep working");
    assert.match(await kpi(page, "severe"), /9/);
    assert.ok(await page.locator('[data-block="alerts"] [data-state="forbidden"]').isVisible(), "the refusal is said in words");
    assert.equal(await page.getByRole("button", { name: "Acknowledge", exact: true }).count(), 0);
    assert.ok(await page.getByRole("button", { name: "Save schedule" }).isVisible(), "the overview still answers, so its form stays");

    // The overview (which carries the role) is refused as well: no role is confirmed, so no write control of
    // the monitoring centre remains, even though the alert list is readable again.
    mock.behaviour.delete("/monitoring/alerts");
    mock.behaviour.set("/monitoring", { status: 403 });
    await page.clock.fastForward(30_000);
    await until(async () => (await page.getByRole("button", { name: "Save schedule" }).count()) === 0, "the schedule form survived a refused overview");
    await ready(page);
    await until(async () => (await page.locator(`[data-block="alerts"] li[data-alert="${IDS.aOpen}"]`).count()) === 1, "the alert list did not come back");
    assert.equal(await page.getByRole("button", { name: "Acknowledge", exact: true }).count(), 0, "acknowledge is offered without a confirmed role");
    assert.equal(await page.getByRole("link", { name: "Open incident" }).count(), 0);
    assert.equal(await page.locator('[data-block="schedule"] input').count(), 0);
    assert.equal(await page.locator('[data-block="synthetic-devices"] li').count(), 0, "refused overview devices are still listed");
    // The collector's own endpoint still answers "admin". That alone is not enough: with `/monitoring` refused
    // the role is not confirmed by both sources, so once the server has rendered the page again the collector
    // block is there, read-only, without its button, its fields or even a form.
    const collectorBlock = page.locator('[data-block="collector"]');
    await until(async () => (await collectorBlock.getAttribute("data-current")) === "true", "the collector block was not rendered again");
    await collectorBlock.getByRole("heading", { name: "Collector · Simulation" }).waitFor();
    assert.equal(await collectorBlock.locator("[data-editable]").getAttribute("data-editable"), "false");
    assert.equal(await page.getByRole("button", { name: "Save collector settings" }).count(), 0, "the collector form came back after the re-render");
    assert.equal(await collectorBlock.locator("form, input, select, button").count(), 0, "collector fields came back after the re-render");
    assert.deepEqual(await writeControlsIn(page.locator('[data-testid="mon-center"]')), [], "a write control without a confirmed role");
    assert.equal(mock.count("/collector", "PUT"), 0);
    // The alert list is readable again, so the notification menu is back as well.
    await until(async () => (await notifications(page)).links.some((href) => href.includes(IDS.aOpen)), "the notification menu did not come back with the alerts");
    assert.deepEqual(problems, []);
  } finally { await context.close(); }
});

const contrast = (targets) => {
    const parse = (value) => {
      const match = /rgba?\(([^)]+)\)/.exec(value);
      if (!match) {
        const srgb = /^color\(srgb ([^)]+)\)$/.exec(value);
        if (!srgb) return null;
        const [r, g, b, a = 1] = srgb[1].split(/[\s/]+/).map(Number);
        return { r: r * 255, g: g * 255, b: b * 255, a };
      }
      const parts = match[1].split(/[\s,/]+/).filter(Boolean).map(Number);
      return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
    };
    const luminance = ({ r, g, b }) => [r, g, b].map((v) => v / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
      .reduce((total, v, i) => total + v * [0.2126, 0.7152, 0.0722][i], 0);
    const background = (element) => {
      const layers = [];
      for (let node = element; node; node = node.parentElement) {
        const color = parse(getComputedStyle(node).backgroundColor);
        if (color) layers.push(color);
        if (color?.a === 1) break;
      }
      return layers.reverse().reduce((base, next) => {
        for (const channel of ["r", "g", "b"]) base[channel] = next.a * next[channel] + (1 - next.a) * base[channel];
        return base;
      }, { r: 255, g: 255, b: 255 });
    };
    const selectors = targets ?? ['[data-testid="mon-center"] .device-status', '[data-testid="mon-level"]', '[data-testid="mon-summary"] li', "[data-kpi] dt", "[data-kpi] dd > span:first-child", '[data-testid="mon-feed"] strong', '[data-testid="mon-center"] .chip.sev', '[data-testid="mon-updated"]', '[data-testid="mon-feed-scope"]'];
    const failures = [];
    for (const selector of selectors) {
      for (const element of document.querySelectorAll(selector)) {
        const text = parse(getComputedStyle(element).color);
        if (!text) continue;
        const a = luminance(text), b = luminance(background(element));
        const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
        if (ratio < 4.5) failures.push(`${selector} ${ratio.toFixed(2)}`);
      }
    }
    return failures;
  };

test("S08 nine themes, three languages, three modes, five widths, keyboard and 200% zoom", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const backgrounds = new Set();
  let index = 0;
  for (const theme of THEMES) {
    for (const locale of ["uz", "ru", "en"]) {
      const mode = ["easy", "professional", "expert"][index % 3];
      index += 1;
      const { context, page, problems } = await open(TOKENS.aAdmin, { theme, locale, mode });
      try {
        const label = `${theme} ${locale} ${mode}`;
        assert.equal(await page.locator("html").getAttribute("data-theme"), theme, label);
        assert.equal(await page.locator("html").getAttribute("lang"), locale, label);
        assert.equal(await page.locator("html").getAttribute("data-mode"), mode, label);
        assert.equal(await page.getByRole("heading", { level: 1, name: TITLES[locale], exact: true }).count(), 1, label);
        backgrounds.add(await page.evaluate(() => getComputedStyle(document.body).backgroundColor));
        assert.ok(await page.locator('[data-testid="mon-feed"] .chip.sev').count() > 0, label);
        assert.deepEqual(await page.evaluate(contrast), [], `${label}: contrast below 4.5:1`);
        // Easy is the plain summary; Professional and Expert add the technical lines.
        assert.equal(await page.locator('[data-testid="mon-sources"]').count(), mode === "easy" ? 0 : 1, label);
        assert.ok(await page.locator('[data-testid="mon-summary"]').isVisible(), label);
        for (const width of [320, 390, 768, 1366, 1920]) {
          await page.setViewportSize({ width, height: 900 });
          assert.ok((await overflow(page)) <= 0, `${label} overflows at ${width}px`);
        }
        assert.deepEqual(problems, [], label);
      } finally { await context.close(); }
    }
  }
  assert.ok(backgrounds.size >= 8, "themes should produce distinct backgrounds");

  // Every mode in every language at least once (the loop above rotates modes across themes).
  for (const locale of ["uz", "ru", "en"]) {
    for (const mode of ["easy", "professional", "expert"]) {
      const { context, page } = await open(TOKENS.aAdmin, { locale, mode, width: 320, height: 900 });
      try {
        assert.ok((await overflow(page)) <= 0, `${locale} ${mode} overflows at 320px`);
        await page.locator('[data-block="overview"] button').click();
        assert.ok(await page.locator("#mon-signals").evaluate((el) =>
          document.activeElement === el && el.getBoundingClientRect().top >= 0 && el.getBoundingClientRect().bottom <= innerHeight));
        await rows(page).first().click();
        await dialog(page).waitFor();
        assert.ok((await overflow(page)) <= 0, `${locale} ${mode} panel overflows at 320px`);
      } finally { await context.close(); }
    }
  }

  // Long names wrap instead of pushing the page sideways (the fixture has a 300+ character unbroken name).
  const long = await open(TOKENS.aAdmin, { width: 320, height: 900 });
  try {
    assert.ok(await long.page.locator('button[data-key="siem:110"]').getByText(LONG_NAME.slice(0, 40)).isVisible());
    const box = await long.page.locator('button[data-key="siem:110"]').boundingBox();
    assert.ok(box && box.x >= 0 && box.x + box.width <= 320);
  } finally { await long.context.close(); }

  // Keyboard only: reach a signal with Tab, see the focus ring, open with Enter, close with Escape.
  const keyboard = await open(TOKENS.aAdmin);
  try {
    let reached = false;
    for (let i = 0; i < 120 && !reached; i += 1) {
      await keyboard.page.keyboard.press("Tab");
      reached = await keyboard.page.evaluate(() => document.activeElement?.hasAttribute("data-key") ?? false);
    }
    assert.ok(reached, "a signal row is reachable with Tab");
    const ring = await keyboard.page.evaluate(() => { const style = getComputedStyle(document.activeElement); return { style: style.outlineStyle, width: parseFloat(style.outlineWidth) }; });
    assert.ok(ring.style !== "none" && ring.width >= 2, "focus is visible");
    await keyboard.page.keyboard.press("Enter");
    await dialog(keyboard.page).waitFor();
    await keyboard.page.keyboard.press("Escape");
    await dialog(keyboard.page).waitFor({ state: "hidden" });
  } finally { await keyboard.context.close(); }

  // 200% zoom of a 1366 px window is a 683 CSS px viewport at double density.
  const zoomed = await open(TOKENS.aAdmin, { width: 683, height: 384, scale: 2 });
  try { assert.ok((await overflow(zoomed.page)) <= 0, "overflows at 200% zoom"); } finally { await zoomed.context.close(); }
});

test("S09 each source fails on its own; request counts; long delays", async (t) => {
  if (unavailable) return t.skip(unavailable);

  const sources = { overview: "/monitoring", alerts: "/monitoring/alerts", system: "/live/system", summary: "/siem/summary", events: "/siem/events" };
  const everyPath = [...Object.values(sources), "/collector"];
  const collectorNote = (page) => page.locator('[data-block="collector"] p[data-state]');

  // A normal load asks every source exactly once, in one parallel round, and loads no audit. The alert list
  // is read by the page and by the application shell, and is still one request.
  mock.reset();
  const normal = await open(TOKENS.aAdmin);
  try {
    for (const path of everyPath) assert.equal(mock.count(path), 1, `${path} was requested ${mock.count(path)} times`);
    assert.equal(mock.count("/monitoring/alerts/*"), 0, "audit is loaded only for a selected alert");
    assert.equal(await collectorNote(normal.page).count(), 0);
    for (const name of ["overview", "alerts", "system", "summary", "events"]) assert.equal(await sourceState(normal.page, name), "ok");
    assert.equal(await normal.page.locator('[data-testid="mon-stale"]').count(), 0);
  } finally { await normal.context.close(); }

  const failures = [
    [{ status: 500 }, "error"], [{ status: 403 }, "forbidden"], [{ status: 401 }, "unauthorized"],
    [{ raw: "{broken" }, "error"], [{ raw: "" }, "error"], [{ raw: "null" }, "error"], [{ raw: "[1,2" }, "error"],
    // Valid JSON of the wrong kind: an object where a list is expected and a list where an object is expected.
    [{ raw: "{}" }, "error", ["alerts", "overview", "system", "summary", "events"]], [{ raw: "[]" }, "error", ["overview", "system", "summary", "events"]],
  ];
  for (const [name, path] of Object.entries(sources)) {
    for (const [rule, expected, only] of failures) {
      if (only && !only.includes(name)) continue;
      // Every source takes its turn with a 401 as well, `/monitoring` included: the session itself is alive
      // (the account endpoint still answers), so the page stays and only that source is refused.
      mock.reset();
      mock.behaviour.set(path, rule);
      const { context, page, problems } = await open(TOKENS.aAdmin);
      try {
        const label = `${name} ${JSON.stringify(rule)}`;
        assert.ok(!page.url().includes("/sign-in"), `${label}: one failing source sent the visitor to the sign-in page`);
        for (const other of Object.keys(sources)) assert.equal(await sourceState(page, other), other === name ? expected : "ok", `${label}: ${other}`);
        for (const asked of everyPath) assert.equal(mock.count(asked), 1, `${label}: ${asked} was requested ${mock.count(asked)} times`);
        // A failure on the very first load is not "outdated data": there is no earlier answer to show. A
        // refusal and a plain failure are told apart, each with its own notice naming this one source.
        const denied = expected === "forbidden" || expected === "unauthorized";
        const notice = page.locator(`[data-testid="${denied ? "mon-denied" : "mon-failed"}"]`);
        await notice.waitFor();
        assert.equal(await page.locator('[data-testid="mon-stale"]').count(), 0, `${label}: a first-load failure is announced as outdated data`);
        assert.equal(await page.locator(`[data-testid="${denied ? "mon-failed" : "mon-denied"}"]`).count(), 0, `${label}: wrong kind of notice`);
        assert.equal(await page.locator('[data-testid="mon-center"]').locator('[data-outdated="true"], [data-stale="true"]').count(), 0, `${label}: something is marked outdated`);
        assert.notEqual(await page.locator('[data-block="overview"]').getAttribute("data-level"), "normal", `${label}: green verdict`);
        assert.equal(await page.locator('[data-block="overview"]').getAttribute("data-partial"), "true", label);
        if (name === "overview") assert.deepEqual(await writeControlsIn(page.locator('[data-testid="mon-center"]')), [], `${label}: write controls without a confirmed role`);
        // The other blocks keep working.
        if (name !== "system") assert.match(await kpi(page, "devices-up"), /1[\s\S]*of 3/, label);
        else assert.match(await kpi(page, "devices-up"), /No data available/, label);
        if (name !== "alerts") assert.ok(await page.locator(`[data-block="alerts"] li[data-alert="${IDS.aOpen}"]`).isVisible(), label);
        if (name !== "events") assert.ok(await page.locator('button[data-key="siem:112"]').isVisible(), label);
        if (name !== "summary") assert.match(await kpi(page, "severe"), /9/, label);
        else assert.match(await kpi(page, "severe"), /No data available/, label);
        // A failed source is never shown as an empty result.
        if (name === "events") assert.ok(await page.locator('[data-block="signals"] [data-source="events"]').isVisible(), label);
        if (name === "summary") assert.ok(await page.locator('[data-testid="mon-chart-empty"]').isVisible(), label);
        assert.deepEqual(problems, [], label);
      } finally { await context.close(); }
    }
  }

  // Empty but valid answers are "empty", not errors.
  mock.reset();
  const empty = await open(TOKENS.eAdmin);
  try {
    for (const name of Object.keys(sources)) assert.equal(await sourceState(empty.page, name), "ok");
    assert.match(await empty.page.locator('[data-testid="mon-feed-empty"]').innerText(), /No signals are loaded/);
    assert.ok(await empty.page.getByText("No alerts yet.").isVisible());
    for (const id of ["mon-stale", "mon-failed", "mon-denied", "mon-partial"]) assert.equal(await empty.page.locator(`[data-testid="${id}"]`).count(), 0, id);
    assert.equal(await empty.page.locator('[data-block="overview"]').getAttribute("data-level"), "normal", "a healthy, empty organization is all clear");
  } finally { await empty.context.close(); }

  // Rows that are not what the list holds are a broken answer, never a shorter or an empty list: `[null]` must
  // not become "0 open alerts", and a timeline row without its counts must not become a quiet hour.
  const broken = [
    ["alerts", "/monitoring/alerts", "[null]", "error"],
    ["alerts", "/monitoring/alerts", JSON.stringify([{ id: IDS.aOpen }]), "error"],
    ["events", "/siem/events", JSON.stringify({ events: [null], next: null }), "error"],
    ["events", "/siem/events", JSON.stringify({ events: [{ name: "no id" }], next: null }), "error"],
    ["system", "/live/system", JSON.stringify({ totals: { devices: 1, up: 1, down: 0, stale: 0, unknown: 0, channels_alive: 0, channels: 0 }, devices: [null] }), "error"],
    ["overview", "/monitoring", JSON.stringify({ synthetic: true, role: "admin", schedule: null, assets: [7] }), "error"],
    // One usable half of the summary is kept, so the source answers; the page still says it is incomplete.
    ["summary", "/siem/summary", JSON.stringify({ hours: 24, counts: { attack: {} }, timeline: [null] }), "ok"],
    ["summary", "/siem/summary", JSON.stringify({ hours: 24, counts: { attack: {} }, timeline: [{ hour: new Date().toISOString() }] }), "ok"],
  ];
  for (const [name, path, raw, expected] of broken) {
    mock.reset();
    mock.behaviour.set(path, { raw });
    const { context, page, problems } = await open(TOKENS.eAdmin);
    try {
      const label = `${name} ${raw}`;
      assert.equal(await sourceState(page, name), expected, label);
      const overview = page.locator('[data-block="overview"]');
      assert.notEqual(await overview.getAttribute("data-level"), "normal", `${label}: a broken answer left the verdict green`);
      assert.equal(await overview.getAttribute("data-partial"), "true", label);
      assert.equal(await page.locator('[data-testid="mon-partial"]').count(), 1, `${label}: the incomplete source is not named`);
      if (name === "alerts") {
        assert.match(await kpi(page, "open-alerts"), /No data available/, `${label}: broken alert rows became a count`);
        assert.equal(await page.getByText("No alerts yet.").count(), 0, `${label}: broken alert rows became "no alerts"`);
        assert.equal((await notifications(page)).unavailable, 1, `${label}: the notification menu reports an empty list`);
      }
      if (name === "events") {
        assert.doesNotMatch(await page.locator('[data-testid="mon-feed-empty"]').innerText(), /No signals are loaded|No important signals/, `${label}: broken rows became "no signals"`);
        assert.ok(await page.locator('[data-block="signals"] [data-source="events"]').isVisible(), label);
      }
      if (name === "summary") {
        assert.ok(await page.locator('[data-testid="mon-chart-empty"]').isVisible(), `${label}: an unreadable timeline is drawn as a quiet day`);
        assert.match(await kpi(page, "severe"), /^\D*0/, `${label}: the usable half of the summary is kept`);
      }
      assert.deepEqual(problems, [], label);
    } finally { await context.close(); }
  }

  // A healthy organization, each source in turn. On the first load a failing source (the signal feed and
  // `/monitoring` included) takes the green verdict away. During polling, an outage keeps the last good data
  // and marks it outdated, a refusal removes it; in both cases the verdict is no longer "All clear", and it
  // returns when the source answers again.
  for (const [name, path] of Object.entries(sources)) {
    for (const status of [500, 403]) {
      mock.reset();
      mock.behaviour.set(path, { status });
      const first = await open(TOKENS.eAdmin);
      try {
        assert.equal(await first.page.locator('[data-block="overview"]').getAttribute("data-level"), "unknown", `${name} ${status} on the first load: verdict`);
        assert.equal(await first.page.locator('[data-testid="mon-stale"]').count(), 0, `${name} ${status} on the first load: outdated notice`);
      } finally { await first.context.close(); }
    }

    mock.reset();
    const { context, page, problems } = await open(TOKENS.eAdmin);
    try {
      const overview = page.locator('[data-block="overview"]');
      const wait = async () => until(async () => !(await refreshButton(page).isDisabled()), `${name}: refresh did not finish`);
      assert.equal(await overview.getAttribute("data-level"), "normal");

      // Outage: only this source is outdated, and it is the only one the notice names.
      mock.behaviour.set(path, { status: 500 });
      await refreshButton(page).click();
      await until(async () => (await sourceState(page, name)) === "error", `${name}: the outage did not arrive`);
      await wait();
      assert.equal(await overview.getAttribute("data-level"), "unknown", `${name} outage: the verdict stayed green`);
      assert.equal(await overview.getAttribute("data-outdated"), "true", `${name} outage: not marked outdated`);
      assert.equal(await page.locator('[data-testid="mon-stale"]').count(), 1, `${name} outage: no outdated notice`);
      assert.equal(await page.locator('[data-testid="mon-failed"], [data-testid="mon-denied"]').count(), 0, `${name} outage: wrong notice`);
      for (const other of Object.keys(sources)) if (other !== name) assert.equal(await sourceState(page, other), "ok", `${name} outage: ${other}`);

      // Recovery.
      mock.behaviour.delete(path);
      await refreshButton(page).click();
      await until(async () => (await overview.getAttribute("data-level")) === "normal", `${name}: the verdict did not recover`);
      await wait();
      assert.equal(await page.locator('[data-testid="mon-stale"]').count(), 0);

      // Refusal: nothing is kept, so nothing is "outdated"; the verdict is unknown all the same.
      mock.behaviour.set(path, { status: 403 });
      await refreshButton(page).click();
      await until(async () => (await sourceState(page, name)) === "forbidden", `${name}: the refusal did not arrive`);
      await wait();
      assert.equal(await overview.getAttribute("data-level"), "unknown", `${name} refused: the verdict stayed green`);
      assert.equal(await page.locator('[data-testid="mon-denied"]').count(), 1, `${name} refused: no notice`);
      assert.equal(await page.locator('[data-testid="mon-stale"]').count(), 0, `${name} refused: announced as outdated data`);
      assert.equal(await page.locator('[data-testid="mon-center"]').locator('[data-stale="true"]').count(), 0, `${name} refused: data kept as outdated`);
      assert.deepEqual(problems, [], name);
    } finally { await context.close(); }
  }

  // One source answers 401 while the page is polling, and the session is alive. Only that source loses its
  // data. The page is not sent to the sign-in flow and keeps what the user was doing: the open panel, the
  // filter and the search text, the form being edited and the signals already seen.
  for (const [name, path] of Object.entries(sources)) {
    if (name === "events") continue; // Tested separately with a selected SIEM signal below.
    mock.reset();
    const { context, page, problems } = await open(TOKENS.aAdmin, { clock: true });
    try {
      await interval(page).selectOption("30");
      await page.locator('[data-filter="high"]').click();
      await searchBox(page).fill("sql");
      const field = page.locator('[data-block="schedule"] input[name="interval"]');
      await field.fill("45");
      await rows(page).first().click();
      await dialog(page).getByRole("heading", { name: "SQL injection attempt" }).waitFor();

      mock.behaviour.set(path, { status: 401 });
      const rounds = mock.count("/siem/events");
      await page.clock.fastForward(30_000);
      await until(async () => (await sourceState(page, name)) === "unauthorized", `${name}: the 401 did not arrive`);
      await sleep(600);
      assert.ok(/\/en\/monitoring/.test(page.url()) && !page.url().includes("sign-in"), `${name}: a single 401 led to the sign-in page`);
      assert.equal(mock.count("/siem/events"), rounds + 1, `${name}: a single 401 caused more than the one refresh round`);
      for (const other of Object.keys(sources)) if (other !== name) assert.equal(await sourceState(page, other), "ok", `${name} 401: ${other}`);
      assert.ok(await dialog(page).getByRole("heading", { name: "SQL injection attempt" }).isVisible(), `${name} 401: the open panel was closed`);
      await page.keyboard.press("Escape");
      await dialog(page).waitFor({ state: "hidden" });
      assert.equal(await searchBox(page).inputValue(), "sql", `${name} 401: the search text was lost`);
      assert.equal(await page.locator('[data-filter="high"]').getAttribute("aria-pressed"), "true", `${name} 401: the filter was lost`);
      assert.deepEqual(await keys(page), ["siem:112"], `${name} 401: the feed was disturbed`);
      assert.equal(await page.locator('[data-testid="mon-new"]').count(), 0, `${name} 401: old signals were announced as new`);
      assert.equal(await page.locator('[data-testid="mon-denied"]').count(), 1, `${name} 401: no notice`);
      assert.equal(await page.locator('[data-testid="mon-stale"]').count(), 0, `${name} 401: announced as outdated data`);
      if (name === "overview") {
        // The role is no longer confirmed, so the forms go; everything else of the page stays.
        await until(async () => (await writeControlsIn(page.locator('[data-testid="mon-center"]'))).length === 0, "write controls survived a refused /monitoring");
      } else {
        assert.equal(await field.inputValue(), "45", `${name} 401: the edited form was reset`);
      }
      if (name === "summary") assert.match(await kpi(page, "severe"), /No data available/);
      if (name === "system") assert.match(await kpi(page, "devices-up"), /No data available/);
      if (name === "alerts") assert.match(await kpi(page, "open-alerts"), /No data available/);

      // The source answers again: its data is back, nothing already seen is announced as new.
      mock.behaviour.delete(path);
      await page.clock.fastForward(30_000);
      await until(async () => (await sourceState(page, name)) === "ok", `${name}: the source did not come back`);
      assert.equal(await page.locator('[data-testid="mon-new"]').count(), 0, `${name}: returning data was announced as new`);
      assert.equal(await searchBox(page).inputValue(), "sql");
      assert.deepEqual(problems, [], name);
    } finally { await context.close(); }
  }

  // The collector is the sixth source of the page. Its failures stay inside its own block, and rows that do
  // not fit its contract never reach the panel.
  const collectorFailures = [
    [{ status: 500 }, "error"], [{ status: 403 }, "forbidden"], [{ status: 401 }, "unauthorized"],
    [{ raw: "{broken" }, "error"], [{ raw: "" }, "error"], [{ raw: "null" }, "error"], [{ raw: "[]" }, "error"], [{ raw: "{}" }, "error"],
    [{ raw: JSON.stringify({ role: "admin", enabled: true, devices: null, targets: [] }) }, "error"],
    [{ raw: JSON.stringify({ role: "admin", enabled: true, devices: [], targets: "x" }) }, "error"],
  ];
  for (const [rule, expected] of collectorFailures) {
    mock.reset();
    mock.behaviour.set("/collector", rule);
    const { context, page, problems } = await open(TOKENS.aAdmin);
    try {
      const label = `collector ${JSON.stringify(rule)}`;
      assert.equal(await collectorNote(page).getAttribute("data-state"), expected, label);
      assert.equal(await page.getByRole("button", { name: "Save collector settings" }).count(), 0, label);
      for (const name of Object.keys(sources)) assert.equal(await sourceState(page, name), "ok", `${label}: ${name}`);
      for (const asked of everyPath) assert.equal(mock.count(asked), 1, `${label}: ${asked} was requested ${mock.count(asked)} times`);
      assert.match(await kpi(page, "devices-up"), /1[\s\S]*of 3/, label);
      assert.ok(await page.locator('button[data-key="siem:112"]').isVisible(), label);
      assert.deepEqual(problems, [], label);
    } finally { await context.close(); }
  }
  mock.reset();
  mock.behaviour.set("/collector", { raw: JSON.stringify({
    mode: "mock", role: "admin", enabled: true,
    targets: [null, { address: 5 }, { address: "192.0.2.50", protocol: "telnet" }, { address: "192.0.2.50", protocol: "icmp" }],
    devices: [null, 7, { name: 7 }, { name: "no address" },
      { name: "Usable collector device", address: "192.0.2.50", protocol: "ftp", observed_at: 5, reachable: "yes", error: "<b>x</b>" }],
  }) });
  const mixed = await open(TOKENS.aAdmin);
  try {
    const block = mixed.page.locator('[data-block="collector"]');
    assert.equal(await collectorNote(mixed.page).count(), 0, "usable rows are still shown");
    assert.equal(await block.locator(".device-list > li").count(), 1, "rows that do not fit the contract are not shown");
    assert.ok(await block.getByText("Usable collector device").first().isVisible());
    assert.ok(await block.getByText("ICMP").first().isVisible(), "the one readable target is shown");
    // Saving replaces the whole configuration. A form built from this partial answer would erase the targets
    // that could not be read, so the administrator gets no form at all: no fields, no button, and a notice.
    assert.equal(await block.locator('[data-testid="collector-partial"]').count(), 1, "the partial answer is not announced");
    assert.equal(await block.locator("[data-editable]").getAttribute("data-editable"), "false");
    assert.equal(await block.locator("form, input, select, button").count(), 0, "a partial collector answer can still be saved");
    assert.equal(await mixed.page.getByRole("button", { name: "Save collector settings" }).count(), 0);
    // The rest of the administrator's page is untouched, and nothing was written.
    assert.ok(await mixed.page.getByRole("button", { name: "Save schedule" }).isVisible());
    assert.equal(mock.count("/collector", "PUT"), 0, "a write was sent for a partial collector answer");
    assert.equal(mock.hits.filter((hit) => hit.method !== "GET").length, 0);
    assert.deepEqual(mixed.problems, []);
  } finally { await mixed.context.close(); }

  // A complete answer and an administrator confirmed by both sources: the form is there (the control case).
  mock.reset();
  const whole = await open(TOKENS.aAdmin);
  try {
    const block = whole.page.locator('[data-block="collector"]');
    assert.equal(await block.locator("[data-editable]").getAttribute("data-editable"), "true");
    assert.equal(await block.locator('[data-testid="collector-partial"]').count(), 0);
    assert.equal(await whole.page.getByRole("button", { name: "Save collector settings" }).count(), 1);
  } finally { await whole.context.close(); }

  // `/collector` says "admin" but `/monitoring` says "viewer" (or does not answer): one source is not enough.
  for (const rule of [{ raw: JSON.stringify({ synthetic: true, role: "viewer", schedule: null, assets: [] }) }, { status: 403 }, { status: 500 }]) {
    mock.reset();
    mock.behaviour.set("/monitoring", rule);
    const split = await open(TOKENS.aAdmin);
    try {
      const label = `/monitoring ${JSON.stringify(rule)}`;
      const block = split.page.locator('[data-block="collector"]');
      await block.getByRole("heading", { name: "Collector · Simulation" }).waitFor();
      assert.equal(await block.locator("[data-editable]").getAttribute("data-editable"), "false", label);
      assert.equal(await block.locator("form, input, select, button").count(), 0, `${label}: the collector form is offered on one source's word`);
      assert.deepEqual(await writeControlsIn(split.page.locator('[data-testid="mon-center"]')), [], label);
    } finally { await split.context.close(); }
  }

  // Longer than the 5 second limit, for every source in turn: that source is "did not answer", it was asked
  // exactly once (no retry), the page is not held longer than the limit, and the rest is on screen.
  for (const [name, path] of [...Object.entries(sources), ["collector", "/collector"]]) {
    mock.reset();
    mock.behaviour.set(path, { delayMs: 6500 });
    const started = Date.now();
    const slow = await open(TOKENS.aAdmin);
    try {
      const took = Date.now() - started;
      assert.ok(took >= 4500, `${name}: the page did not wait for the 5 second limit (${took} ms)`);
      assert.ok(took < 12_000, `${name}: one slow source held the page for ${took} ms`);
      for (const other of Object.keys(sources)) assert.equal(await sourceState(slow.page, other), other === name ? "offline" : "ok", `${name} slow: ${other}`);
      if (name === "collector") assert.equal(await collectorNote(slow.page).getAttribute("data-state"), "offline");
      else assert.equal(await collectorNote(slow.page).count(), 0, `${name} slow: collector`);
      for (const asked of everyPath) assert.equal(mock.count(asked), 1, `${name} slow: ${asked} was requested ${mock.count(asked)} times`);
      // No answer on the first load is "no data", not "outdated data".
      assert.equal(await slow.page.locator('[data-testid="mon-failed"]').count(), name === "collector" ? 0 : 1, `${name} slow: notice`);
      assert.equal(await slow.page.locator('[data-testid="mon-stale"]').count(), 0, `${name} slow: announced as outdated data`);
      // The blocks of the other sources are on screen with their data.
      if (name !== "system") assert.match(await kpi(slow.page, "devices-up"), /1[\s\S]*of 3/, name);
      if (name !== "alerts") assert.ok(await slow.page.locator(`[data-block="alerts"] li[data-alert="${IDS.aOpen}"]`).isVisible(), name);
      if (name !== "events") assert.ok(await slow.page.locator('button[data-key="siem:112"]').isVisible(), name);
      if (name !== "summary") assert.match(await kpi(slow.page, "severe"), /9/, name);
      if (name !== "overview") assert.ok(await slow.page.getByRole("button", { name: "Save schedule" }).isVisible(), name);
      // A source that did not answer is "no data", never a zero and never an empty list.
      if (name === "system") assert.match(await kpi(slow.page, "devices-down"), /No data available/);
      if (name === "summary") assert.match(await kpi(slow.page, "signals"), /No data available/);
      if (name === "alerts") assert.match(await kpi(slow.page, "open-alerts"), /No data available/);
      if (name === "events") assert.ok(await slow.page.locator('[data-block="signals"] [data-source="events"]').isVisible());
      assert.notEqual(await slow.page.locator('[data-block="overview"]').getAttribute("data-level"), "normal", `${name} slow: green verdict`);
      assert.deepEqual(slow.problems, [], name);
    } finally { await slow.context.close(); }
    // Let the delayed mock answer finish before the next fixture is installed.
    await sleep(Math.max(0, 7000 - (Date.now() - started)));
  }

  // The audit trail of a selected alert is a source of its own. Each of its failures is said inside the panel,
  // is asked for once (no retry), and leaves the five sources, their figures and the other alerts alone. It is
  // checked both ways an audit is loaded: by a click (through this application's route) and by a direct link
  // (with the page).
  const auditPath = `/monitoring/alerts/${IDS.aOpen}/events`;
  const auditFailures = [
    [{ status: 500 }, "error"], [{ status: 403 }, "forbidden"], [{ status: 401 }, "unauthorized"], [{ status: 404 }, "missing"],
    [{ raw: "{broken" }, "error"], [{ raw: "" }, "error"], [{ raw: "null" }, "error"], [{ raw: "{}" }, "error"], [{ raw: "[null]" }, "error"],
    // An empty, valid trail is "no audit record", not an error.
    [{ raw: "[]" }, "ok"],
  ];
  const auditNote = (page, state) => page.locator(`[data-testid="mon-details"] [data-audit="${state}"]`);
  const restIsFine = async (page, label) => {
    assert.ok(/\/en\/monitoring/.test(page.url()) && !page.url().includes("sign-in"), `${label}: left the page`);
    for (const name of Object.keys(sources)) assert.equal(await sourceState(page, name), "ok", `${label}: ${name}`);
    for (const id of ["mon-stale", "mon-failed", "mon-denied"]) assert.equal(await page.locator(`[data-testid="${id}"]`).count(), 0, `${label}: ${id}`);
    assert.match(await kpi(page, "devices-up"), /1[\s\S]*of 3/, label);
    assert.match(await kpi(page, "severe"), /9/, label);
    assert.match(await kpi(page, "open-alerts"), /2/, label);
    assert.equal(await page.locator('[data-testid="mon-audit"]').count(), 0, `${label}: a failed audit shows events`);
  };
  for (const [rule, expected] of auditFailures) {
    const label = `audit ${JSON.stringify(rule)}`;

    mock.reset();
    mock.behaviour.set(auditPath, rule);
    const clicked = await open(TOKENS.aAdmin);
    try {
      await alertLink(clicked.page, IDS.aOpen).click();
      await auditNote(clicked.page, expected).waitFor();
      assert.ok(await dialog(clicked.page).getByRole("heading", { name: "Build VM is not answering" }).isVisible(), `${label}: the panel lost its alert`);
      await sleep(500);
      assert.equal(mock.count(auditPath), 1, label);
      await restIsFine(clicked.page, `${label} (click)`);
      // Another alert's audit still loads.
      await clicked.page.keyboard.press("Escape");
      await dialog(clicked.page).waitFor({ state: "hidden" });
      await alertLink(clicked.page, IDS.aAcked).click();
      await clicked.page.locator('[data-testid="mon-audit"] li').nth(1).waitFor();
      assert.deepEqual(clicked.problems, [], label);
    } finally { await clicked.context.close(); }

    mock.reset();
    mock.behaviour.set(auditPath, rule);
    const linked = await open(TOKENS.aAdmin, { path: `/monitoring?alert=${IDS.aOpen}` });
    try {
      await auditNote(linked.page, expected).waitFor();
      assert.equal(mock.count(auditPath), 1, `${label} (link): the audit was requested ${mock.count(auditPath)} times`);
      for (const path of everyPath) assert.equal(mock.count(path), 1, `${label} (link): ${path} was requested ${mock.count(path)} times`);
      await restIsFine(linked.page, `${label} (link)`);
      assert.deepEqual(linked.problems, [], label);
    } finally { await linked.context.close(); }
  }

  // An audit that takes longer than the 5 second limit: "did not answer" inside the panel, one request, and
  // neither the page nor its other blocks wait any longer than the limit.
  for (const via of ["click", "link"]) {
    mock.reset();
    mock.behaviour.set(auditPath, { delayMs: 6500 });
    const begun = Date.now();
    const slowAudit = await open(TOKENS.aAdmin, via === "link" ? { path: `/monitoring?alert=${IDS.aOpen}` } : {});
    try {
      const label = `audit slow (${via})`;
      let from = begun;
      if (via === "click") {
        // The page itself is not slowed down by an audit nobody asked for yet.
        assert.ok(Date.now() - begun < 4500, `${label}: the page waited for an audit it had not been asked for`);
        assert.equal(mock.count(auditPath), 0);
        from = Date.now();
        await alertLink(slowAudit.page, IDS.aOpen).click();
        await dialog(slowAudit.page).locator('[aria-busy="true"]').first().waitFor();
        // While the audit is on its way the rest of the page is there.
        assert.match(await kpi(slowAudit.page, "devices-up"), /1[\s\S]*of 3/, label);
      }
      await auditNote(slowAudit.page, "offline").waitFor({ timeout: 15_000 });
      const took = Date.now() - from;
      assert.ok(took >= 4500, `${label}: the 5 second limit was not waited for (${took} ms)`);
      assert.ok(took < 12_000, `${label}: the slow audit was waited for ${took} ms`);
      assert.equal(mock.count(auditPath), 1, `${label}: the audit was requested ${mock.count(auditPath)} times`);
      for (const path of everyPath) assert.equal(mock.count(path), 1, `${label}: ${path} was requested ${mock.count(path)} times`);
      await restIsFine(slowAudit.page, label);
      assert.deepEqual(slowAudit.problems, [], label);
    } finally { await slowAudit.context.close(); }
    await sleep(Math.max(0, 7500 - (Date.now() - begun)));
  }

  // The session ends while the page is open: the next refresh leads to the existing sign-in.
  mock.reset();
  const ending = await open(TOKENS.aAdmin);
  try {
    await ending.page.route("**/en/monitoring**", async (route) => {
      if (route.request().headers().rsc) await sleep(900);
      await route.continue();
    });
    mock.behaviour.set("*", { status: 401 });
    await refreshButton(ending.page).click();
    await ending.page.locator('[data-testid="mon-switching"]').waitFor();
    assert.equal(await ending.page.locator('.account-btn, [data-key], [data-alert], [data-testid="mon-center"] form').count(), 0);
    await ending.page.waitForURL(/\/en\/sign-in/);
  } finally { await ending.context.close(); mock.reset(); }
});

test("S10 synthetic screenshots", async (t) => {
  if (unavailable) return t.skip(unavailable);
  await mkdir(shots, { recursive: true });
  const shot = async (name, token, options, prepare) => {
    mock.reset();
    if (options.rule) mock.behaviour.set(...options.rule);
    const { context, page } = await open(token, options);
    try {
      if (prepare) await prepare(page);
      await page.screenshot({ path: join(shots, name) });
    } finally { await context.close(); }
  };
  const details = async (page) => {
    await page.locator(`[data-block="alerts"] li[data-alert="${IDS.aAcked}"]`).getByRole("link", { name: "Audit events" }).click();
    await page.locator('[data-testid="mon-audit"] li').first().waitFor();
  };
  await shot("overview.png", TOKENS.aAdmin, { width: 1366, height: 768 });
  await shot("details.png", TOKENS.aAdmin, { width: 1920, height: 1080 }, details);
  await shot("mobile.png", TOKENS.aAdmin, { width: 320, height: 900 });
  await shot("mobile-details.png", TOKENS.aAdmin, { width: 390, height: 844 }, details);
  await shot("tablet.png", TOKENS.aAdmin, { width: 768, height: 1024 });
  await shot("partial-error.png", TOKENS.aAdmin, { width: 1366, height: 768, rule: ["/siem/events", { status: 500 }] });
  for (const name of ["overview.png", "details.png", "mobile.png", "mobile-details.png", "tablet.png", "partial-error.png"]) {
    assert.ok(existsSync(join(shots, name)), `${name} was not written`);
  }
});

test("S07 old administrator forms cannot submit in another session", async (t) => {
  if (unavailable) return t.skip(unavailable);
  for (const name of ["Save schedule", "Save collector settings", "Acknowledge"]) {
    mock.reset();
    const { context, page } = await open(TOKENS.aAdmin);
    try {
      await context.addCookies([{ name: "sentinel_session", value: TOKENS.bAdmin, url: web, httpOnly: true, sameSite: "Lax" }]);
      await page.getByRole("button", { name, exact: true }).first().click();
      await page.waitForURL(/result=error/, { timeout: 9000 });
      assert.equal(mock.hits.filter((hit) => hit.method !== "GET").length, 0, name);
    } finally { await context.close(); }
  }
});

test("S07 SIEM refusal removes a selected event and recovery restores the feed", async (t) => {
  if (unavailable) return t.skip(unavailable);
  for (const status of [401, 403]) {
    mock.reset();
    const { context, page } = await open(TOKENS.aAdmin, { clock: true });
    try {
      mock.org("a").events.unshift(mock.event(801, "critical", "Temporary signal", 0));
      await refreshButton(page).click();
      await page.locator('[data-testid="mon-new"]').waitFor();
      await interval(page).selectOption("30");
      await page.locator('button[data-key="siem:112"]').click();
      await dialog(page).waitFor();
      mock.behaviour.set("/siem/events", { status });
      await page.clock.fastForward(30_000);
      await until(async () => await sourceState(page, "events") === (status === 401 ? "unauthorized" : "forbidden"), "feed denial");
      await dialog(page).waitFor({ state: "hidden" });
      assert.equal(await page.locator('button[data-key^="siem:"]').count(), 0);
      assert.equal(await page.locator('[data-testid="mon-new"]').count(), 0);
      assert.equal(await sourceState(page, "alerts"), "ok");
      mock.behaviour.clear();
      await refreshButton(page).click();
      await page.locator('button[data-key="siem:112"]').waitFor();
      assert.equal(await page.locator('[data-testid="mon-new"]').count(), 0);
    } finally { await context.close(); }
  }
});

test("S08 chart tooltips remain inside the plot at both edges", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    for (const width of [320, 390]) {
      await page.setViewportSize({ width, height: 844 });
      const plot = page.locator('[data-block="activity"] .hourly-plot');
      const bars = plot.locator("button");
      for (const bar of [bars.first(), bars.last()]) {
        await bar.focus();
        const tip = plot.locator(".hourly-tip");
        await tip.waitFor();
        const a = await plot.boundingBox(), b = await tip.boundingBox();
        assert.ok(b.x >= a.x - 1 && b.x + b.width <= a.x + a.width + 1);
        await bar.blur();
      }
    }
  } finally { await context.close(); }
});

test("S02 mixed devices and synthetic alerts retain their source labels during a partial outage", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  mock.org("a").system.devices[2].simulated = false;
  mock.behaviour.set("/monitoring", { status: 500 });
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.equal(await page.locator(".page-head .muted").first().innerText(), "Simulated data is marked separately.");
    assert.equal(await page.locator('[data-block="devices"] .kind-simulated').count(), 1);
    assert.equal(await page.locator('[data-kpi="open-alerts"] .kind-simulated').count(), 1);
  } finally { await context.close(); }
});

test("S07 partial collector settings never offer a replacement form", async (t) => {
  if (unavailable) return t.skip(unavailable);
  for (const enabled of [true, "bad"]) {
    mock.reset();
    const targets = enabled === true ? [{ address: "192.0.2.33", protocol: "icmp" }] : [];
    mock.behaviour.set("/collector", { raw: JSON.stringify({ enabled, targets, devices: [], role: "admin" }) });
    const { context, page } = await open(TOKENS.aAdmin);
    try {
      assert.equal(await page.locator('[data-block="collector"] form').count(), 0);
      assert.equal(mock.count("/collector", "PUT"), 0);
    } finally { await context.close(); }
  }
});

test("S05 a delayed poll cannot undo an acknowledged alert", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  try {
    let pending = false;
    await page.route("**/api/monitoring/overview", async (route) => {
      const response = await route.fetch();
      pending = true;
      await gate;
      await route.fulfill({ response }).catch(() => {});
    });
    await refreshButton(page).click();
    await until(async () => pending, "poll did not start");
    await page.locator(`[data-alert="${IDS.aOpen}"]`).getByRole("button", { name: "Acknowledge" }).click();
    await page.waitForURL(/result=acknowledged/);
    await dialog(page).locator('[data-status="acknowledged"]').waitFor();
    release();
    await sleep(450);
    assert.equal(await dialog(page).getByRole("button", { name: "Acknowledge" }).count(), 0);
    assert.equal(await refreshButton(page).isDisabled(), false);
  } finally { release(); await context.close(); }
});

test("S05 settings refresh pristine fields, preserve conflicts and persist both admin saves", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    const field = page.locator('input[name="interval"]');
    const protocol = page.locator('[data-block="collector"] select').first();
    const scheduleSave = page.getByRole("button", { name: "Save schedule" });
    const collectorSave = page.getByRole("button", { name: "Save collector settings" });
    a.schedule.interval_seconds = 35;
    a.collector = { enabled: true, targets: [{ address: a.assets[0].address, protocol: "icmp" }] };
    await refreshButton(page).click();
    await until(async () => await field.inputValue() === "35" && await protocol.inputValue() === "icmp", "pristine fields did not update");
    await field.fill("45");
    await protocol.selectOption("snmpv3");
    a.schedule.interval_seconds = 55;
    a.collector.targets = [];
    await refreshButton(page).click();
    await until(async () => await scheduleSave.isDisabled() && await collectorSave.isDisabled(), "conflicting saves remain enabled");
    assert.equal(await field.inputValue(), "45");
    assert.equal(await protocol.inputValue(), "snmpv3");
    assert.equal(mock.count("/collector", "PUT") + mock.count("/monitoring/schedule", "PUT"), 0);
    const reset = page.getByRole("button", { name: "Load current settings" });
    await reset.first().click();
    await reset.first().click();
    assert.equal(await field.inputValue(), "55");
    assert.equal(await protocol.inputValue(), "");
    await field.fill("45");
    await scheduleSave.click();
    await page.waitForURL(/result=saved/);
    await page.goto(web + "/en/monitoring");
    await ready(page);
    assert.equal(a.schedule.interval_seconds, 45);
    assert.equal(await field.inputValue(), "45");
    await protocol.selectOption("snmpv3");
    await collectorSave.click();
    await page.waitForURL(/result=saved/);
    await page.reload();
    await ready(page);
    assert.deepEqual(a.collector.targets, [{ address: a.assets[0].address, protocol: "snmpv3" }]);
    assert.equal(await protocol.inputValue(), "snmpv3");
    assert.equal(mock.count("/collector", "PUT"), 1);
    assert.equal(mock.count("/monitoring/schedule", "PUT"), 1);
    a.schedule.enabled = "bad";
    await scheduleSave.click();
    await page.waitForURL(/result=error/);
    assert.equal(mock.count("/monitoring/schedule", "PUT"), 1);
  } finally { await context.close(); }
});

test("S07 switching sessions unmounts asset search and removes the previous query", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin, { clock: true });
  try {
    await interval(page).selectOption("30");
    await page.keyboard.press("Control+k");
    const input = page.locator("dialog.palette input");
    await input.fill("Build VM");
    await page.locator("#palette-list").getByText("Build VM", { exact: false }).first().waitFor();
    await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    await page.clock.fastForward(30_000);
    await input.waitFor({ state: "detached" });
    await until(async () => (await page.locator('[data-block="collector"]').getAttribute("data-current")) === "true", "new session not loaded");
    // The shell of the new person has just been drawn; the shortcut answers once it is interactive.
    await until(async () => { await page.keyboard.press("Control+k"); await sleep(150); return await input.count() > 0; }, "the palette of the new session did not open");
    assert.equal(await input.inputValue(), "");
    assert.doesNotMatch(await page.locator("#palette-list").innerText(), /Build VM/);
  } finally { await context.close(); }
});

test("S03 duplicate alerts count once and S04 a port without an address stays visible", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  a.alerts.push({ ...a.alerts[0] });
  a.events[0].dst_ip = null;
  a.events[0].dst_port = 443;
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.match(await kpi(page, "open-alerts"), /2[\s\S]*1 not acknowledged/);
    assert.equal(await page.locator('[data-alert="' + IDS.aOpen + '"]').count(), 1);
    await page.locator('button[data-key="siem:112"]').click();
    await dialog(page).getByText("—:443", { exact: true }).waitFor();
  } finally { await context.close(); }
});

test("S05 polling that starts before a write and finishes during a slow server render cannot revert it", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    const before = mock.count("/monitoring/alerts");
    mock.behaviour.set("/live/system", { delayMs: 1500 });
    await refreshButton(page).click();
    await until(() => mock.count("/monitoring/alerts") > before && mock.count("/live/system") > 1, "missing delayed request");
    mock.behaviour.delete("/live/system");
    mock.behaviour.set("/collector", { delayMs: 2300 });
    await page.locator('[data-alert="' + IDS.aOpen + '"]').getByRole("button", { name: "Acknowledge" }).click();
    await page.waitForURL(/result=acknowledged/);
    await dialog(page).locator('[data-status="acknowledged"]').waitFor();
    assert.equal(await dialog(page).getByRole("button", { name: "Acknowledge" }).count(), 0);
  } finally { await context.close(); }
});

test("S08 alert table contrast is at least 4.5:1 on all nine themes", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const selector = 'section[aria-labelledby="alerts-list"] .chip.sev';
  for (const theme of THEMES) {
    const { context, page } = await open(TOKENS.aAdmin, { theme, path: "/alerts", wait: false });
    try {
      assert.equal(await page.locator("html").getAttribute("data-theme"), theme);
      assert.ok(await page.locator(selector).count() > 0);
      assert.deepEqual(await page.evaluate(contrast, [selector]), [], theme);
    } finally { await context.close(); }
  }
});

test("S09 a malformed polling payload affects only the damaged source", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page, problems } = await open(TOKENS.aAdmin);
  try {
    await page.route("**/api/monitoring/overview", async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      json.events.data = {};
      await route.fulfill({ response, json });
    });
    await refreshButton(page).click();
    await until(async () => await sourceState(page, "events") === "error", "invalid event payload was accepted");
    for (const name of ["overview", "alerts", "system", "summary"]) assert.equal(await sourceState(page, name), "ok");
    assert.deepEqual(problems, []);
  } finally { await context.close(); }
});

test("S07 account change during manual search never mixes asset lists without polling", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.equal(await interval(page).inputValue(), "0");
    await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    await page.keyboard.press("Control+k");
    const pending = page.waitForResponse((response) => response.url().includes("/api/search?"));
    await page.locator("dialog.palette input").fill(B_MARKERS[0]);
    assert.equal((await pending).status(), 409);
    await page.locator('[data-testid="mon-center"]').getByText(B_MARKERS[0], { exact: false }).first().waitFor();
    assert.equal(mock.count("/assets"), 0);
    assert.equal(await page.locator("dialog.palette").count(), 0);
    const body = await page.locator("body").innerText();
    for (const marker of A_MARKERS) assert.ok(!body.includes(marker));
  } finally { await context.close(); }
});

test("S07 a malformed source in a different session never retains old organization data", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    const release = await gateRerender(page);
    await page.route("**/api/monitoring/overview", async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      json.events = { state: "invalid" };
      await route.fulfill({ response, json });
    });
    await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    await refreshButton(page).click();
    await until(async () => await page.locator('[data-testid="mon-switching"]').isVisible(), "session not cleared");
    const content = await page.locator('[data-testid="mon-center"]').innerText();
    for (const marker of A_MARKERS) assert.ok(!content.includes(marker));
    assert.ok(!content.includes(B_MARKERS[0]));
    release();
    await until(async () => (await page.locator("body").innerText()).includes(B_MARKERS[0]), "new account did not load");
  } finally { await context.close(); }
});

test("S05 a temporary collector or monitoring outage retains a disabled draft", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { page, context } = await open(TOKENS.aAdmin);
  try {
    const field = page.locator('[data-block="collector"] select').first();
    const button = page.getByRole("button", { name: "Save collector settings" });
    await field.selectOption("icmp");
    for (const source of ["/collector", "/monitoring"]) {
      mock.behaviour.set(source, { status: 500 });
      await refreshButton(page).click();
      await until(() => button.isDisabled(), "draft is still writable");
      assert.equal(await field.inputValue(), "icmp");
      mock.behaviour.clear();
      await refreshButton(page).click();
      await until(() => button.isEnabled(), "draft did not recover");
      assert.equal(await field.inputValue(), "icmp");
    }
    assert.equal(mock.count("/collector", "PUT"), 0);
  } finally { await context.close(); }
});

test("S04 audit refreshes when the first alert list recovers", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  mock.behaviour.set("/monitoring/alerts", { status: 500 });
  const { context, page } = await open(TOKENS.aAdmin, { path: "/monitoring?alert=" + IDS.aOpen, clock: true });
  try {
    const entries = page.locator('[data-testid="mon-audit"] li');
    await entries.first().waitFor();
    assert.equal(await entries.count(), 1);
    mock.behaviour.clear();
    const a = mock.org("a");
    a.alerts[0].acknowledged_at = mock.ago(0);
    a.audits[IDS.aOpen].push({ kind: "acknowledged", occurred_at: mock.ago(0) });
    await interval(page).evaluate((node) => { node.value = "30"; node.dispatchEvent(new Event("change", { bubbles: true })); });
    await sleep(150);
    await page.clock.fastForward(30_000);
    await entries.nth(1).waitFor({ timeout: 8000 });
    assert.equal(mock.count("/monitoring/alerts/" + IDS.aOpen + "/events"), 2);
  } finally { await context.close(); }
});

test("S02 Easy keeps raw coverage for 99 distinct alerts from a page of 100", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  a.alerts = Array.from({ length: 99 }, (_, i) => ({ ...a.alerts[0], id: "aaaaaaaa-2222-4000-8000-" + String(i).padStart(12, "0") }));
  a.alerts.push(a.alerts[0]);
  const { page, context } = await open(TOKENS.aAdmin, { mode: "easy" });
  try {
    assert.match(await kpi(page, "open-alerts"), /99/);
    assert.match(await page.locator('[data-testid="mon-scope"]').innerText(), /100 loaded alerts/);
  } finally { await context.close(); }
});

test("S09 invalid chart timestamp cannot crash the other blocks", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { page, context, problems } = await open(TOKENS.aAdmin);
  try {
    await page.route("**/api/monitoring/overview", async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      json.summary.okAt = 1e20;
      await route.fulfill({ response, json });
    });
    await refreshButton(page).click();
    await until(async () => await sourceState(page, "summary") === "error", "timestamp accepted");
    assert.equal(await sourceState(page, "alerts"), "ok");
    assert.deepEqual(problems, []);
  } finally { await context.close(); }
});

test("S07 an audit response without a session mark is never rendered", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { page, context } = await open(TOKENS.aAdmin);
  try {
    await page.route("**/api/monitoring/alerts/*/events", (route) => route.fulfill({
      json: { events: [{ kind: "opened", occurredAt: "2000-01-01T00:00:00Z" }] },
    }));
    await alertLink(page, IDS.aOpen).click();
    await dialog(page).locator('[data-audit="error"]').waitFor({ timeout: 6500 });
    assert.equal(await page.locator('[data-testid="mon-audit"]').count(), 0);
  } finally { await context.close(); }
});

test("S05 both drafts survive an overview outage combined with a denied alert list", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { page, context } = await open(TOKENS.aAdmin);
  try {
    const field = page.locator('input[name="interval"]');
    const protocol = page.locator('[data-block="collector"] select').first();
    await field.fill("45");
    await protocol.selectOption("icmp");
    mock.behaviour.set("/monitoring", { status: 500 });
    mock.behaviour.set("/monitoring/alerts", { status: 403 });
    const before = mock.count("/monitoring");
    await refreshButton(page).click();
    await until(() => mock.count("/monitoring") === before + 1, "refresh did not arrive");
    await sleep(500);
    assert.ok(await field.isDisabled() && await protocol.isDisabled());
    assert.equal(await field.inputValue(), "45");
    assert.equal(await protocol.inputValue(), "icmp");
    mock.behaviour.clear();
    await refreshButton(page).click();
    await until(async () => await field.isEnabled() && await protocol.isEnabled(), "forms did not recover");
    await sleep(450);
    assert.equal(await field.inputValue(), "45");
    assert.equal(await protocol.inputValue(), "icmp");
  } finally { await context.close(); }
});

test("S04 failed audit after acknowledgement is retried on the next poll", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin, { clock: true });
  try {
    await interval(page).selectOption("30");
    await alertLink(page, IDS.aOpen).click();
    const entries = page.locator('[data-testid="mon-audit"] li');
    await entries.first().waitFor();
    const org = mock.org("a");
    org.alerts[0].acknowledged_at = mock.ago(0);
    org.audits[IDS.aOpen].push({ kind: "acknowledged", occurred_at: mock.ago(0) });
    mock.behaviour.set("/monitoring/alerts/" + IDS.aOpen + "/events", { status: 500 });
    await page.clock.fastForward(30_000);
    await dialog(page).locator('[data-audit="error"]').waitFor({ timeout: 7000 });
    mock.behaviour.clear();
    await page.clock.fastForward(30_000);
    await entries.nth(1).waitFor({ timeout: 7000 });
  } finally { await context.close(); }
});

test("S05 opening new signals reveals matching rows even after search and device filtering", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    await page.locator('[data-filter="device"]').click();
    await searchBox(page).fill("Build VM");
    mock.org("a").events.unshift(mock.event(701, "critical", "Fresh activity", 0));
    await refreshButton(page).click();
    await page.locator('[data-testid="mon-new"]').click();
    const newest = page.locator('button[data-key="siem:701"]');
    await newest.waitFor({ timeout: 6500 });
    assert.equal(await newest.getByTestId("mon-fresh-row").innerText(), "New");
    assert.equal(await newest.evaluate((el) => document.activeElement === el), true);
    assert.equal(await searchBox(page).inputValue(), "");
    assert.equal(await page.locator('[data-filter="all"]').getAttribute("aria-pressed"), "true");
  } finally { await context.close(); }
});

test("S06 a 48-hour response cannot populate the 24-hour summary", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  mock.behaviour.set("/siem/summary", { raw: JSON.stringify({ hours: 48, counts: { attack: {} }, timeline: [] }) });
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.equal(await sourceState(page, "summary"), "error");
    assert.match(await kpi(page, "signals"), /No data available/);
  } finally { await context.close(); }
});

test("S07 collector denial checks the account on both refresh and first load", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    mock.behaviour.set("/collector", { status: 401 });
    mock.behaviour.set("/auth/me", { status: 401 });
    await refreshButton(page).click();
    await page.waitForURL(/\/en\/sign-in/, { timeout: 10_000 });
    await page.goto(web + "/en/monitoring");
    await page.waitForURL(/\/en\/sign-in/, { timeout: 10_000 });
  } finally { await context.close(); }
});

test("S07 a deleted fixture needs explicit confirmation before its policy can be removed", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    const block = page.locator('[data-block="collector"]');
    const save = block.getByRole("button", { name: "Save collector settings" });
    await block.locator("select").first().selectOption("");
    await block.locator("select").nth(1).selectOption("icmp");
    await save.click();
    await page.waitForURL(/result=saved/);
    assert.deepEqual(a.collector.targets, [{ address: "192.0.2.3", protocol: "icmp" }]);
    a.assets = a.assets.filter((asset) => asset.address !== "192.0.2.3");
    await page.goto(web + "/en/monitoring");
    await ready(page);
    const confirm = block.locator('[name="confirmRetired"]');
    assert.ok((await block.innerText()).includes("192.0.2.3"));
    await block.locator('[name="enabled"]').uncheck();
    await save.click();
    assert.equal(await confirm.evaluate((input) => input.validity.valueMissing), true);
    assert.equal(mock.count("/collector", "PUT"), 1);
    await confirm.evaluate((input) => { input.required = false; });
    await save.click();
    await page.waitForURL(/result=error/);
    assert.equal(mock.count("/collector", "PUT"), 1);
    await page.goto(web + "/en/monitoring");
    await ready(page);
    await block.locator('[name="enabled"]').uncheck();
    await confirm.check();
    await save.click();
    await page.waitForURL(/result=saved/);
    assert.deepEqual(a.collector, { enabled: false, targets: [] });
    assert.equal(mock.count("/collector", "PUT"), 2);
  } finally { await context.close(); }
});

test("S04 closure time distinguishes recovery, retirement and unavailable cause", async (t) => {
  if (unavailable) return t.skip(unavailable);
  for (const [kind, label] of [["retired", "Device retired from monitoring"], ["recovered", "Recovered"], ["unknown", "Closed"]]) {
    mock.reset();
    const a = mock.org("a");
    a.audits[IDS.aClosed].at(-1).kind = kind;
    if (kind === "retired") a.alerts.find((row) => row.id === IDS.aClosed).asset_id = null;
    const { context, page } = await open(TOKENS.aAdmin, { path: "/monitoring?alert=" + IDS.aClosed });
    try {
      await page.locator('[data-testid="mon-audit"] li').first().waitFor();
      const term = dialog(page).getByText(label, { exact: true }).and(dialog(page).locator("dt"));
      assert.equal(await term.count(), 1);
      assert.match(await term.locator("..").locator("dd").innerText(), UTC_TEXT);
    } finally { await context.close(); }
  }
});

test("S06 an attack outside the displayed day cannot produce a quiet chart", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  mock.behaviour.set("/siem/summary", { raw: JSON.stringify({ hours: 24, counts: { attack: { critical: 1 } },
    timeline: [{ hour: mock.ago(26 * 60), attacks: 1, severe: 1, problems: 0 }] }) });
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.equal(await page.locator('[data-block="overview"]').getAttribute("data-level"), "critical");
    assert.match(await kpi(page, "severe"), /1/);
    assert.ok(await page.locator('[data-testid="mon-chart-empty"]').isVisible());
  } finally { await context.close(); }
});

test("S09 malformed account confirmation cannot retain denied alerts", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.ok(await alertLink(page, IDS.aOpen).isVisible());
    mock.behaviour.set("/monitoring/alerts", { status: 401 });
    mock.behaviour.set("/auth/me", { raw: "{" });
    await refreshButton(page).click();
    await until(async () => await sourceState(page, "alerts") === "unauthorized", "alert refusal lost");
    await sleep(600);
    assert.equal(await page.locator('[data-block="alerts"] [data-alert]').count(), 0);
    assert.ok((await keys(page)).includes("siem:112"));
    assert.equal(await sourceState(page, "events"), "ok");
    assert.equal(await page.locator('[data-testid="mon-stale"]').count(), 0);
  } finally { await context.close(); }
});

test("S02 real and simulated alerts in one feed keep distinct labels", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  a.system.devices[0].simulated = false;
  a.assets.shift();
  a.alerts[2].asset_id = null;
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.match(await page.locator('[data-kpi="open-alerts"]').innerText(), /Mixed sources/i);
    await page.locator('[data-tab="latest"]').click();
    for (const [id, label] of [[IDS.aOpen, "Real device"], [IDS.aAcked, "Simulation"], [IDS.aClosed, "Unknown source"]]) {
      await page.locator('[data-tab="latest"]').click(); // back to the first page
      await findRow(page, "alert:" + id);
      const row = page.locator('button[data-key="alert:' + id + '"]');
      assert.ok((await row.innerText()).toLowerCase().includes(label.toLowerCase()));
      await row.click();
      assert.ok((await dialog(page).locator("header").innerText()).toLowerCase().includes(label.toLowerCase()));
      await page.keyboard.press("Escape");
      await dialog(page).waitFor({ state: "hidden" });
    }
  } finally { await context.close(); }
});

test("S04 audit confirms closure before manual refresh and prevents acknowledgement", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    const when = mock.ago(0);
    a.alerts[0].resolved_at = when;
    a.audits[IDS.aOpen].push({ kind: "recovered", occurred_at: when });
    await alertLink(page, IDS.aOpen).click();
    await page.locator('[data-testid="mon-audit"] li').nth(1).waitFor();
    assert.equal(await dialog(page).locator("[data-status]").first().getAttribute("data-status"), "resolved");
    assert.equal(await dialog(page).getByRole("button", { name: "Acknowledge", exact: true }).count(), 0);
    assert.match(await dialog(page).locator("dt").filter({ hasText: "Recovered" }).locator("..").locator("dd").innerText(), UTC_TEXT);
    await page.keyboard.press("Escape");
    await dialog(page).waitFor({ state: "hidden" });
    assert.equal(await page.locator('[data-alert="' + IDS.aOpen + '"] form').count(), 0);
    assert.ok(!(await notifications(page)).links.some((link) => link.includes(IDS.aOpen)));
  } finally { await context.close(); }
});

test("S04 old scheduled samples outside the live list are stale in the table and details", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  a.system.devices.shift();
  a.system.truncated = true;
  a.assets[0].observed_at = mock.ago(20);
  a.assets[0].reachable = true;
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    assert.match(await page.locator('[data-block="synthetic-devices"] .device-status').first().innerText(), /Outdated check/);
    await alertLink(page, IDS.aOpen).click();
    await dialog(page).getByText("Outdated check", { exact: true }).waitFor({ timeout: 5000 });
  } finally { await context.close(); }
});

test("S09 alert refusal and recovery request each source exactly once per click", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  const paths = ["/monitoring", "/monitoring/alerts", "/siem/summary", "/siem/events", "/live/system", "/collector"];
  try {
    for (const denied of [true, false]) {
      if (denied) mock.behaviour.set("/monitoring/alerts", { status: 403 });
      else mock.behaviour.clear();
      const before = paths.map((path) => mock.count(path));
      await refreshButton(page).click();
      await until(async () => await sourceState(page, "alerts") === (denied ? "forbidden" : "ok"), "alert access unchanged");
      await sleep(500);
      assert.deepEqual(paths.map((path) => mock.count(path)), before.map((n) => n + 1));
      assert.equal((await notifications(page)).links.length === 0, denied);
    }
  } finally { await context.close(); }
});

test("S04 a delayed poll cannot undo a newer audit closure or restore a notification", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    const before = mock.count("/monitoring/alerts");
    mock.behaviour.set("/live/system", { delayMs: 3000 });
    const poll = page.waitForResponse((r) => r.url().endsWith("/api/monitoring/overview"));
    await refreshButton(page).click();
    await until(() => mock.count("/monitoring/alerts") > before, "list request missing");
    await sleep(150);
    const when = mock.ago(0);
    a.alerts[0].resolved_at = when;
    a.audits[IDS.aOpen].push({ kind: "recovered", occurred_at: when });
    await alertLink(page, IDS.aOpen).click();
    const status = dialog(page).locator("[data-status]").first();
    await until(async () => await status.getAttribute("data-status") === "resolved", "closure missing");
    await poll;
    await sleep(500);
    assert.equal(await status.getAttribute("data-status"), "resolved");
    await page.keyboard.press("Escape");
    await dialog(page).waitFor({ state: "hidden" });
    assert.ok(!(await notifications(page)).links.some((link) => link.includes(IDS.aOpen)));
    assert.equal(firstNumber(await kpi(page, "open-alerts")), 1);
  } finally { await context.close(); }
});

test("S09 a newer scheduled check supersedes a cached live device", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  a.system.devices[1].observed_at = mock.ago(5);
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    mock.behaviour.set("/live/system", { status: 500 });
    a.assets[1].reachable = false;
    a.assets[1].observed_at = mock.ago(1);
    await refreshButton(page).click();
    await until(async () => await sourceState(page, "system") === "error", "system failure missing");
    await alertLink(page, IDS.aAcked).click();
    await dialog(page).getByText("Not answering", { exact: true }).waitFor({ timeout: 5000 });
  } finally { await context.close(); }
});

test("S09 confirming the first role after an outage requests each source once", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  mock.behaviour.set("/monitoring", { status: 500 });
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    const paths = ["/monitoring", "/monitoring/alerts", "/siem/summary", "/siem/events", "/live/system", "/collector"];
    const before = paths.map((path) => mock.count(path));
    mock.behaviour.clear();
    await refreshButton(page).click();
    await until(async () => await sourceState(page, "overview") === "ok", "first role not loaded");
    await sleep(600);
    assert.deepEqual(paths.map((path) => mock.count(path)), before.map((n) => n + 1));
    assert.ok(await page.getByRole("button", { name: "Save schedule" }).isVisible());
  } finally { await context.close(); }
});

test("S07 a notification from the old account cannot forward its alert ID", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    await bell(page).locator("> button").click();
    await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    await bell(page).locator('a[data-notification-id="' + IDS.aOpen + '"]').click();
    await until(async () => (await page.locator("body").innerText()).includes(B_MARKERS[0]), "new session not loaded");
    assert.ok(!mock.hits.some((hit) => hit.token === TOKENS.bViewer && hit.path.includes(IDS.aOpen)));
    assert.equal(await dialog(page).isVisible(), false);
  } finally { await context.close(); }
});

test("S04 fresh audit updates the notification menu while the alert list is offline", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    mock.behaviour.set("/monitoring/alerts", { status: 500 });
    await refreshButton(page).click();
    await until(async () => await sourceState(page, "alerts") === "error", "list did not fail");
    mock.org("a").audits[IDS.aOpen].push({ kind: "recovered", occurred_at: mock.ago(0) });
    await alertLink(page, IDS.aOpen).click();
    await dialog(page).locator('[data-status="resolved"]').waitFor({ timeout: 6000 });
    await page.keyboard.press("Escape");
    await dialog(page).waitFor({ state: "hidden" });
    const links = (await notifications(page)).links;
    assert.ok(!links.some((href) => href.includes(IDS.aOpen)));
    assert.ok(links.some((href) => href.includes(IDS.aAcked)));
  } finally { await context.close(); }
});

test("S07 device and SIEM links discard filters on account changes", async (t) => {
  if (unavailable) return t.skip(unavailable);
  for (const destination of ["siem", "assets"]) {
    mock.reset();
    const { context, page } = await open(TOKENS.aAdmin);
    try {
      if (destination === "siem") await rows(page).first().click();
      else await alertLink(page, IDS.aOpen).click();
      const link = dialog(page).getByRole("link", { name: destination === "siem" ? "Open in SIEM" : "Open device" });
      await link.waitFor();
      const href = await link.getAttribute("href");
      assert.ok(href.includes("?ref=") && !href.includes(IDS.aBuildVm) && !href.includes("198.51.100.7"));
      // Hold the selected URL while the cookie changes. No client preflight can authorize that future load.
      await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
      await link.click();
      await page.waitForURL(web + "/en/" + destination, { timeout: 8000 });
      const hits = mock.hits.filter((hit) => hit.token === TOKENS.bViewer);
      for (const value of [IDS.aBuildVm, "198.51.100.7"]) {
        assert.ok(!hits.some((hit) => (hit.path + hit.query).includes(value)));
        assert.ok(!(await page.locator("input").evaluateAll((inputs) => inputs.map((field) => field.value))).includes(value));
      }
    } finally { await context.close(); }
  }
});

test("S04 a same-session notification loads existing history during an alert list outage", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    await bell(page).locator("> button").click();
    mock.behaviour.set("/monitoring/alerts", { status: 500 });
    await bell(page).locator('a[data-notification-id="' + IDS.aOpen + '"]').click();
    await page.locator('[data-testid="mon-audit"] li').first().waitFor({ timeout: 8000 });
    assert.equal(mock.count("/monitoring/alerts/" + IDS.aOpen + "/events"), 1);
  } finally { await context.close(); }
});

test("S04 notification links open history in a new tab and expire on account change", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    await bell(page).locator("> button").click();
    const link = bell(page).locator('a[data-notification-id="' + IDS.aOpen + '"]');
    const url = await link.getAttribute("href");
    assert.ok(url.includes("?ref=") && !url.includes(IDS.aOpen));
    mock.org("a").alerts.shift();
    const popup = context.waitForEvent("page", { timeout: 8000 });
    await link.click({ button: "middle" });
    const tab = await popup;
    await tab.locator('[data-testid="mon-audit"] li').first().waitFor({ timeout: 8000 });
    assert.equal(mock.count("/monitoring/alerts/" + IDS.aOpen + "/events"), 1);
    await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    const changed = await context.newPage();
    await changed.goto(web + url);
    await ready(changed);
    assert.ok(!changed.url().includes(IDS.aOpen));
    assert.ok(!mock.hits.some((hit) => hit.token === TOKENS.bViewer && (hit.path + hit.query).includes(IDS.aOpen)));
    assert.equal(await dialog(changed).isVisible(), false);
  } finally { await context.close(); }
});

test("S07 the new account displays its healthy blocks when one payload is malformed", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    mock.behaviour.set("/siem/events", { raw: "{}", token: TOKENS.bViewer });
    await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    await refreshButton(page).click();
    await until(async () => await sourceState(page, "events") === "error", "bad source not isolated");
    const content = await page.locator('[data-testid="mon-center"]').innerText();
    for (const marker of A_MARKERS) assert.ok(!content.includes(marker));
    assert.ok(content.includes(B_MARKERS[0]));
  } finally { await context.close(); }
});

test("S07 audit row and incident links opened in a new tab stay bound to the account", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    const audit = alertLink(page, IDS.aOpen);
    const incident = page.locator('[data-alert="' + IDS.aOpen + '"]').getByRole("link", { name: "Open incident" });
    const href = await incident.getAttribute("href");
    assert.ok(href.includes("?ref=") && !href.includes(IDS.aOpen));
    const same = await context.newPage();
    await same.goto(web + href);
    assert.equal(await same.locator('input[name="alert_id"]').inputValue({ timeout: 5000 }), IDS.aOpen);
    await same.close();
    await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
    for (const link of [audit, incident]) {
      const pending = context.waitForEvent("page", { timeout: 8000 });
      await link.click({ button: "middle" });
      const tab = await pending;
      await tab.waitForLoadState();
      assert.ok(!tab.url().includes(IDS.aOpen));
      assert.equal(await tab.locator('input[name="alert_id"],[data-testid="mon-audit"]').count(), 0);
      await tab.close();
    }
    assert.ok(!mock.hits.some((hit) => hit.token === TOKENS.bViewer && (hit.path + hit.query).includes(IDS.aOpen)));
  } finally { await context.close(); }
});

test("S04 alert retains the exact asset link when both device sources are down", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  mock.behaviour.set("/monitoring", { status: 500 });
  mock.behaviour.set("/live/system", { status: 500 });
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    await alertLink(page, IDS.aOpen).click();
    await dialog(page).getByRole("link", { name: "Open device" }).click();
    await until(() => mock.count("/assets/" + IDS.aBuildVm) === 1, "specific asset not requested");
    assert.equal(await page.locator("#selected-asset").innerText({ timeout: 5000 }), "Build VM");
  } finally { await context.close(); }
});

test("S04 a selected event keeps its SIEM filter after leaving the feed", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const a = mock.org("a");
  a.events[0].src_ip = "198.51.100.42";
  const { context, page } = await open(TOKENS.aAdmin, { clock: true });
  try {
    await interval(page).selectOption("30");
    await rows(page).first().click();
    a.events.shift();
    await page.clock.fastForward(30_000);
    await until(async () => !(await keys(page)).includes("siem:112"), "selected row still in feed");
    await dialog(page).getByRole("link", { name: "Open in SIEM" }).click();
    await until(() => mock.hits.some((hit) => hit.path === "/siem/events" && new URLSearchParams(hit.query).get("ip") === "198.51.100.42"), "event filter lost");
  } finally { await context.close(); }
});

test("S07 ordinary selection, legacy alert and acknowledgement remain bound across reloads", async (t) => {
  if (unavailable) return t.skip(unavailable);
  for (const how of ["select", "legacy", "acknowledge"]) {
    mock.reset();
    const path = how === "legacy" ? "/monitoring?alert=" + IDS.aOpen : "/monitoring";
    const { context, page } = await open(TOKENS.aAdmin, { path });
    try {
      if (how === "select") await alertLink(page, IDS.aOpen).click();
      if (how === "acknowledge") {
        await page.locator('[data-alert="' + IDS.aOpen + '"]').getByRole("button", { name: "Acknowledge" }).click();
        await page.waitForURL(/result=acknowledged/, { timeout: 8000 });
      }
      await page.locator('[data-testid="mon-audit"] li').first().waitFor({ timeout: 6000 });
      assert.ok(page.url().includes("ref=") && !page.url().includes(IDS.aOpen), how);
      await page.reload();
      await page.locator('[data-testid="mon-audit"] li').first().waitFor({ timeout: 6000 });
      await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
      await page.reload();
      await until(async () => (await page.locator("body").innerText()).includes(B_MARKERS[0]), "new account not loaded");
      assert.ok(!page.url().includes(IDS.aOpen));
      assert.ok(!(await page.content()).includes(IDS.aOpen));
      assert.ok(!mock.hits.some((hit) => hit.token === TOKENS.bViewer && (hit.path + hit.query).includes(IDS.aOpen)));
      assert.equal(await dialog(page).isVisible(), false);
    } finally { await context.close(); }
  }
});

test("S07 old Status links do not transfer an alert ID on a new tab or reload", async (t) => {
  if (unavailable) return t.skip(unavailable);
  for (const mode of ["easy", "professional", "expert"]) {
    mock.reset();
    mock.behaviour.set("/live/system", { status: 500 });
    for (const asset of mock.org("a").assets) Object.assign(asset, { kind: "server", simulated: true });
    const { context, page } = await open(TOKENS.aAdmin, { mode, path: "/status", wait: false });
    try {
      const link = page.locator('a[href^="/en/monitoring?ref="]').first();
      await link.waitFor({ timeout: 6000 });
      const href = await link.getAttribute("href");
      assert.ok(!href.includes(IDS.aOpen));
      await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
      const tab = await context.newPage();
      await tab.goto(web + href);
      for (let load = 0; load < 2; load++) {
        if (load) await tab.reload();
        await ready(tab);
        assert.ok((await tab.locator("body").innerText()).includes(B_MARKERS[0]));
        for (const id of [IDS.aOpen, IDS.aAcked]) {
          assert.ok(!tab.url().includes(id) && !(await tab.content()).includes(id));
          assert.ok(!mock.hits.some((hit) => hit.token === TOKENS.bViewer && (hit.path + hit.query).includes(id)));
        }
      }
    } finally { await context.close(); }
  }
});

test("S04 detached alert retains acknowledgment on failure and retries an invalid closure", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin, { clock: true });
  try {
    await interval(page).selectOption("30");
    await alertLink(page, IDS.aOpen).click();
    await page.locator('[data-testid="mon-audit"] li').first().waitFor();
    const a = mock.org("a");
    const panel = dialog(page);
    const path = "/monitoring/alerts/" + IDS.aOpen + "/events";
    a.alerts = a.alerts.filter((alert) => alert.id !== IDS.aOpen);
    a.audits[IDS.aOpen].push({ kind: "acknowledged", occurred_at: mock.ago(1) }, { kind: "recovered", occurred_at: "bad" });
    await page.clock.fastForward(30_000);
    await panel.locator('[data-status="acknowledged"]').waitFor({ timeout: 7000 });
    mock.behaviour.set(path, { status: 500 });
    await page.clock.fastForward(30_000);
    await panel.locator('[data-audit="error"]').waitFor({ timeout: 7000 });
    assert.ok(await panel.locator('[data-status="acknowledged"]').isVisible());
    mock.behaviour.clear();
    a.audits[IDS.aOpen].push({ kind: "recovered", occurred_at: mock.ago(0) });
    await page.clock.fastForward(30_000);
    await panel.locator('[data-status="resolved"]').waitFor({ timeout: 7000 });
    assert.equal(mock.count(path), 4);
  } finally { await context.close(); }
});

test("S07 a retained admin summary cannot enable writes after a role downgrade during an outage", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin);
  try {
    const field = page.locator('input[name="interval"]');
    await field.fill("45");
    mock.behaviour.set("/monitoring", { status: 500 });
    mock.behaviour.set("/collector", { raw: JSON.stringify({ role: "viewer", enabled: false, targets: [], devices: [] }) });
    await refreshButton(page).click();
    await until(() => field.isDisabled(), "schedule still writable");
    assert.equal(await field.inputValue(), "45");
    assert.equal(await page.getByRole("button", { name: "Acknowledge", exact: true }).count(), 0);
    assert.equal(await page.getByRole("link", { name: "Open incident", exact: true }).count(), 0);
    await alertLink(page, IDS.aOpen).click();
    assert.deepEqual(await writeControlsIn(dialog(page)), []);
  } finally { await context.close(); }
});

test("S05 the refresh timer cannot race with the post-write server render", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page } = await open(TOKENS.aAdmin, { clock: true });
  try {
    await interval(page).selectOption("30");
    const before = mock.count("/live/system");
    mock.behaviour.set("/collector", { delayMs: 2200 });
    await page.locator('[data-alert="' + IDS.aOpen + '"]').getByRole("button", { name: "Acknowledge" }).click();
    await until(() => mock.count("/live/system") === before + 1, "post-write render did not start");
    await page.clock.fastForward(30_000);
    await sleep(400);
    assert.equal(mock.count("/live/system"), before + 1);
    await dialog(page).locator('[data-status="acknowledged"]').waitFor({ timeout: 8000 });
    mock.behaviour.clear();
    await page.clock.fastForward(30_000);
    await until(() => mock.count("/live/system") === before + 2, "refresh did not resume");
  } finally { await context.close(); }
});

// ---------- Command palette search (Codex QA review 02) ----------

async function palette(t, run) {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  const { context, page, problems } = await open(TOKENS.aAdmin);
  try {
    const input = page.locator("dialog.palette input");
    await until(async () => { await page.keyboard.press("Control+k"); await sleep(150); return await input.count() > 0; }, "the palette did not open");
    const devices = page.locator('#palette-list [id^="palette-asset-"]'), state = page.locator(".palette-state");
    await run({ context, page, input, devices, state, problems });
  } finally { await context.close(); }
}
/** Answers the asset search from the test: per text a delay and a list or a failure. */
const answer = (page, rules) => page.route("**/api/search?*", async (route) => {
  const rule = rules[new URL(route.request().url()).searchParams.get("q")] ?? {};
  if (rule.gate) await rule.gate;
  if (rule.abort) return route.abort("internetdisconnected").catch(() => undefined);
  const response = await route.fetch();
  return route.fulfill({ response, status: rule.status ?? response.status(), ...(rule.json ? { json: rule.json } : {}) }).catch(() => undefined);
});

test("Q02 while B is on its way, nothing of A is shown and Enter opens nothing", async (t) => palette(t, async ({ page, input, devices, state }) => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  await answer(page, { "Core switch": { gate } });
  await input.fill("Build VM");
  await devices.filter({ hasText: "Build VM" }).waitFor();
  const before = page.url();
  await input.fill("Core switch");
  assert.equal(await devices.count(), 0, "A is gone with the first changed letter");
  await page.keyboard.press("Enter");
  assert.equal(await state.getAttribute("data-state"), "searching");
  await sleep(500);
  await page.keyboard.press("Enter");
  await sleep(300);
  assert.equal(page.url(), before, "Enter opened something that was not asked for");
  release();
  await devices.filter({ hasText: "Core switch" }).waitFor();
  assert.deepEqual(await devices.allInnerTexts().then((all) => all.filter((text) => /Build VM/.test(text))), []);
  await page.keyboard.press("Enter");
  await page.waitForURL(/\/assets\?asset=/);
  assert.match(page.url(), new RegExp(mock.org("a").assets.find((row) => row.name === "Core switch").id));
}));

test("Q02 the request of an abandoned text is cancelled and its late answer is ignored", async (t) => palette(t, async ({ page, input, devices }) => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  await answer(page, { "Build VM": { gate } });
  const cancelled = page.waitForEvent("requestfailed", (request) => request.url().includes("q=Build%20VM") && request.url().includes("/api/search"));
  await input.fill("Build VM");
  await page.waitForRequest((request) => request.url().includes("/api/search?q=Build"));
  await input.fill("Core switch");
  await cancelled;
  await devices.filter({ hasText: "Core switch" }).waitFor();
  release();
  await sleep(500);
  assert.equal(await devices.filter({ hasText: "Build VM" }).count(), 0);
  assert.equal(await devices.count(), 1);
}));

test("Q02 a lost connection clears the list, says so, and Retry asks again", async (t) => palette(t, async ({ page, input, devices, state }) => {
  const rules = { "Core switch": { abort: true } };
  await answer(page, rules);
  await input.fill("Build VM");
  await devices.first().waitFor();
  await input.fill("Core switch");
  await page.locator('.palette-state[data-state="network"]').waitFor();
  assert.equal(await devices.count(), 0);
  assert.doesNotMatch(await page.locator("#palette-list").innerText(), /No results/);
  const before = page.url();
  await page.keyboard.press("Enter");
  assert.equal(page.url(), before);
  delete rules["Core switch"];
  await state.getByRole("button", { name: "Retry" }).click();
  await devices.filter({ hasText: "Core switch" }).waitFor();
  assert.equal(await state.count(), 0);
}));

test("Q02 every API failure has its own status and words, never 'No results' and never the API's text", async (t) => palette(t, async ({ page, input, devices }) => {
  const cases = [[{ status: 403 }, 403, "forbidden"], [{ status: 401 }, 401, "signed_out"], [{ status: 503 }, 503, "unavailable"], [{ status: 500 }, 503, "unavailable"], [{ raw: "<html>" }, 502, "invalid"], [{ raw: "{}" }, 502, "invalid"], [{ delayMs: 5600 }, 504, "timeout"]];
  for (const [index, [rule, status, words]] of cases.entries()) {
    mock.behaviour.set("/assets", rule);
    const pending = page.waitForResponse((response) => response.url().includes("/api/search?"));
    await input.fill(`Core switch${index}`);
    const response = await pending;
    assert.equal(response.status(), status, words);
    await page.locator(`.palette-state[data-state="${words}"]`).waitFor();
    const body = await page.evaluate(async () => (await fetch("/api/search?q=Core")).text());
    assert.match(body, /^\{"error":"[a-z_]+"\}$/, "a code only, nothing of the API's own answer");
    assert.equal(await devices.count(), 0);
    assert.doesNotMatch(await page.locator("dialog.palette").innerText(), /No results|mock failure/);
  }
  mock.behaviour.delete("/assets");
}));

test("Q02 a real empty answer is 'No results', without an error", async (t) => palette(t, async ({ page, input, state }) => {
  await input.fill("zzqqxx");
  await page.locator("#palette-list").getByText("No results.").waitFor();
  assert.equal(await state.count(), 0);
}));

test("Q02 the data-set search is bound to the session as well", async (t) => palette(t, async ({ context, page, input }) => {
  await context.addCookies([{ name: "sentinel_session", value: TOKENS.bViewer, url: web, httpOnly: true, sameSite: "Lax" }]);
  mock.behaviour.set("/assets", { delayMs: 1500 });
  const pending = page.waitForResponse((response) => response.url().includes("/api/nz/discover/universal"));
  await input.fill("Build VM");
  assert.equal((await pending).status(), 409);
  await until(async () => (await page.locator("dialog.palette").count()) === 0, "the palette of the old session stayed open");
  assert.equal(mock.count("/discover/universal"), 0);
}));

test("workspace launcher: an unavailable or malformed profile never offers all zones", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  for (const rule of [{ status: 503 }, { raw: "{}" }]) {
    mock.behaviour.set("/iam/me", rule);
    const { context, page, problems } = await open(TOKENS.aViewer, { path: "", wait: false });
    try {
      await page.getByTestId("workspace-unavailable").waitFor();
      assert.equal(await page.locator(".ws-card, .zone-tile, .sidebar .nav-link").count(), 0);
      assert.deepEqual(problems, []);
    } finally { await context.close(); }
  }
});

test("workspace launcher: a restricted member sees only the assigned workspace, including the legacy URL", async (t) => {
  if (unavailable) return t.skip(unavailable);
  mock.reset();
  mock.behaviour.set("/iam/me", { raw: JSON.stringify({
    username: "viewer", role_key: "viewer", workspaces: ["blue"], permissions: { siem: ["view"] },
  }) });
  const { context, page, problems } = await open(TOKENS.bViewer, { path: "", wait: false });
  try {
    for (const path of ["/en", "/en?view=zones"]) {
      await page.goto(web + path);
      await page.locator(".ws-card.ws-blue").waitFor();
      assert.equal(await page.locator(".ws-card, .zone-tile").count(), 1);
    }
    assert.deepEqual(problems, []);
  } finally { await context.close(); }
});
