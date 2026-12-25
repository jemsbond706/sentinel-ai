import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const password = process.env.SMOKE_PASSWORD;
const shots = process.env.UI_SCREENSHOT_DIR;
const skip = !password;
const titles = { easy: "Your IT at a glance", professional: "Infrastructure overview", expert: "Cyber command center" };
const names = { easy: "Easy", professional: "Professional", expert: "Expert" };
const themes = {
  "cyber-dark": "Cyber Dark", "cyber-blue": "Cyber Blue", "cyber-green": "Cyber Green", "cyber-purple": "Cyber Purple",
  graphite: "Graphite", "enterprise-light": "Enterprise Light", "oled-black": "OLED Black", "command-center": "Command Center",
  cyberpunk: "Cyberpunk Neon",
};
let browser;

before(async () => { browser = await chromium.launch({ executablePath: process.env.BROWSER_BIN || undefined }); });
after(async () => { await browser?.close(); });

// The API allows 10 logins per account per minute (a security control we must not loosen), so each
// account signs in once through the real form and every test reuses that browser session state.
const states = new Map();
async function signedInState(username) {
  if (!states.has(username)) {
    states.set(username, (async () => {
      const context = await browser.newContext();
      const page = await context.newPage();
      await page.goto(web + "/en/sign-in");
      await page.getByLabel("Username").fill(username);
      await page.getByLabel("Password").fill(password);
      await page.getByRole("button", { name: "Sign in" }).click();
      await accountButton(page).waitFor();
      const state = await context.storageState();
      await context.close();
      return state;
    })());
  }
  return states.get(username);
}

async function session(username, viewport = { width: 1440, height: 900 }, colorScheme = "dark") {
  const context = await browser.newContext({ viewport, colorScheme, storageState: await signedInState(username) });
  const page = await context.newPage();
  const problems = [];
  page.on("pageerror", (error) => problems.push("pageerror: " + error.message));
  page.on("console", (message) => { if (message.type() === "error") problems.push("console: " + message.text()); });
  // The mode-specific dashboards live on Systems status (under the zone heading, so they are level 2);
  // the home page is the same Nazar launcher in every mode.
  await page.goto(web + "/en/status");
  await accountButton(page).waitFor();
  return { context, page, problems };
}

// Theme, and on narrow screens also mode, language and sign-out, live in the account menu of the top bar.
const accountButton = (page) => page.getByRole("button", { name: /^(Profile|Profil|Профиль):/ });
async function viaMenu(page, locator) {
  if (!(await locator.isVisible())) await accountButton(page).click();
  return locator;
}
const closeMenu = (page) => page.keyboard.press("Escape");
const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
const pickMode = async (page, mode) => {
  await (await viaMenu(page, page.getByRole("radio", { name: names[mode] }))).click();
  await closeMenu(page);
  await page.getByRole("heading", { level: 2, name: titles[mode] }).waitFor();
};

test("experience modes switch instantly, persist across reloads and keep the session", { skip }, async () => {
  const { context, page, problems } = await session("smoke-user");
  try {
    for (const mode of ["easy", "expert", "professional"]) {
      await pickMode(page, mode);
      assert.equal(await page.locator("html").getAttribute("data-mode"), mode);
      await page.reload();
      await page.getByRole("heading", { level: 2, name: titles[mode] }).waitFor();
      await accountButton(page).click();
      assert.equal(await page.getByRole("radio", { name: names[mode] }).getAttribute("aria-checked"), "true");
      await closeMenu(page);
    }
    assert.deepEqual(problems, []);
  } finally { await context.close(); }
});

test("modes expose distinct, honestly labelled content", { skip }, async () => {
  const { context, page } = await session("smoke-user");
  try {
    await pickMode(page, "easy");
    await page.getByRole("link", { name: "Download report" }).waitFor();
    // Since live dashboards, Easy mode shows the computed security posture instead of a "not connected" notice.
    await page.getByRole("heading", { name: "Security posture" }).first().waitFor();
    await pickMode(page, "expert");
    await page.getByRole("heading", { name: "MITRE ATT&CK coverage" }).waitFor();
    // Live widgets: MITRE coverage is computed from incidents, and simulated data carries a "synthetic" chip.
    await page.getByText(/No incident is tagged with an ATT&CK technique yet|techniques seen on incidents/).first().waitFor();
    assert.ok(await page.locator(".chip.synthetic").first().isVisible());
    assert.ok(await page.getByText("Every device and check in this environment is simulated").isVisible());
    await pickMode(page, "professional");
    // Professional leads with live device availability (CPU/memory appear only when Prometheus is connected).
    await page.getByRole("heading", { name: "Device availability" }).first().waitFor();
  } finally { await context.close(); }
});

test("all nine themes apply, persist and never overflow", { skip }, async () => {
  const { context, page, problems } = await session("smoke-user");
  const seen = new Set();
  try {
    for (const [id, label] of Object.entries(themes)) {
      await (await viaMenu(page, page.getByLabel("Theme"))).selectOption({ label });
      await closeMenu(page);
      await page.waitForFunction((theme) => document.documentElement.dataset.theme === theme, id);
      seen.add(await page.evaluate(() => getComputedStyle(document.body).backgroundColor));
      assert.equal(await overflow(page), 0, id);
      if (shots) {
        await mkdir(shots, { recursive: true });
        await page.screenshot({ path: join(shots, `theme-${id}.png`) });
      }
    }
    assert.ok(seen.size >= 8, "themes should produce distinct backgrounds");
    await (await viaMenu(page, page.getByLabel("Theme"))).selectOption({ label: "Graphite" });
      await closeMenu(page);
    await page.waitForTimeout(400);
    await page.reload();
    assert.equal(await page.locator("html").getAttribute("data-theme"), "graphite");
    assert.deepEqual(problems, []);
  } finally { await context.close(); }
});

test("no horizontal overflow in any mode across supported resolutions", { skip }, async () => {
  const { context, page } = await session("smoke-user");
  try {
    for (const mode of ["easy", "professional", "expert"]) {
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto(web + "/en/status");
      await pickMode(page, mode);
      for (const [width, height] of [[320, 700], [375, 812], [768, 1024], [1366, 768], [1920, 1080], [2560, 1440]]) {
        await page.setViewportSize({ width, height });
        for (const path of ["/en", "/en/status", "/en/alerts", "/en/operations", "/en/blue", "/en/red", "/en/ai", "/en/webscan", "/en/siem", "/en/hunting?q=flood", "/en/integrations?ip=45.155.205.233", "/en/agents", "/en/configs", "/en/integrations?ip=45.155.205.233", "/en/account/telegram", "/en/assets", "/en/topology", "/en/monitoring"]) {
          await page.goto(web + path);
          await page.locator("main#main").waitFor();
          assert.ok((await overflow(page)) <= 0, `${mode} ${path} at ${width}px overflows`);
        }
      }
    }
  } finally { await context.close(); }
});

test("workspace menus, recent links and Ctrl+K stay scoped until returning home", { skip }, async () => {
  const { context, page } = await session("smoke-user");
  try {
    // Seed on the destination document before React mounts. The outgoing status page may
    // still be hydrating and writing its own recent links when session() returns.
    await page.addInitScript(() => {
      if (location.pathname !== "/en/blue") return;
      localStorage.setItem("sentinel.favorites", JSON.stringify(["assets", "siem"]));
      localStorage.setItem("sentinel.recent", JSON.stringify(["assets", "siem"]));
    });
    await page.goto(web + "/en/blue");
    const sidebar = page.locator(".sidebar");
    await sidebar.locator('.nav-recent a[href="/en/siem"]').waitFor({ state: "attached" });
    await sidebar.locator('.star[aria-pressed="true"]').first().waitFor({ state: "attached" });
    assert.equal(await sidebar.locator('a[href="/en/assets"]').count(), 0);
    const filter = sidebar.locator(".nav-search input");
    await filter.fill("Asset inventory");
    await sidebar.locator(".nav-empty").waitFor();
    assert.equal(await sidebar.locator('a[href="/en/assets"]').count(), 0);
    await filter.fill("");
    const requests = [];
    page.on("request", request => {
      if (new URL(request.url()).pathname === "/api/search") requests.push("inventory");
    });
    await page.keyboard.press("Control+k");
    const palette = page.locator("dialog.palette");
    await palette.getByRole("combobox").fill("Asset inventory");
    await palette.locator(".palette-empty").waitFor();
    assert.equal(await palette.getByRole("option").count(), 0);
    // Keep the search open beyond the device debounce interval.
    await page.waitForTimeout(450);
    assert.deepEqual(requests, []);
    await page.keyboard.press("Escape");
    await page.locator(".crumb-home").click();
    await page.locator(".zone-tiles").waitFor();
    await page.keyboard.press("Control+k");
    await palette.getByRole("combobox").fill("core");
    await palette.getByRole("option", { name: /Core switch/ }).waitFor();
    assert.ok(requests.length > 0);
  } finally { await context.close(); }
});

test("command palette: Ctrl+K, search, keyboard navigation, Esc", { skip }, async () => {
  const { context, page } = await session("smoke-user");
  try {
    // The shortcut handler attaches on hydration; retry until the client shell is interactive.
    const dialog = page.getByRole("dialog", { name: "Command palette" });
    for (let attempt = 0; attempt < 20 && !(await dialog.isVisible()); attempt += 1) {
      await page.keyboard.press("Control+k");
      await dialog.waitFor({ timeout: 1000 }).catch(() => {});
    }
    await dialog.waitFor();
    await page.keyboard.type("core");
    await dialog.getByRole("option", { name: /Core switch/ }).waitFor();
    await page.keyboard.press("Escape");
    await dialog.waitFor({ state: "hidden" });
    await page.keyboard.press("Control+k");
    await page.keyboard.type("monitoring");
    await page.keyboard.press("Enter");
    await page.waitForURL(/\/en\/monitoring$/, { waitUntil: "commit" });
  } finally { await context.close(); }
});

test("viewer role stays read-only in Expert mode and API proxies reject anonymous callers", { skip }, async () => {
  const { context, page } = await session("smoke-viewer");
  try {
    await pickMode(page, "expert");
    assert.ok(await page.locator(".chip.role").filter({ hasText: "Viewer" }).isVisible());
    await page.goto(web + "/en/monitoring");
    await page.getByRole("heading", { name: "Check schedule" }).waitFor();
    assert.equal(await page.getByRole("button", { name: "Save schedule" }).count(), 0);
    // The monitoring centre gives a viewer the same picture and no write control at all, in every mode.
    for (const mode of ["easy", "professional", "expert"]) {
      await page.goto(web + "/en/status");
      await pickMode(page, mode);
      await page.goto(web + "/en/monitoring");
      await page.getByRole("heading", { name: /^Overall status:/ }).waitFor();
      for (const name of ["Save schedule", "Acknowledge", "Save collector settings"]) {
        assert.equal(await page.getByRole("button", { name }).count(), 0, `${mode}: ${name}`);
      }
      assert.equal(await page.getByRole("link", { name: "Open incident" }).count(), 0, mode);
    }
  } finally { await context.close(); }
  const anonymousReport = await fetch(web + "/api/report?locale=en", { redirect: "manual" });
  assert.equal(anonymousReport.status, 401);
  const anonymousSearch = await fetch(web + "/api/search?q=core");
  assert.deepEqual(await anonymousSearch.json(), []);
});

test("one-click report downloads live data for the signed-in organization only", { skip }, async () => {
  const { context, page } = await session("smoke-user");
  try {
    await pickMode(page, "easy");
    const download = page.waitForEvent("download");
    await page.getByRole("link", { name: "Download report" }).click();
    const file = await download;
    assert.match(file.suggestedFilename(), /^sentinel-report-\d{4}-\d{2}-\d{2}\.md$/);
    const text = await (await import("node:fs/promises")).readFile(await file.path(), "utf8");
    assert.match(text, /# Nazar status report/);
    assert.match(text, /simulated/);
  } finally { await context.close(); }
});

test("Uzbek localization of shell and dashboards", { skip }, async () => {
  const { context, page } = await session("smoke-user");
  try {
    await page.goto(web + "/uz/status");
    await (await viaMenu(page, page.getByRole("radio", { name: "Oddiy" }))).click();
    await closeMenu(page);
    await page.getByRole("heading", { level: 2, name: "IT holatingiz bir qarashda" }).waitFor();
    await (await viaMenu(page, page.getByRole("radio", { name: "Ekspert" }))).click();
    await closeMenu(page);
    await page.getByRole("heading", { level: 2, name: "Kiber boshqaruv markazi" }).waitFor();
  } finally { await context.close(); }
});

test("screenshots", { skip: skip || !shots }, async () => {
  await mkdir(shots, { recursive: true });
  const { context, page } = await session("smoke-user", { width: 1440, height: 900 });
  try {
    for (const mode of ["easy", "professional", "expert"]) {
      await pickMode(page, mode);
      await (await viaMenu(page, page.getByLabel("Theme"))).selectOption({ label: "Cyber Dark" });
      await closeMenu(page);
      await page.waitForTimeout(300);
      await page.screenshot({ path: join(shots, `mode-${mode}.png`), fullPage: true });
    }
    await page.getByRole("button", { name: "AI Copilot", exact: true }).click();
    await page.getByRole("complementary", { name: "AI Copilot" }).waitFor();
    await page.screenshot({ path: join(shots, "copilot.png") });
    await page.getByRole("button", { name: "AI Copilot", exact: true }).click();
    await page.getByRole("button", { name: "Search devices, pages, commands… Ctrl K" }).click();
    await page.keyboard.type("core");
    await page.waitForTimeout(700);
    await page.screenshot({ path: join(shots, "command-palette.png") });
    await page.keyboard.press("Escape");
    await page.setViewportSize({ width: 375, height: 812 });
    await pickMode(page, "expert");
    await page.screenshot({ path: join(shots, "mobile-expert.png"), fullPage: true });
    await pickMode(page, "easy");
    await page.screenshot({ path: join(shots, "mobile-easy.png"), fullPage: true });
    await (await viaMenu(page, page.getByLabel("Theme"))).selectOption({ label: "Enterprise Light" });
      await closeMenu(page);
    await page.waitForTimeout(300);
    await pickMode(page, "professional");
    await page.screenshot({ path: join(shots, "mobile-professional-light.png"), fullPage: true });
    await page.setViewportSize({ width: 2560, height: 1440 });
    await (await viaMenu(page, page.getByLabel("Theme"))).selectOption({ label: "Command Center" });
      await closeMenu(page);
    await pickMode(page, "expert");
    await page.waitForTimeout(300);
    await page.screenshot({ path: join(shots, "wall-display-command-center.png") });
  } finally { await context.close(); }
});

test("the experience mode assigned with the credentials opens at sign-in and is cleared at sign-out", { skip: skip || !process.env.SMOKE_EASY }, async () => {
  // smoke-easy is created with `create-user --mode easy`; a fresh browser has no mode cookie of its own.
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  try {
    await page.goto(web + "/en/sign-in");
    await page.getByLabel("Username").fill("smoke-easy");
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    // Sign-in lands on the Nazar home; the assigned mode shapes Systems status.
    await page.waitForURL(web + "/en");
    await page.getByRole("heading", { level: 1, name: "Nazar", exact: true }).waitFor();
    await page.goto(web + "/en/status");
    await page.getByRole("heading", { level: 2, name: titles.easy }).waitFor();
    assert.equal((await context.cookies()).find((c) => c.name === "sentinel_mode")?.value, "easy");
    assert.equal(await accountButton(page).locator(".mode-chip").getAttribute("title"), "Easy", "mode shown on the account button");

    // Switching in this browser is the person's own choice and survives a reload.
    await pickMode(page, "expert");
    await page.reload();
    await page.getByRole("heading", { level: 2, name: titles.expert }).waitFor();

    await accountButton(page).click();
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("link", { name: "Sign in" }).waitFor();
    assert.equal((await context.cookies()).find((c) => c.name === "sentinel_mode"), undefined);
  } finally { await context.close(); }
});

test("Nazar home: four zones, each opens its sections and leads back home", { skip }, async () => {
  const { context, page, problems } = await session("smoke-user");
  try {
    await page.goto(web + "/uz");
    await page.getByRole("heading", { level: 1, name: "Nazar", exact: true }).waitFor();
    assert.equal(await page.locator(".zone-tile").count(), 4);
    assert.equal(await page.locator(".zone-tile button, .zone-tile-go").count(), 0);
    assert.doesNotMatch(await page.locator(".zone-tiles").innerText(), /\bKirish\b/);
    const zones = [["Tizim holati", "/uz/status"], ["Blue Team", "/uz/blue"], ["Red Team", "/uz/red"], ["AI markazi", "/uz/ai"]];
    for (const [title, path] of zones) {
      await page.goto(web + "/uz");
      await page.locator(".zone-tile").filter({ hasText: title }).click();
      await page.waitForURL(web + path);
      // Entering a zone shows its sections as cards (wait: the zone page streams in after navigation),
      // and the sidebar lists only this zone.
      await page.locator(".section-card").first().waitFor();
      assert.ok(await page.locator(".section-card").count() > 0, `${title} shows its sections`);
      assert.equal(await page.locator(".zone-switch a").count(), 1);
      const zoneTab = page.getByRole("navigation", { name: "Zonalar" }).locator('[aria-current="true"]');
      assert.equal((await zoneTab.textContent()).trim(), title);
      const crumbs = page.getByRole("navigation", { name: "Bosh sahifa" });
      assert.ok((await crumbs.textContent()).includes(title), `breadcrumb names ${title}`);
      await crumbs.getByRole("link", { name: "Bosh sahifa" }).click();
      await page.waitForURL(web + "/uz");
    }
    // Blue sections are not listed inside the System zone, and a section page shows its zone in the breadcrumbs.
    await page.goto(web + "/uz/status");
    assert.equal(await page.locator(".sidebar").getByRole("link", { name: "SIEM hodisalari" }).count(), 0);
    await page.locator(".section-card").filter({ hasText: "Qurilmalar inventari" }).click();
    await page.waitForURL(/\/uz\/assets$/);
    assert.ok((await page.getByRole("navigation", { name: "Bosh sahifa" }).textContent()).includes("Tizim holati"));
    // AI pages belong to the AI zone: the zone tab stays highlighted, so the frame never changes shape.
    await page.goto(web + "/uz/knowledge");
    assert.equal((await page.getByRole("navigation", { name: "Zonalar" }).locator('[aria-current="true"]').textContent()).trim(), "AI markazi");
    // Phone: every tile visible without horizontal scrolling, tiles stacked.
    await page.setViewportSize({ width: 360, height: 760 });
    await page.goto(web + "/uz");
    await page.getByRole("heading", { level: 1, name: "Nazar", exact: true }).waitFor();
    assert.ok((await overflow(page)) <= 0, "home overflows at 360px");
    for (const tile of await page.locator(".zone-tile").all()) {
      const box = await tile.boundingBox();
      assert.ok(box && box.x >= 0 && box.x + box.width <= 360, "tile inside the viewport");
    }
    assert.deepEqual(problems, []);
  } finally { await context.close(); }
});
