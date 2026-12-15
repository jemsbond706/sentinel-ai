import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const password = process.env.SMOKE_PASSWORD;
const username = process.env.SMOKE_USERNAME ?? "smoke-user";
let browser;

before(async () => {
  browser = await chromium.launch({
    executablePath: process.env.BROWSER_BIN || undefined,
  });
});

const api = process.env.API_URL ?? "http://127.0.0.1:8000";
let token;

// One API login shared by the authenticated tests keeps them under the
// per-account login rate limit (10 per minute) that the smoke tests also use.
async function signedInPage(options, path) {
  if (!token) {
    const response = await fetch(api + "/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    assert.equal(response.status, 200);
    token = (await response.json()).access_token;
  }
  const context = await browser.newContext(options);
  await context.addCookies([{ name: "sentinel_session", value: token, url: web, httpOnly: true, sameSite: "Lax" }]);
  const page = await context.newPage();
  page.on("close", () => { context.close().catch(() => {}); });
  await page.goto(web + path);
  return page;
}

after(async () => {
  await browser?.close();
});

for (const width of [320, 375, 768, 1440]) {
  test(`localized dashboard and keyboard navigation at ${width}px`, async () => {
    const page = await browser.newPage({
      viewport: { width, height: 900 },
      colorScheme: width === 375 ? "dark" : "light",
    });
    try {
      await page.goto(web);
      await page.getByRole("heading", { name: "Infratuzilma holati" }).waitFor();
      assert.equal(await page.locator("html").getAttribute("lang"), "uz");
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
      const columns = await page.locator(".metrics").evaluate(
        (element) => getComputedStyle(element).gridTemplateColumns.split(" ").length,
      );
      assert.equal(columns, width < 592 ? 1 : 3);

      await page.keyboard.press("Tab");
      assert.equal(await page.evaluate(() => document.activeElement.textContent), "Asosiy tarkibga o‘tish");
      await page.keyboard.press("Enter");
      assert.equal(await page.evaluate(() => document.activeElement.id), "main");
      await page.getByRole("link", { name: "English" }).click();
      await page.getByRole("heading", { name: "Infrastructure overview" }).waitFor();
      assert.equal(await page.locator("html").getAttribute("lang"), "en");
      await page.getByRole("link", { name: "Connect devices" }).waitFor();
      assert.ok(await page.getByText("Demo data").isVisible());
    } finally {
      await page.close();
    }
  });
}

test("web login, localized session and logout", { skip: !password }, async () => {
  const page = await browser.newPage();
  try {
    await page.goto(web + "/en/sign-in");
    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password").fill("incorrect synthetic password");
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("alert").filter({ hasText: "The username or password is incorrect." }).waitFor();

    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("button", { name: "Sign out" }).waitFor();
    assert.ok(await page.getByText(username, { exact: true }).isVisible());
    const session = (await page.context().cookies()).find((cookie) => cookie.name === "sentinel_session");
    assert.equal(session?.httpOnly, true);
    assert.equal(session?.sameSite, "Lax");

    await page.getByRole("link", { name: "O‘zbekcha" }).click();
    await page.getByRole("button", { name: "Chiqish" }).click();
    await page.getByRole("link", { name: "Kirish" }).waitFor();
    assert.ok(!(await page.context().cookies()).some((cookie) => cookie.name === "sentinel_session"));
  } finally {
    await page.close();
  }
});

test("authenticated inventory and interactive topology on mobile", { skip: !password }, async () => {
  const page = await signedInPage({ viewport: { width: 320, height: 900 }, colorScheme: "dark" }, "/en");
  try {
    await page.getByRole("link", { name: "Assets", exact: true }).click();
    await page.getByRole("heading", { name: "Asset inventory" }).waitFor();
    await page.getByRole("link", { name: "Core switch" }).click();
    await page.getByRole("heading", { name: "Monitoring history" }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    await page.getByRole("link", { name: "Topology", exact: true }).click();
    await page.getByRole("button", { name: /Core switch/ }).click();
    await page.getByRole("button", { name: "Application server", exact: true }).click();
    await page.getByRole("heading", { name: "Application server" }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    await page.getByRole("link", { name: "O‘zbekcha" }).click();
    await page.getByRole("heading", { name: "Tarmoq topologiyasi" }).waitFor();
  } finally {
    await page.close();
  }
});

test("mobile monitoring, alert audit and localization", { skip: !password }, async () => {
  const page = await signedInPage({ viewport: { width: 320, height: 900 }, colorScheme: "dark" }, "/en");
  try {
    await page.getByRole("link", { name: "Monitoring", exact: true }).click();
    await page.getByRole("heading", { name: "Monitoring", exact: true }).waitFor();
    await page.getByText("Live and synthetic devices share one schedule.").waitFor();
    await page.getByRole("heading", { name: "Monitored devices" }).waitFor();
    await page.getByRole("button", { name: "Refresh" }).click();
    const alert = page.getByRole("heading", { name: "Alerts", exact: true }).locator("..")
      .getByRole("listitem").filter({ hasText: "Build VM" });
    await alert.getByRole("link", { name: "Audit events" }).click();
    await page.getByRole("heading", { name: "Audit events" }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    const preview = process.env.MONITORING_SCREENSHOT_DIR;
    if (preview) {
      await mkdir(preview, { recursive: true });
      await page.screenshot({ path: join(preview, "monitoring-en.png"), fullPage: true });
    }
    await page.getByRole("link", { name: "O‘zbekcha" }).click();
    await page.getByRole("heading", { name: "Kuzatuv jadvali" }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    if (preview) await page.screenshot({ path: join(preview, "monitoring-uz.png"), fullPage: true });
  } finally {
    await page.close();
  }
});

test("collector settings and synthetic status at phone and tablet widths", { skip: !password }, async () => {
  const page = await signedInPage({ viewport: { width: 320, height: 900 } }, "/en");
  try {
    await page.getByRole("link", { name: "Monitoring", exact: true }).click();
    const section = page.getByRole("heading", { name: "Collector · Simulation" }).locator("..");
    const vm = section.getByRole("listitem").filter({ hasText: "Build VM" });
    await vm.locator("span").filter({ hasText: /SNMPV3/ }).waitFor();
    assert.equal(await vm.getByLabel("Build VM", { exact: true }).inputValue(), "snmpv3");
    assert.ok(await section.getByRole("checkbox").isChecked());
    for (const width of [320, 390, 768]) {
      await page.setViewportSize({ width, height: 900 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    }
    await page.getByRole("link", { name: "O‘zbekcha" }).click();
    await page.getByRole("heading", { name: "Collector · Simulyatsiya" }).waitFor();
  } finally { await page.close(); }
});

test("connect devices, network approval and live topology on phone", { skip: !password }, async () => {
  const page = await signedInPage({ viewport: { width: 320, height: 900 }, colorScheme: "dark" }, "/en");
  try {
    await page.getByRole("link", { name: "Connect devices" }).click();
    await page.getByRole("heading", { name: "1. Approved networks" }).waitFor();
    const networks = page.locator("#networks");
    await networks.getByLabel("Range (CIDR)").fill("8.8.8.0/24");
    await networks.getByRole("button", { name: "Add" }).click();
    await page.getByRole("alert").filter({ hasText: "Public ranges are disabled" }).waitFor();
    await networks.getByLabel("Name").fill("Browser lab");
    await networks.getByLabel("Range (CIDR)").fill("10.251.0.0/24");
    await networks.getByRole("button", { name: "Add" }).click();
    await page.getByRole("status").filter({ hasText: "Saved." }).waitFor();
    await networks.getByText("10.251.0.0/24").waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    await page.getByRole("heading", { name: "5. Forward syslog" }).waitFor();
    await page.getByText("Fortinet FortiGate").click();
    await page.getByText("config log syslogd setting").waitFor();
    await networks.getByRole("listitem").filter({ hasText: "10.251.0.0/24" }).getByRole("button", { name: "Remove" }).click();
    await page.getByRole("status").filter({ hasText: "Saved." }).waitFor();
    await page.getByRole("link", { name: "Logs", exact: true }).click();
    await page.getByRole("heading", { name: "Logs", exact: true }).waitFor();
    await page.getByRole("link", { name: "O‘zbekcha" }).click();
    await page.getByRole("heading", { name: "Loglar", exact: true }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  } finally { await page.close(); }
});

test("security center: threat map, SOC incident with AI explanation, attack surface", { skip: !password }, async () => {
  const page = await signedInPage({ viewport: { width: 1280, height: 900 }, colorScheme: "dark" }, "/en/map?demo=1");
  try {
    await page.getByRole("heading", { name: "Threat map" }).waitFor();
    await page.getByText("Demo mode", { exact: true }).waitFor();
    await page.waitForFunction(() => document.querySelectorAll(".event-feed li").length > 2, null, { timeout: 15000 });
    await page.getByRole("button", { name: "Globe" }).click();
    assert.equal(await page.getByRole("button", { name: "Globe" }).getAttribute("aria-pressed"), "true");
    await page.getByRole("link", { name: "Blue team · SOC" }).click();
    await page.getByRole("heading", { name: "Incidents" }).waitFor();
    await page.locator(".incident-list a").first().click();
    await page.getByRole("button", { name: "Explain with AI" }).click();
    await page.getByText("What happened").first().waitFor();
    await page.getByRole("link", { name: "Red team · Attack surface" }).click();
    await page.getByRole("heading", { name: "MITRE ATT&CK coverage" }).waitFor();
    await page.setViewportSize({ width: 320, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    await page.getByRole("link", { name: "O‘zbekcha" }).click();
    await page.getByRole("heading", { name: "Red team · Hujum yuzasi" }).waitFor();
  } finally { await page.close(); }
});
