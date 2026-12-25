import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const password = process.env.SMOKE_PASSWORD;
const username = process.env.SMOKE_USERNAME ?? "smoke-user";
let browser;

// Below 1024px the sidebar is an off-canvas drawer; open it like a user would before using a nav link.
// Theme, and on narrow screens also mode, language and sign-out, live in the account menu of the top bar.
const accountButton = (page) => page.getByRole("button", { name: /^(Profile|Profil|Профиль):/ });
async function viaMenu(page, locator) {
  if (!(await locator.isVisible())) await accountButton(page).click();
  return locator;
}

// Since the three-zone home, the sidebar lists only the current zone's sections. System sections (inventory,
// monitoring, alerts, topology) live in the System status zone, so enter it first when the link is not listed.
const systemZone = /^(System status|Tizim holati|Состояние систем)$/;
async function nav(page, name, options = {}) {
  await page.locator(".topbar").waitFor();
  const openMenu = async () => {
    const menu = page.getByRole("button", { name: /Open navigation|Navigatsiyani ochish/ });
    if (await menu.isVisible()) await menu.click();
  };
  const sidebar = page.locator(".sidebar");
  const link = sidebar.getByRole("link", { name, exact: true, ...options });
  // A closed drawer hides its links from the accessibility tree, so open it and let it settle before looking.
  await openMenu();
  if (!(await link.waitFor({ timeout: 3000 }).then(() => true, () => false))) {
    await sidebar.getByRole("link", { name: systemZone }).first().click();
    await page.waitForURL(/\/(uz|ru|en)\/status$/);
    await page.locator(".topbar").waitFor();
    await openMenu();
  }
  await link.click();
}

before(async () => {
  browser = await chromium.launch({
    executablePath: process.env.BROWSER_BIN || undefined,
  });
});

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
      await (await viaMenu(page, page.getByRole("link", { name: "English" }))).click();
      await page.getByRole("heading", { name: "Infrastructure overview" }).waitFor();
      assert.equal(await page.locator("html").getAttribute("lang"), "en");
      // Zone pages need a session; signed-out visitors are sent to sign in.
      await nav(page, "System status");
      await page.waitForURL(/\/en\/sign-in$/);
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
    await accountButton(page).waitFor();
    assert.ok(await page.getByText(username, { exact: true }).isVisible());
    const session = (await page.context().cookies()).find((cookie) => cookie.name === "sentinel_session");
    assert.equal(session?.httpOnly, true);
    assert.equal(session?.sameSite, "Lax");

    // Russian is a full third locale: the language link, <html lang>, headings and the account menu.
    await (await viaMenu(page, page.getByRole("link", { name: "Русский" }))).click();
    await page.waitForURL(/\/ru$/);
    assert.equal(await page.locator("html").getAttribute("lang"), "ru");
    // Signed in, the home page is the Nazar launcher with the three zones.
    await page.getByRole("heading", { level: 1, name: "Nazar", exact: true }).waitFor();
    await page.getByRole("heading", { level: 2, name: "Требует внимания сейчас" }).waitFor();
    await page.locator(".zone-tile").filter({ hasText: "Состояние систем" }).waitFor();
    await accountButton(page).click();
    assert.ok(await page.getByRole("button", { name: "Выйти" }).isVisible());
    await page.keyboard.press("Escape");

    await (await viaMenu(page, page.getByRole("link", { name: "O‘zbekcha" }))).click();
    await accountButton(page).click();
    await page.getByRole("button", { name: "Chiqish" }).click();
    // "Kirish" is also the "Enter" label on zone tiles, so wait for the signed-out state itself:
    // the account button is gone and the sign-in link is shown.
    await accountButton(page).waitFor({ state: "detached" });
    await page.locator('a[href="/uz/sign-in"]').first().waitFor();
    assert.ok(!(await page.context().cookies()).some((cookie) => cookie.name === "sentinel_session"));
  } finally {
    await page.close();
  }
});

test("authenticated inventory and interactive topology on mobile", { skip: !password }, async () => {
  const page = await browser.newPage({ viewport: { width: 320, height: 900 }, colorScheme: "dark" });
  try {
    await page.goto(web + "/en/assets");
    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await nav(page, "Asset inventory");
    await page.getByRole("heading", { name: "Asset inventory" }).waitFor();
    await page.getByRole("link", { name: "Core switch" }).click();
    await page.getByRole("heading", { name: "Monitoring history" }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    // The live network map: each device is a focusable node named "<name> <address>: <health>".
    await nav(page, "Network topology");
    await page.getByRole("heading", { level: 1, name: "Network map" }).waitFor();
    await page.getByRole("button", { name: /^Core switch 192\.0\.2\.3:/ }).click();
    await page.getByRole("heading", { level: 2, name: "Core switch" }).waitFor();
    await page.getByRole("button", { name: /^Application server 192\.0\.2\.4:/ }).click();
    await page.getByRole("heading", { level: 2, name: "Application server" }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    await (await viaMenu(page, page.getByRole("link", { name: "O‘zbekcha" }))).click();
    await page.getByRole("heading", { level: 1, name: "Tarmoq xaritasi" }).waitFor();
  } finally {
    await page.close();
  }
});

test("mobile monitoring, alert audit and localization", { skip: !password }, async () => {
  const page = await browser.newPage({ viewport: { width: 320, height: 900 }, colorScheme: "dark" });
  try {
    await page.goto(web + "/en/sign-in");
    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await nav(page, "Monitoring", { exact: true });
    await page.getByRole("heading", { name: "Monitoring", exact: true }).waitFor();
    await page.getByText("Simulated data is marked separately.").waitFor();
    await page.getByRole("heading", { name: "Synthetic devices" }).waitFor();
    // The monitoring centre leads with the overall status and its six indicators, then the signal feed.
    await page.getByRole("heading", { name: /^Overall status:/ }).waitFor();
    assert.equal(await page.locator("[data-kpi]").count(), 6);
    await page.getByRole("heading", { name: "Signals", exact: true }).waitFor();
    assert.equal(await page.locator(".refresh-controls").count(), 1, "one refresh control");
    await page.getByRole("button", { name: "Refresh" }).click();
    const alert = page.getByRole("heading", { name: "Alerts", exact: true }).locator("..")
      .getByRole("listitem").filter({ hasText: "Build VM" });
    await alert.getByRole("link", { name: "Audit events" }).click();
    await page.getByRole("heading", { name: "Audit events" }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    // On a phone the details panel takes the whole screen and shows the alert's audit trail.
    const panel = page.locator('[data-testid="mon-details"]');
    await panel.locator('[data-testid="mon-audit"] li').first().waitFor();
    const panelBox = await panel.boundingBox();
    assert.ok(panelBox && Math.round(panelBox.x) === 0 && Math.round(panelBox.width) === 320, "full-screen details on a phone");
    assert.match(page.url(), /[?&]ref=[a-zA-Z0-9_-]{39,460}/);
    const preview = process.env.MONITORING_SCREENSHOT_DIR;
    if (preview) {
      await mkdir(preview, { recursive: true });
      await page.screenshot({ path: join(preview, "monitoring-en.png"), fullPage: true });
    }
    // Escape closes the panel; the page underneath is usable again.
    await page.keyboard.press("Escape");
    await panel.waitFor({ state: "hidden" });
    await (await viaMenu(page, page.getByRole("link", { name: "O‘zbekcha" }))).click();
    await page.getByRole("heading", { name: "Kuzatuv jadvali" }).waitFor();
    await page.getByRole("heading", { name: /^Umumiy holat:/ }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    if (preview) await page.screenshot({ path: join(preview, "monitoring-uz.png"), fullPage: true });
  } finally {
    await page.close();
  }
});

test("collector settings and synthetic status at phone and tablet widths", { skip: !password }, async () => {
  const page = await browser.newPage({ viewport: { width: 320, height: 900 } });
  try {
    await page.goto(web + "/en/sign-in");
    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await nav(page, "Monitoring", { exact: true });
    const section = page.getByRole("heading", { name: "Collector · Simulation" }).locator("..");
    const vm = section.getByRole("listitem").filter({ hasText: "Build VM" });
    await vm.locator("span").filter({ hasText: /SNMPV3/ }).waitFor();
    assert.equal(await vm.getByLabel("Build VM", { exact: true }).inputValue(), "snmpv3");
    assert.ok(await section.getByRole("checkbox").isChecked());
    for (const width of [320, 390, 768]) {
      await page.setViewportSize({ width, height: 900 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    }
    await (await viaMenu(page, page.getByRole("link", { name: "O‘zbekcha" }))).click();
    await page.getByRole("heading", { name: "Collector · Simulyatsiya" }).waitFor();
  } finally { await page.close(); }
});
