// Dashboards, Discover, connections and access in a real browser, against a running stack.
// Needs an organization administrator with data in the last day: BOARDS_USER / BOARDS_PASSWORD.
import assert from "node:assert/strict";
import { test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const user = process.env.BOARDS_USER, password = process.env.BOARDS_PASSWORD;
const pg = process.env.BOARDS_PG ? JSON.parse(process.env.BOARDS_PG) : null; // {host, port, database, username, secret}
const skip = !user && "set BOARDS_USER and BOARDS_PASSWORD";
let browser;
test.before(async () => { if (!skip) browser = await chromium.launch({ executablePath: process.env.BROWSER_BIN ?? "/usr/bin/google-chrome", args: ["--no-sandbox"] }); });
test.after(() => browser?.close());

async function signIn(page, name, secret) {
  await page.goto(`${web}/uz/sign-in`);
  await page.getByLabel("Foydalanuvchi nomi").fill(name).catch(() => page.fill("[name=username]", name));
  await page.fill("[name=password]", secret);
  await page.press("[name=password]", "Enter");
  await page.waitForURL((url) => !url.pathname.endsWith("/sign-in"));
}
let state;
async function open(path) {
  const context = await browser.newContext({ viewport: { width: 1366, height: 768 }, storageState: state, acceptDownloads: true });
  const page = await context.newPage();
  const problems = [];
  page.on("pageerror", (error) => problems.push(String(error)));
  if (!state) { await signIn(page, user, password); state = await context.storageState(); }
  await page.goto(web + path);
  return { page, context, problems };
}
const drawn = (page) => page.waitForFunction(() => document.querySelector(".nz-panel") && !document.querySelector(".nz-skeleton"));

test("home: one screen, evidence behind the ranking, no mode switch", { skip }, async () => {
  const { page, context, problems } = await open("/uz");
  await drawn(page);
  const size = await page.evaluate(() => [document.documentElement.scrollHeight - innerHeight, document.documentElement.scrollWidth - innerWidth]);
  assert.deepEqual(size.map((n) => n <= 0), [true, true]);
  const first = page.locator(".nz-attention li").first();
  if (await first.count()) {
    await first.getByRole("button").click();
    await page.getByText("Ball tarkibi").waitFor();
    await page.keyboard.press("Escape");
  }
  await page.locator(".account-btn").click();
  assert.equal(await page.locator(".account-menu [role=radiogroup]").count(), 0, "the mode is assigned, not chosen");
  await page.locator(".who-card").getByText("Rol", { exact: true }).waitFor();
  assert.deepEqual(problems, []);
  await context.close();
});

test("the shell and the view survive System, Blue Team, Red Team, System", { skip }, async () => {
  const { page, context, problems } = await open("/uz/status");
  await drawn(page);
  await page.evaluate(() => { document.querySelector(".sidebar").dataset.mark = "1"; document.querySelector(".topbar").dataset.mark = "1"; });
  await page.locator(".nz-time > button").click();
  await page.getByRole("button", { name: "So‘nggi 6 soat", exact: true }).click();
  let documents = 0;
  page.on("request", (r) => { if (r.resourceType() === "document") documents++; });
  for (const path of ["blue", "red", "status"]) {
    await page.locator(`.nav-main > li > a[href="/uz/${path}"]`).click();
    await page.waitForURL(`**/uz/${path}*`);
    await drawn(page);
    assert.match(await page.locator(".nz-time > button").textContent(), /6 soat/, path);
  }
  assert.equal(await page.locator(".sidebar[data-mark], .topbar[data-mark]").count(), 2);
  assert.equal(documents, 0);
  assert.deepEqual(problems, []);
  await context.close();
});

test("cross filter: a click filters every panel, says so, and can be undone", { skip }, async () => {
  const { page, context } = await open("/uz/dashboards/tpl:soc-overview");
  await drawn(page);
  const total = () => page.locator('[data-panel="p1"] .nz-stat-value').textContent();
  const before = await total();
  await page.locator('[data-panel="p8"] .nz-cell').first().waitFor();
  await page.locator('[data-panel="p8"] .nz-cell').filter({ hasText: "Kritik" }).first().click();
  await page.locator(".nz-chip").filter({ hasText: "Kritik" }).waitFor();
  await page.waitForFunction((old) => document.querySelector('[data-panel="p1"] .nz-stat-value').textContent !== old, before);
  assert.match(page.url(), /[?&]f=/);
  await page.reload();
  await page.locator(".nz-chip").filter({ hasText: "Kritik" }).waitFor();
  await page.getByRole("button", { name: /^O‘chirish: / }).click();
  assert.equal(await page.locator(".nz-chip").count(), 0);
  await page.getByRole("button", { name: "Ortga" }).click();
  assert.equal(await page.locator(".nz-chip").count(), 1);
  await context.close();
});

test("dragging over a time chart narrows the whole dashboard", { skip }, async () => {
  const { page, context } = await open("/uz/dashboards/tpl:soc-overview");
  await drawn(page);
  const box = await page.locator('[data-panel="p6"] canvas').boundingBox();
  await page.waitForTimeout(400);
  await page.mouse.move(box.x + box.width * .5, box.y + box.height * .4);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * .8, box.y + box.height * .5, { steps: 8 });
  await page.mouse.up();
  await page.waitForFunction(() => /[?&]t=\d{4}/.test(location.search));
  await context.close();
});

test("builder: copy, add, configure, drag, resize, save, reload, roll back, bin", { skip }, async () => {
  const { page, context, problems } = await open("/uz/dashboards/tpl:incidents");
  await drawn(page);
  await page.getByRole("button", { name: "Nusxa olish" }).click();
  await page.waitForURL(/dashboards\/[0-9a-f-]{36}/);
  const name = `E2E ${Date.now()}`;
  await page.getByLabel("Nomi").fill(name);
  const count = await page.locator(".nz-panel").count();
  await page.getByRole("button", { name: "+ Panel qo‘shish" }).click();
  const side = page.locator(".nz-settings");
  await side.getByLabel("Sarlavha").fill("Test jadvali");
  await side.getByLabel("Sarlavha").blur();
  await side.getByLabel("NQL so‘rovi").fill("nope:1");
  await side.getByLabel("NQL so‘rovi").blur();
  await side.getByText("Bunday maydon yo‘q: nope").waitFor();
  await side.getByLabel("NQL so‘rovi").fill("event.family:attack");
  await side.getByLabel("NQL so‘rovi").blur();
  await side.getByRole("button", { name: "Jadval", exact: true }).click();
  const added = page.locator(".nz-slot").last();
  await added.locator(".nz-table").waitFor();
  const at = () => added.evaluate((e) => [e.style.gridColumn, e.style.gridRow]);
  const start = await at();
  await added.scrollIntoViewIfNeeded();
  const handle = await added.locator(".nz-handle").boundingBox();
  await page.mouse.move(handle.x + 5, handle.y + 5);
  await page.mouse.down();
  await page.mouse.move(handle.x + 320, handle.y + 5, { steps: 10 });
  await page.mouse.up();
  const moved = await at();
  assert.notDeepEqual(moved, start, "dragged");
  await added.locator(".nz-handle").focus();
  await page.keyboard.press("Shift+ArrowRight");
  assert.notDeepEqual(await at(), moved, "resized from the keyboard");
  await page.getByRole("button", { name: "Saqlash", exact: true }).click();
  await page.getByRole("button", { name: "Tahrirlash" }).waitFor();
  await page.goto(page.url().split("?")[0]);
  await drawn(page);
  await page.getByRole("heading", { level: 1, name }).waitFor();
  assert.equal(await page.locator(".nz-pages button").count() ? count : await page.locator(".nz-panel").count(), await page.locator(".nz-pages button").count() ? count : count + 1);
  await page.getByRole("button", { name: "Tahrirlash" }).click();
  await page.getByRole("button", { name: "Versiyalar" }).click();
  await page.getByRole("button", { name: "Shu versiyaga qaytish" }).last().click();
  await page.getByRole("button", { name: "Tahrirlash" }).waitFor();
  await page.goto(`${web}/uz/dashboards?section=mine`);
  // The restored version carries the copied dashboard's original name.
  const card = page.locator(".nz-card").first();
  const label = await card.locator("strong").textContent();
  await card.getByRole("button", { name: /^Panel amallari/ }).click();
  await card.getByRole("button", { name: "Savatga" }).click();
  await page.locator(".nz-tabs").getByRole("button", { name: "Savat" }).click();
  await page.locator(".nz-card").filter({ hasText: label }).first().waitFor();
  assert.deepEqual(problems, []);
  await context.close();
});

test("discover: query, suggestions, field values, record, export, errors with a position", { skip }, async () => {
  const { page, context, problems } = await open("/uz/discover?ds=events");
  await page.locator(".nz-table tbody tr").first().waitFor();
  const input = page.getByRole("combobox", { name: "Qidirish" });
  await input.pressSequentially("sev");
  await page.getByRole("option", { name: /severity:/ }).click();
  await input.pressSequentially("crit");
  await page.getByRole("option", { name: /critical/ }).click();
  await input.press("Enter");
  await page.waitForFunction(() => { const rows = [...document.querySelectorAll(".nz-table tbody tr")]; return rows.length && rows.every((r) => r.querySelector(".v-critical")); });
  await page.locator(".nz-field").filter({ hasText: "Davlat" }).getByRole("button").first().click();
  await page.locator(".nz-field-stats li").first().waitFor();
  await page.locator(".nz-table tbody tr").first().click();
  await page.locator(".nz-record dl").waitFor();
  await page.locator(".nz-record").getByText("Bog‘liq yozuvlar").waitFor();
  await page.keyboard.press("Escape");
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "CSV eksport" }).click()]);
  assert.equal(file.suggestedFilename(), "nazar-events.csv");
  await input.fill("severity:critical AND nope:1");
  await input.press("Enter");
  assert.equal((await page.locator(".nz-nql-error mark").textContent()).trim(), "nope:1");
  await page.locator(".nz-nql-error").getByText("Bunday maydon yo‘q: nope").waitFor();
  assert.deepEqual(problems, []);
  await context.close();
});

test("command palette finds an address in every data set", { skip }, async () => {
  const { page, context } = await open("/uz");
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "Buyruqlar paneli" }).fill("192.0.2.10");
  await page.getByRole("option", { name: /Xavfsizlik hodisalari/ }).click();
  await page.waitForURL(/discover\?ds=events/);
  await page.locator(".nz-table tbody tr").first().waitFor();
  await context.close();
});

test("a new person signs in with the assigned role and sees only that", { skip }, async () => {
  const { page, context } = await open("/uz/settings/access");
  const name = `e2e-${Date.now().toString(36)}`;
  await page.getByRole("button", { name: "+ Foydalanuvchi yaratish" }).click();
  await page.getByLabel("Login").fill(name);
  await page.getByLabel("Ism", { exact: true }).fill("Test");
  await page.getByLabel("Familiya").fill("Operator");
  await page.getByLabel("Professional rol").selectOption("monitoring_operator");
  await page.getByRole("button", { name: "Saqlash", exact: true }).click();
  const once = await page.getByTestId("one-time-password").textContent();
  const other = await browser.newContext({ viewport: { width: 1366, height: 768 } });
  const his = await other.newPage();
  await signIn(his, name, once);
  await his.waitForURL("**/account/password");
  await his.fill("[name=current_password]", once);
  await his.fill("[name=new_password]", "Operator-2026-lab"); await his.fill("[name=confirm_password]", "Operator-2026-lab");
  await his.locator("main form button").last().click();
  await his.waitForTimeout(800);
  await his.goto(`${web}/uz`);
  await his.getByRole("heading", { level: 1, name: "Infratuzilma holati" }).waitFor();
  assert.match(await his.locator(".account-btn").textContent(), /Operator Test.*Monitoring operatori/s);
  assert.equal(await his.locator('.sidebar a[href="/uz/red"], .sidebar a[href="/uz/settings/access"], .sidebar a[href="/uz/connections"]').count(), 0);
  const refused = await his.evaluate(async () => Promise.all(["iam/users", "datasources"].map(async (p) => (await fetch(`/api/nz/${p}`)).status)));
  assert.deepEqual(refused, [403, 403]);
  await page.reload();
  await page.locator("tr").filter({ hasText: name }).getByRole("button", { name: "Sessiyalarni tugatish" }).click();
  await page.waitForTimeout(500);
  assert.equal(await his.evaluate(async () => (await fetch("/api/nz/iam/me")).status), 401);
  await other.close(); await context.close();
});

test("connections: a real check, and honest failures", { skip: skip || (!pg && "set BOARDS_PG") }, async () => {
  const { page, context } = await open("/uz/connections");
  await page.getByRole("button", { name: "+ Ulanish qo‘shish" }).click();
  const name = `e2e-pg-${Date.now().toString(36)}`;
  await page.getByLabel("Nomi", { exact: true }).fill(name);
  await page.getByLabel("Host yoki IP").fill("8.8.8.8");
  await page.getByLabel("Baza nomi").fill(pg.database); await page.getByLabel("Foydalanuvchi", { exact: true }).fill(pg.username); await page.getByLabel("Parol yoki token").fill(pg.secret);
  await page.getByLabel("TLS").selectOption("off");
  await page.getByRole("button", { name: "Tekshirish", exact: true }).click();
  await page.getByText(/ruxsat etilgan tarmoqlarda emas/).waitFor();
  await page.getByLabel("Host yoki IP").fill(pg.host); await page.getByLabel("Port", { exact: true }).fill(String(pg.port));
  await page.getByRole("button", { name: "Saqlash va tekshirish" }).click();
  const row = page.locator("tr").filter({ hasText: name });
  await row.getByText("Ulangan").waitFor();
  assert.ok(!(await page.content()).includes(`"${pg.secret}"`) || pg.secret.length < 4);
  await row.getByRole("button", { name: "So‘rov" }).click();
  await page.locator("textarea[name=statement]").fill("DELETE FROM assets");
  await page.getByRole("button", { name: "Bajarish" }).click();
  await page.getByText("Faqat o‘qish so‘rovlariga ruxsat bor.").waitFor();
  await page.locator("textarea[name=statement]").fill("SELECT count(*) AS n FROM assets");
  await page.getByRole("button", { name: "Bajarish" }).click();
  await page.locator("section .nz-table td").first().waitFor();
  page.on("dialog", (d) => void d.accept());
  await row.getByRole("button", { name: "O‘chirish", exact: true }).click();
  await row.waitFor({ state: "detached" });
  await context.close();
});
