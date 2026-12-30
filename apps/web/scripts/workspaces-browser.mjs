// The four independent workspaces in a real browser: selection, isolation, memory, layout, honesty.
// Needs an organization administrator with some data: BOARDS_USER / BOARDS_PASSWORD.
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const user = process.env.BOARDS_USER, password = process.env.BOARDS_PASSWORD, shots = process.env.UI_SCREENSHOT_DIR;
const skip = !user && "set BOARDS_USER and BOARDS_PASSWORD";
const ids = { system: ["/uz/status", "System Monitoring"], blue: ["/uz/blue", "Blue Team"], red: ["/uz/red", "Red Team"], ai: ["/uz/ai", "AI Center"] };
const figures = {
  system: ["Qurilmalar", "Online", "Offline", "VPN", "Uzluksizlik"], blue: ["Hodisalar", "Alertlar", "Incidentlar", "Kritik", "Tahlilda"],
  red: ["Auditlar", "Ochiq topilmalar", "Kritik", "Tuzatildi", "Muddati o‘tgan"], ai: ["Modellar", "Faol agentlar", "So‘rovlar", "Javob vaqti", "GPU"],
};
let browser, state;
test.before(async () => { if (!skip) browser = await chromium.launch({ executablePath: process.env.BROWSER_BIN ?? "/usr/bin/google-chrome", args: ["--no-sandbox"] }); });
test.after(() => browser?.close());

async function open(path, viewport = { width: 1536, height: 864 }) {
  const context = await browser.newContext({ viewport, storageState: state });
  const page = await context.newPage(), problems = [];
  page.on("pageerror", (error) => problems.push(String(error)));
  if (!state) {
    await page.goto(`${web}/uz/sign-in`);
    await page.fill("[name=username]", user); await page.fill("[name=password]", password); await page.press("[name=password]", "Enter");
    await page.waitForURL(`${web}/uz`);
    state = { cookies: (await context.storageState()).cookies, origins: [] };
  }
  await page.goto(web + path);
  return { page, context, problems };
}
const drawn = (page) => page.waitForFunction(() => document.querySelector(".nz-panel") && !document.querySelector(".nz-skeleton"));
const back = (page) => page.getByRole("link", { name: "Yo‘nalishlarga qaytish" }).click();

test("selection: four equal cards, no scrolling, whole card clickable, keyboard works", { skip }, async () => {
  const { page, context, problems } = await open("/uz");
  await page.getByRole("heading", { level: 1, name: "Yo‘nalishni tanlang" }).waitFor();
  await page.getByText("Tizim faol").waitFor();
  assert.equal(await page.locator(".sidebar").count(), 0);
  for (const [width, height] of [[1366, 768], [1536, 864], [1920, 1080], [2560, 1440], [3840, 2160]]) {
    await page.setViewportSize({ width, height });
    const got = await page.evaluate(() => ({ over: [document.documentElement.scrollHeight - innerHeight, document.documentElement.scrollWidth - innerWidth], boxes: [...document.querySelectorAll(".ws-card:not(.ws-command)")].map((e) => { const b = e.getBoundingClientRect(); return `${Math.round(b.width)}x${Math.round(b.height)}`; }) }));
    assert.ok(got.over.every((n) => n <= 0), `${width}: ${got.over}`);
    assert.equal(got.boxes.length, 4); assert.equal(new Set(got.boxes).size, 1, got.boxes.join(" "));
  }
  await page.setViewportSize({ width: 1536, height: 864 });
  const box = await page.locator(".ws-red").boundingBox();
  await page.mouse.click(box.x + box.width - 8, box.y + box.height - 8); // the far corner, not the text
  await page.waitForURL("**/uz/red");
  await back(page);
  await page.locator(".ws-ai").focus();
  await page.keyboard.press("Enter");
  await page.waitForURL("**/uz/ai");
  assert.deepEqual(problems, []);
  await context.close();
});

test("each workspace: own menu, five figures, two pairs, one table, one screen", { skip }, async () => {
  const { page, context, problems } = await open("/uz");
  const accents = new Set(), menus = {};
  for (const [id, [path, name]] of Object.entries(ids)) {
    await page.goto(web + path); await drawn(page);
    assert.equal(await page.locator(".app").getAttribute("data-zone"), id);
    assert.match(await page.locator("h1").textContent(), new RegExp(`^${name} / `));
    assert.equal((await page.locator(".ws-name").textContent()).trim(), name);
    assert.deepEqual(await page.locator(".nz-stat-name").allTextContents(), figures[id]);
    const boxes = await page.locator(".nz-panel").evaluateAll((all) => all.map((e) => { const b = e.getBoundingClientRect(); return { top: Math.round(b.top), width: b.width, bottom: b.bottom }; }));
    const rows = Object.values(Object.groupBy(boxes, (b) => b.top)).map((r) => r.length);
    assert.deepEqual(rows, [5, 2, 2, 1]);
    assert.ok(boxes.every((b) => b.bottom <= 864), "nothing below the screen");
    assert.equal(await page.locator(".nz-slot").last().locator(".nz-table, .nz-state").count(), 1);
    menus[id] = await page.locator(".sidebar nav a").evaluateAll((all) => all.map((a) => a.getAttribute("href")));
    accents.add(await page.locator(".ws-name").evaluate((e) => getComputedStyle(e).color));
    if (shots) { await mkdir(shots, { recursive: true }); await page.screenshot({ path: join(shots, `workspace-${id}.png`) }); }
  }
  assert.equal(accents.size, 4);
  for (const [id, links] of Object.entries(menus)) for (const [other, [path]] of Object.entries(ids)) if (other !== id) assert.ok(!links.some((href) => href === path || href.includes(`ws=${other}`)), `${id} links to ${other}`);
  assert.deepEqual(problems, []);
  await context.close();
});

test("time, filters, sidebar and last dashboard are kept per workspace and never leak", { skip }, async () => {
  const { page, context, problems } = await open("/uz/blue");
  await drawn(page);
  let documents = 0;
  page.on("request", (request) => { if (request.resourceType() === "document") documents++; });
  await page.evaluate(() => { document.querySelector(".topbar").dataset.mark = "1"; });
  await page.locator(".nz-time > button").click();
  await page.getByRole("button", { name: "So‘nggi 7 kun", exact: true }).click();
  await page.locator('.nz-panel[aria-label="Top manbalar"] li button').first().click();
  await page.locator(".nz-chip").waitFor();
  await page.locator(".collapse-btn").click();
  await page.locator(".sidebar nav a", { hasText: "Tahlil" }).first().click();
  await page.waitForURL(/tpl:soc-overview/);
  await drawn(page);
  await back(page);
  await page.locator(".ws-system").click();
  await page.waitForURL(/\/uz\/status/); await drawn(page);
  assert.match(await page.locator(".nz-time > button").textContent(), /24 soat/);
  assert.equal(await page.locator(".nz-chip").count(), 0);
  assert.equal(await page.locator(".app.is-collapsed").count(), 0);
  assert.equal(await page.getByText("Top manbalar").count(), 0, "no panel of the other workspace");
  await back(page);
  await page.locator(".ws-blue").click();
  await page.waitForURL(/tpl:soc-overview/); await drawn(page);
  assert.match(await page.locator(".nz-time > button").textContent(), /7 kun/);
  assert.equal(await page.locator(".nz-chip").count(), 1);
  assert.equal(await page.locator(".app.is-collapsed").count(), 1);
  assert.equal(documents, 0, "no page reload");
  assert.equal(await page.locator(".topbar[data-mark]").count(), 1, "the header was not rebuilt");
  assert.deepEqual(problems, []);
  await context.close();
});

test("a shared page stays in the workspace it was opened from; Back returns there", { skip }, async () => {
  const { page, context } = await open("/uz/red");
  await drawn(page);
  await page.locator(".sidebar nav a", { hasText: "Aktivlar" }).first().click();
  await page.waitForURL(/\/assets\?ws=red/);
  assert.equal(await page.locator(".app").getAttribute("data-zone"), "red");
  await page.goto(`${web}/uz/assets?ws=system`);
  assert.equal(await page.locator(".app").getAttribute("data-zone"), "system");
  await page.goBack();
  await page.waitForURL(/ws=red/);
  await page.waitForFunction(() => document.querySelector(".app").dataset.zone === "red");
  await context.close();
});

test("search and the dashboard library are limited to the workspace", { skip }, async () => {
  const { page, context } = await open("/uz/ai");
  await drawn(page);
  await page.keyboard.press("Control+k");
  const input = page.locator(".palette input");
  await input.fill("SIEM");
  await page.waitForTimeout(900);
  assert.equal(await page.getByRole("option", { name: /SIEM/ }).count(), 0);
  await input.fill("Modellar");
  await page.getByRole("option", { name: "Modellar", exact: true }).waitFor();
  await page.keyboard.press("Escape");
  await page.goto(`${web}/uz/dashboards?ws=ai`);
  const names = await page.locator(".nz-card strong").allTextContents();
  assert.ok(names.includes("Model samaradorligi") && !names.includes("SOC umumiy ko‘rinishi"), names.join());
  await context.close();
});

test("table pages move without repeating rows", { skip }, async () => {
  const { page, context } = await open("/uz/discover?ds=events&ws=blue");
  await page.goto(`${web}/uz/blue`); await drawn(page);
  const table = page.locator(".nz-paged").last();
  const next = table.getByRole("button", { name: "Keyingi sahifa" });
  if (await next.isEnabled()) {
    const first = await table.locator("tbody").textContent();
    await next.click(); await next.click(); await next.click();
    await page.waitForFunction((old) => { const rows = document.querySelectorAll(".nz-paged:last-of-type tbody tr"); return rows.length > 0 && [...document.querySelectorAll(".nz-paged tbody")].at(-1).textContent !== old; }, first);
    assert.match(await table.locator(".nz-pager b").textContent(), /^4 \//);
  }
  await context.close();
});

test("a source that is not connected says so instead of showing a figure", { skip }, async () => {
  const { page, context } = await open("/uz/ai");
  await page.route("**/panels/data", async (route) => {
    const response = await route.fetch(), body = await response.json();
    for (const key of ["p4", "p6"]) body.panels[key] = { error: { status: 409, code: "metrics_not_configured" } };
    await route.fulfill({ response, json: body });
  });
  await page.reload(); await drawn(page);
  assert.equal((await page.locator('[data-panel="p4"] .nz-stat-value').textContent()).trim(), "—");
  await page.locator('[data-panel="p4"]').getByText("Ulanmagan").waitFor();
  await page.locator('[data-panel="p6"]').getByText(/PROMETHEUS_URL/).waitFor();
  await page.goto(`${web}/uz/topics/ups`);
  await page.getByText("Manba ulanmagan").waitFor();
  await context.close();
});

test("report: real figures on paper, Markdown download", { skip }, async () => {
  const { page, context } = await open("/uz/reports?ws=red");
  await page.locator(".nz-figures dt").filter({ hasText: "Ochiq topilmalar" }).waitFor();
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Markdown yuklash" }).click()]);
  assert.equal(file.suggestedFilename(), "nazar-red-7d.md");
  await context.close();
});

test("phone: cards stack, menu is a drawer, nothing overflows", { skip }, async () => {
  const { page, context } = await open("/uz", { width: 390, height: 844 });
  assert.equal(await page.locator(".ws-card:not(.ws-command)").count(), 4);
  const wide = () => page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  assert.ok(await wide() <= 0);
  await page.locator(".ws-blue").click();
  await page.waitForURL(/\/uz\/(blue|dashboards)/); await drawn(page);
  assert.ok(await wide() <= 0);
  await page.getByRole("button", { name: "Navigatsiyani ochish" }).click();
  await page.locator(".sidebar").getByRole("link", { name: "SIEM" }).click();
  await page.waitForURL(/\/uz\/siem/);
  assert.ok(await wide() <= 0);
  await context.close();
});

test("favourites and recent pages belong to one workspace, in the menu and in the palette", { skip }, async () => {
  const { page, context, problems } = await open("/uz/blue");
  await drawn(page);
  await page.locator(".sidebar li", { hasText: "SIEM" }).first().hover();
  await page.getByRole("button", { name: "Sevimlilarga qo‘shish: SIEM" }).click();
  await page.locator('.nav-fold[data-fold="starred"] summary').click();
  await page.locator('.nav-fold[data-fold="starred"]').getByRole("link", { name: "SIEM" }).click();
  await page.waitForURL(/\/uz\/siem/);
  await page.keyboard.press("Control+k");
  assert.ok(await page.getByRole("option", { name: "SIEM", exact: true }).count() >= 3, "favourite, recent and page");
  await page.keyboard.press("Escape");
  await back(page);
  await page.locator(".ws-red").click();
  await page.waitForURL(/\/uz\/(red|dashboards)/); await drawn(page);
  assert.equal(await page.locator('.nav-fold[data-fold="starred"]').count(), 0);
  assert.equal(await page.locator('.nav-fold[data-fold="recent"] a').filter({ hasText: "SIEM" }).count(), 0);
  await page.keyboard.press("Control+k");
  assert.equal(await page.getByRole("option", { name: "SIEM", exact: true }).count(), 0);
  assert.deepEqual(problems, []);
  await context.close();
});

test("builder in every workspace: a ready panel, save, reload, found only in its own library", { skip }, async () => {
  const { page, context, problems } = await open("/uz");
  for (const id of Object.keys(ids)) {
    await page.goto(`${web}/uz/dashboards?ws=${id}`);
    await page.getByRole("button", { name: "+ Yangi dashboard" }).click();
    await page.waitForURL(/dashboards\/[0-9a-f-]{36}/);
    const name = `QA ${id} ${Date.now()}`;
    await page.getByLabel("Nomi").fill(name);
    await page.getByRole("button", { name: "Tayyor panellar" }).click();
    await page.locator(".nz-ready li button").first().click();
    await page.locator(".nz-canvas .nz-panel").waitFor();
    await page.getByRole("button", { name: "Saqlash", exact: true }).click();
    await page.getByRole("button", { name: "Tahrirlash" }).waitFor();
    const path = new URL(page.url()).pathname;
    await page.goto(web + path); await drawn(page);
    await page.locator("h1").filter({ hasText: name }).waitFor();
    assert.equal(await page.locator(".nz-panel").count(), 1);
    for (const other of Object.keys(ids)) {
      await page.goto(`${web}/uz/dashboards?ws=${other}&section=mine`);
      await page.locator(".nz-library").waitFor();
      assert.equal(await page.locator(".nz-card strong").filter({ hasText: name }).count(), other === id ? 1 : 0, `${id} in ${other}`);
    }
    const board = path.split("/").at(-1);
    await page.evaluate(async (key) => { await fetch(`/api/nz/dashboards/${key}/state`, { method: "PUT", body: JSON.stringify({ state: "trash" }) }); await fetch(`/api/nz/dashboards/${key}`, { method: "DELETE" }); }, board);
  }
  assert.deepEqual(problems, []);
  await context.close();
});

test("alerts: fixed block, page number, total, full screen, view all", { skip }, async () => {
  const { page, context } = await open("/uz/blue");
  for (const [width, height] of [[1366, 768], [1920, 1080]]) {
    await page.setViewportSize({ width, height });
    await page.goto(`${web}/uz/blue`); await drawn(page);
    const panel = page.locator(".nz-panel").last(), before = await panel.boundingBox(), count = await panel.locator("tbody tr").count();
    assert.match(await panel.locator(".nz-pager").textContent(), /Jami: \d+/);
    const next = panel.getByRole("button", { name: "Keyingi sahifa" });
    if (await next.isEnabled()) { await next.click(); await panel.locator(".nz-pager b").filter({ hasText: /^2 \// }).waitFor(); }
    assert.deepEqual(await panel.boundingBox(), before);
    assert.ok(await page.evaluate(() => document.documentElement.scrollHeight <= innerHeight));
    await panel.getByRole("button", { name: /^To‘liq ekran: / }).click();
    if (await next.isEnabled()) await page.waitForFunction((n) => document.querySelectorAll(".nz-panel.is-big tbody tr").length > n, count);
    await page.keyboard.press("Escape");
    if (shots) for (const [id, [path]] of Object.entries(ids)) { await page.goto(web + path); await drawn(page); await page.waitForTimeout(300); await page.screenshot({ path: join(shots, `${id}-${width}x${height}.png`) }); }
    if (shots) { await page.goto(`${web}/uz`); await page.locator(".ws-card").first().waitFor(); await page.screenshot({ path: join(shots, `select-${width}x${height}.png`) }); }
  }
  await page.goto(`${web}/uz/blue`); await drawn(page);
  await page.locator(".nz-panel").last().getByRole("link", { name: "Barchasini ko‘rish" }).click();
  await page.waitForURL(/discover\?ds=soc_alerts/);
  await page.locator(".nz-table tbody tr").first().waitFor();
  await context.close();
});

test("handover shows the snapshot period, unresolved outages, and historical acceptance", { skip }, async () => {
  const { page, context, problems } = await open("/uz/blue");
  const counts = { events: 3, alerts: 1, incidents_opened: 1, incidents_resolved: 0 };
  const facts = (name, acknowledged) => ({
    counts,
    incidents: [{ id: "00000000-0000-4000-8000-000000000901", seq: 1, title: "Synthetic shift incident", severity: "high", status: "investigating", assignee: null }],
    alerts: [{ id: "00000000-0000-4000-8000-000000000902", device_name: name, opened_at: "2026-12-25T18:00:00+05:00", acknowledged }],
  });
  const reply = {
    handovers: [{ id: "00000000-0000-4000-8000-000000000903", seq: 7, starts_at: "2026-12-25T16:00:00Z", ends_at: "2026-12-25T20:00:00Z", facts: facts("Synthetic historical outage", true), note: "Synthetic note", accepted_at: "2026-12-25T20:01:00Z", giver: "Fixture giver", taker: "Fixture taker", mine: false }],
    current: { starts_at: "2026-12-25T20:00:00Z", ends_at: "2026-12-26T01:00:00Z", facts: facts("Synthetic current outage", false) },
    can_edit: false, can_view_monitoring: true,
  };
  await page.route("**/api/nz/handovers", (route) => route.fulfill({ json: reply }));
  await page.goto(`${web}/uz/handover?ws=blue`);
  await page.getByText("Synthetic current outage", { exact: true }).waitFor();
  await page.getByText("Tekshirilmoqda", { exact: true }).waitFor();
  await page.getByText("Hali ko‘rilmagan", { exact: true }).waitFor();
  await page.getByText("2026-12-26 01:00:00 UTC", { exact: true }).waitFor();
  await page.getByRole("button", { name: /2026-12-25 16:00:00 UTC/ }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByText("Synthetic historical outage", { exact: true }).waitFor();
  await dialog.getByText("2026-12-25 20:01:00 UTC", { exact: true }).waitFor();
  await dialog.getByText("Ko‘rilgan", { exact: true }).waitFor();
  await dialog.getByText("Synthetic note", { exact: true }).waitFor();
  // Even a synthetic response containing the old fields must not present them as visible without permission.
  reply.can_view_monitoring = false;
  await page.reload();
  await page.getByText("Monitoring tafsilotlari bu rolga ko‘rsatilmaydi.", { exact: true }).waitFor();
  assert.equal(await page.getByText("Synthetic current outage", { exact: true }).count(), 0);
  assert.deepEqual(problems, []);
  await context.close();
});
