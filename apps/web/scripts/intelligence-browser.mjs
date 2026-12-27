// The intelligence pages in a real browser. Needs an organization administrator with data: BOARDS_USER / BOARDS_PASSWORD.
// It writes to that organization (a node, a rule, a case, a connector), so point it at a test organization only.
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const user = process.env.BOARDS_USER, password = process.env.BOARDS_PASSWORD, shots = process.env.UI_SCREENSHOT_DIR;
const skip = !user && "set BOARDS_USER and BOARDS_PASSWORD";
const tag = Date.now().toString(36);
let browser, state;
test.before(async () => { if (!skip) browser = await chromium.launch({ executablePath: process.env.BROWSER_BIN ?? "/usr/bin/google-chrome", args: ["--no-sandbox"] }); });
test.after(() => browser?.close());
async function open(path, viewport = { width: 1366, height: 768 }) {
  const context = await browser.newContext({ viewport, storageState: state, acceptDownloads: true });
  const page = await context.newPage(), problems = [];
  page.on("pageerror", (e) => problems.push(String(e)));
  page.on("response", (r) => { if (r.status() >= 500 || (r.status() === 404 && r.url().includes("/api/"))) problems.push(`${r.status()} ${r.url()}`); });
  if (!state) {
    await page.goto(`${web}/uz/sign-in`);
    await page.fill("[name=username]", user); await page.fill("[name=password]", password); await page.press("[name=password]", "Enter");
    await page.waitForURL(`${web}/uz`);
    state = { cookies: (await context.storageState()).cookies, origins: [] };
  }
  await page.goto(web + path);
  return { page, context, problems };
}
const ready = (page) => page.waitForFunction(() => document.querySelector(".in") && ![...document.querySelectorAll(".in .nz-state[role=status]")].length);
const PAGES = ["/passport", "/coverage", "/scores", "/twin", "/graph", "/detections", "/purple?ws=red", "/purple?ws=blue", "/investigate", "/replay", "/evidence", "/lessons", "/handover", "/calendar", "/engine", "/healing", "/insight", "/insight?tab=changes", "/insight?tab=baseline", "/briefings"];

for (const [name, viewport] of Object.entries({ desktop: { width: 1366, height: 768 }, phone: { width: 390, height: 844 } }))
  test(`${name}: every page opens in three languages without errors, untranslated codes or sideways scrolling`, { skip }, async () => {
    const { page, context, problems } = await open("/uz/passport", viewport);
    for (const locale of ["uz", "ru", "en"]) for (const path of PAGES) {
      await page.goto(`${web}/${locale}${path}`); await ready(page); await page.waitForTimeout(150);
      const seen = await page.evaluate(() => ({ text: document.querySelector(".in").innerText, wide: document.documentElement.scrollWidth - innerWidth, error: document.querySelector(".in .error[role=alert]")?.textContent }));
      assert.ok(!seen.error, `${locale}${path}: ${seen.error}`);
      assert.ok(seen.wide <= 1, `${locale}${path} is ${seen.wide}px too wide`);
      assert.doesNotMatch(seen.text, /undefined|\[object|NaN|\{\w+\}/, `${locale}${path}`);
      if (shots && locale === "uz") { await mkdir(shots, { recursive: true }); await page.screenshot({ path: join(shots, `${path.slice(1).replace(/\W+/g, "-")}-${name}.png`) }); }
    }
    assert.deepEqual(problems, []);
    await context.close();
  });

test("the menus lead to the new pages and the person stays in the workspace", { skip }, async () => {
  const { page, context } = await open("/uz/coverage");
  assert.equal(await page.locator(".sidebar").getByText("System Monitoring").count() > 0, true);
  await page.goto(`${web}/uz/detections`); await ready(page);
  assert.ok(await page.locator('.sidebar a[href*="/uz/replay"]').count());
  assert.equal(await page.locator('.sidebar a[href*="/uz/twin"]').count(), 0, "Blue Team does not show System pages");
  await context.close();
});

test("passport: open, describe, new version, export", { skip }, async () => {
  const { page, context, problems } = await open("/uz/passport");
  await ready(page); await page.locator(".in table tbody a").first().click(); await page.waitForURL(/passport\/[0-9a-f-]{36}/); await ready(page);
  await page.getByRole("button", { name: "Tahrirlash" }).click();
  const box = page.getByRole("dialog");
  await box.getByLabel("Model").fill(`R-${tag}`); await box.getByLabel("Muhimligi").selectOption("4"); await box.getByRole("button", { name: "Saqlash" }).click();
  await page.getByText(`R-${tag}`).first().waitFor();
  for (const kind of ["PDF", "DOCX"]) { const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: kind }).click()]); assert.match(file.suggestedFilename(), /^passport-/); }
  assert.deepEqual(problems, []); await context.close();
});

test("digital twin: a service, a dependency, a simulated failure and its reasons", { skip }, async () => {
  const { page, context, problems } = await open("/uz/twin");
  await ready(page);
  for (const [kind, name] of [["service", `Do‘kon ${tag}`], ["internet", `Kanal ${tag}`]]) {
    await page.getByRole("button", { name: "Obyekt qo‘shish" }).click();
    const box = page.getByRole("dialog"); await box.getByLabel("Turi").selectOption(kind); await box.getByLabel("Nomi").fill(name); await box.getByLabel("Muhimligi").selectOption("4"); await box.getByLabel("Tiklash vaqti, daqiqa").fill("45"); await box.getByRole("button", { name: "Saqlash" }).click(); await box.waitFor({ state: "detached" });
  }
  await page.getByRole("button", { name: "Bog‘liqlik qo‘shish" }).click();
  const box = page.getByRole("dialog"); await box.getByLabel("Kim bog‘liq").selectOption({ label: `Do‘kon ${tag} (Biznes xizmat)` }); await box.getByLabel("Nimaga").selectOption({ label: `Kanal ${tag} (Internet kanali)` }); await box.getByRole("button", { name: "Saqlash" }).click(); await box.waitFor({ state: "detached" });
  await page.getByRole("tab", { name: "Simulyatsiya" }).click();
  await page.getByLabel("Nima ishdan chiqadi").selectOption({ label: `Kanal ${tag} (Internet kanali)` });
  await page.getByRole("button", { name: "Hisoblash" }).click();
  await page.getByText(`Do‘kon ${tag} (Ishlamayapti)`).waitFor(); await page.getByText("45 daqiqa").waitFor();
  if (shots) await page.screenshot({ path: join(shots, "twin-simulation.png") });
  await page.getByRole("tab", { name: /Zaif nuqtalar/ }).click(); await page.getByText(`Kanal ${tag}`).first().waitFor();
  assert.deepEqual(problems, []); await context.close();
});

test("detections: an unproven rule, its test, and a mistake explained", { skip }, async () => {
  const { page, context } = await open("/uz/detections");
  await ready(page); await page.getByRole("button", { name: "Yangi qoida" }).click();
  const body = page.getByLabel("Sigma qoidasi (YAML)"), text = (await body.inputValue()).replace("Repeated administrator sign-in failures", `Rule ${tag}`);
  await body.fill(text.replace("condition: selection", "condition: wrong")); await page.getByRole("dialog").getByRole("button", { name: "Saqlash" }).click();
  await page.getByText("Shart tushunilmadi: wrong").waitFor();
  await body.fill(text); await page.getByLabel("Holat").selectOption("active"); await page.getByRole("dialog").getByRole("button", { name: "Saqlash" }).click();
  const dialog = page.getByRole("dialog", { name: `Rule ${tag}` }); await dialog.getByText("Sinalmagan").first().waitFor();
  await dialog.getByRole("button", { name: "Test", exact: true }).click(); await dialog.getByText("Testdan o‘tdi").first().waitFor();
  await dialog.getByRole("button", { name: "24 soatlik hodisalarda qidirish" }).click(); await dialog.getByText(/hodisadan \d+ tasi mos keldi/).waitFor();
  await context.close();
});

test("investigation: facts with their records, a case, a note tied to the original", { skip }, async () => {
  const { page, context, problems } = await open("/uz/investigate?kind=ip&value=203.0.113.7");
  await ready(page); await page.getByText("Tasdiqlangan faktlar").waitFor();
  await page.getByText("IP manzil hujumchining shaxsini isbotlamaydi", { exact: false }).waitFor();
  if (shots) await page.screenshot({ path: join(shots, "investigation.png") });
  await page.getByRole("button", { name: "Ish ochish" }).click(); await page.getByRole("dialog").getByLabel("Sarlavha").fill(`Ish ${tag}`); await page.getByRole("dialog").getByRole("button", { name: "Ish ochish" }).click();
  await page.getByRole("tab", { name: /Tahlilchi izohlari/ }).click(); await page.getByLabel("Izoh").fill("Ko‘rib chiqildi"); await page.getByRole("button", { name: "Izoh qo‘shish" }).click();
  await page.getByText("Ko‘rib chiqildi").waitFor();
  assert.deepEqual(problems, []); await context.close();
});

test("replay: plays, pauses, steps, changes speed and keeps bookmarks", { skip }, async () => {
  const from = new Date(Date.now() - 2 * 86_400_000).toISOString(), to = new Date().toISOString();
  const { page, context, problems } = await open(`/uz/replay?from=${from}&to=${to}`);
  await ready(page); const slider = page.getByRole("slider"); await slider.waitFor();
  const at = async () => Number(await slider.inputValue());
  const start = await at(); await page.getByLabel("Tezlik").selectOption("10"); await page.getByRole("button", { name: "Boshlash" }).click(); await page.waitForTimeout(1200);
  await page.getByRole("button", { name: "Pauza" }).click(); const later = await at(); assert.ok(later > start, "time moved");
  await page.waitForTimeout(400); assert.equal(await at(), later, "paused means paused");
  await page.getByRole("button", { name: "Keyingi hodisa" }).click(); assert.ok(await at() >= later);
  await page.getByRole("button", { name: "Xatcho‘p" }).click(); await page.getByText("⚑").waitFor();
  if (shots) await page.screenshot({ path: join(shots, "replay.png") });
  await page.getByRole("button", { name: "To‘xtatish" }).click(); assert.equal(await at(), start);
  assert.deepEqual(problems, []); await context.close();
});

test("engine: a webhook is connected, receives, shows its token once; a foreign plugin is refused with a reason", { skip }, async () => {
  const { page, context } = await open("/uz/engine?ws=system");
  await ready(page); await page.getByRole("tab", { name: /Pluginlar/ }).click(); await page.getByLabel("Qidirish").last().fill("Wazuh");
  await page.locator(".in").getByRole("button", { name: "Ulash" }).click(); await page.getByRole("dialog").getByLabel("Nomi").fill(`wazuh-${tag}`); await page.getByRole("dialog").getByRole("button", { name: "Ulash" }).click();
  const secrets = page.locator(".in-secret"); await secrets.first().waitFor(); const [token, url] = await secrets.allTextContents();
  const sent = await fetch(url.replace(/^https?:\/\/[^/]+/, web), { method: "POST", headers: { Authorization: `Bearer ${token}` }, body: JSON.stringify({ id: tag, timestamp: new Date().toISOString(), rule: { level: 10, description: `Alert ${tag}` }, data: { srcip: "203.0.113.99" } }) });
  assert.equal(sent.status, 202); assert.equal((await sent.json()).stored, 1);
  assert.equal((await fetch(url.replace(/^https?:\/\/[^/]+/, web), { method: "POST", headers: { Authorization: "Bearer x" }, body: "{}" })).status, 401);
  await page.getByRole("dialog").getByRole("button", { name: "Yopish" }).click(); await page.reload(); await ready(page);
  const row = page.locator("tr", { hasText: `wazuh-${tag}` }); await row.getByText("Ulangan").waitFor(); assert.ok(!(await page.content()).includes(token));
  await page.getByRole("button", { name: "Plugin o‘rnatish" }).click(); await page.getByLabel("Plugin manifesti (JSON)").fill('{"id":"x"}'); await page.getByRole("dialog").getByRole("button", { name: "Plugin o‘rnatish" }).click(); await page.getByText(/Manifest xato/).waitFor();
  await context.close();
});

test("a question is answered from data, an unknown one says so", { skip }, async () => {
  const { page, context } = await open("/uz/insight?tab=ask&ws=system");
  await ready(page); const input = page.locator(".in form input");
  for (const [q, want] of [["Qaysi kritik incidentlar hali yopilmagan?", /Yopilmagan incidentlar: \d+/], ["Monitoring qamrovim qancha?", /qurilmadan \d+ tasi/], ["Menga grafiklarini yarat", /kunlar bo‘yicha/], ["Ob-havo qanday?", /tayyor javob topilmadi/]]) {
    await input.fill(q); await page.locator(".in form button").click(); await page.getByText(want).waitFor();
    if (q.includes("incidentlar")) { await page.getByTestId("stands-out").getByText(/Eng jiddiysi/).waitFor(); assert.equal(await page.locator(".in-answer td").getByText("Ochish", { exact: true }).count(), 0, "a state is not a button"); }
    assert.equal(await page.getByRole("button", { name: "Izohlab bering" }).count(), 0, "free text of a model is off unless the server allows it");
  }
  await context.close();
});

test("a model's words appear only when it answered, and only under their own question", { skip }, async () => {
  const { page, context } = await open("/uz/insight?tab=ask&ws=system");
  await ready(page); const input = page.locator(".in form input"), send = page.locator(".in form button").first();
  let release; const held = new Promise((r) => { release = r; });
  const answers = [
    async (route) => { await held; await route.fulfill({ json: { explanation: "Eski savolning izohi", actions: [], model: "lab-model", ai_error: null } }).catch(() => undefined); },
    (route) => route.fulfill({ json: { explanation: "Uchta qurilma jim.", actions: ["check_collector"], model: "lab-model", ai_error: null } }),
    (route) => route.fulfill({ json: { explanation: null, actions: [], model: "lab-model", ai_error: "unsupported_number" } }),
  ];
  await page.route("**/api/nz/insight/explain", (route) => answers.shift()(route));
  await page.route("**/api/nz/insight/ask", async (route) => { const r = await route.fetch(); await route.fulfill({ response: r, json: { ...(await r.json()), can_explain: true } }); });
  await input.fill("Monitoring qamrovim qancha?"); await send.click(); await page.getByRole("button", { name: "Izohlab bering" }).click(); await page.getByText("Mahalliy model yozyapti").waitFor();
  await input.fill("Qaysi kritik incidentlar hali yopilmagan?"); await send.click(); await page.getByText(/Yopilmagan incidentlar/).waitFor();
  release(); await page.waitForTimeout(300);
  assert.equal(await page.getByText("Eski savolning izohi").count(), 0, "the explanation of the previous question must not appear");
  await page.getByRole("button", { name: "Izohlab bering" }).click(); const said = page.getByTestId("explanation"); await said.getByText("Uchta qurilma jim.").waitFor();
  assert.match(await said.innerText(), /lab-model/); assert.match(await said.innerText(), /collector/i);
  await input.fill("Monitoring qamrovim qancha?"); await send.click(); await page.getByRole("button", { name: "Izohlab bering" }).click(); await page.getByText(/ma’lumotda yo‘q raqam/).waitFor();
  await context.close();
});

test("dashboard drafts cannot be saved after an edit or a failed retry", { skip }, async () => {
  const { page, context, problems } = await open("/uz/dashboards?ws=blue");
  try {
    let calls = 0;
    await page.route("**/api/nz/insight/dashboard", (route) => {
      calls += 1;
      if (calls === 3) return route.fulfill({ status: 422, json: { detail: { code: "invalid" } } });
      return route.fulfill({ json: {
        name: "Synthetic " + calls, engine: "rules", model: null, ai_error: null,
        layout: [{ id: "sample", title: "Test|Test|Test" }],
      } });
    });
    await page.getByRole("button", { name: "Matndan tuzish" }).click();
    const box = page.getByRole("dialog"), input = box.getByLabel("Nimani ko‘rmoqchisiz?");
    const ask = box.getByRole("button", { name: "Tuzish", exact: true }), draft = box.getByTestId("draft");
    await input.fill("First"); await ask.click(); await draft.waitFor();
    await input.fill("Second");
    assert.equal(await draft.count(), 0, "editing must remove the previous save action");
    await ask.click(); await draft.waitFor();
    assert.equal(await box.getByLabel("Nomi").inputValue(), "Synthetic 2");
    await ask.click(); await box.getByRole("alert").waitFor();
    assert.equal(await draft.count(), 0, "a failed retry must not restore the last proposal");
    assert.deepEqual(problems, []);
  } finally { await context.close(); }
});

test("a dashboard from a description: proposed, trimmed by the person, saved", { skip }, async () => {
  const { page, context, problems } = await open("/uz/dashboards?ws=blue");
  await page.getByRole("button", { name: "Matndan tuzish" }).click(); const box = page.getByRole("dialog");
  await box.getByLabel("Nimani ko‘rmoqchisiz?").fill("Hujumlar va attack manbalari"); await box.getByRole("button", { name: "Tuzish", exact: true }).click();
  const list = box.getByTestId("draft").getByRole("checkbox"); await list.first().waitFor(); const n = await list.count(); assert.ok(n > 1);
  await list.first().uncheck(); await box.getByLabel("Nomi").fill(`Matndan ${tag}`);
  if (shots) await page.screenshot({ path: join(shots, "dashboard-draft.png") });
  await box.getByRole("button", { name: `Yaratish va tahrirlash (${n - 1})` }).click(); await page.waitForURL(/dashboards\/[0-9a-f-]{36}/);
  await page.waitForFunction((want) => document.querySelectorAll(".nz-panel").length >= Math.min(want, 1), n - 1);
  await page.goto(`${web}/uz/dashboards?ws=blue`); await page.getByRole("button", { name: "Matndan tuzish" }).click(); await box.getByLabel("Nimani ko‘rmoqchisiz?").fill("qwxz"); await box.getByRole("button", { name: "Tuzish", exact: true }).click(); await box.getByText(/Mos panel topilmadi/).waitFor();
  assert.deepEqual(problems, []); await context.close();
});

test("briefing: made, read, approved, downloaded in every format", { skip }, async () => {
  const { page, context, problems } = await open("/uz/briefings?ws=blue");
  await ready(page); await page.getByRole("button", { name: "Tuzish" }).click(); const box = page.getByRole("dialog"); await box.getByLabel("Turi").selectOption("weekly"); await box.getByLabel("Til").selectOption("uz-cyrl"); await box.getByRole("button", { name: "Tuzish" }).click();
  await page.getByRole("heading", { name: "Ҳафталик хавфсизлик ҳисоботи" }).waitFor();
  if (shots) await page.screenshot({ path: join(shots, "briefing.png") });
  for (const kind of ["DOCX", "PDF", "XLSX", "PPTX", "CSV", "JSON"]) { const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: kind }).click()]); assert.match(file.suggestedFilename(), new RegExp(`\\.${kind.toLowerCase()}$`)); }
  await page.getByRole("button", { name: "Tasdiqlash" }).click(); await page.getByText("Tasdiqlangan").first().waitFor();
  assert.deepEqual(problems, []); await context.close();
});
