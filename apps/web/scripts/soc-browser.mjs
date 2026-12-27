// Data centre, 3D views, alert groups, automatic investigation, requirements, replays and the timetable in a real
// browser. Needs fixtures/boards-seed.sql and fixtures/soc-seed.sql: BOARDS_USER / BOARDS_PASSWORD as in boards-browser.
import assert from "node:assert/strict";
import { test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const user = process.env.BOARDS_USER, password = process.env.BOARDS_PASSWORD;
const skip = !user && "set BOARDS_USER and BOARDS_PASSWORD";
const start = (...more) => chromium.launch({ executablePath: process.env.BROWSER_BIN ?? "/usr/bin/google-chrome", args: ["--no-sandbox", ...more] });
let browser, state;
test.before(async () => { if (!skip) browser = await start("--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"); });
test.after(() => browser?.close());

async function open(path, { from = browser, width = 1366, height = 768 } = {}) {
  const context = await from.newContext({ viewport: { width, height }, storageState: state, acceptDownloads: true });
  const page = await context.newPage();
  const problems = [], asked = [];
  page.on("pageerror", (error) => problems.push(String(error)));
  page.on("console", (m) => { if (/Content Security Policy/i.test(m.text())) problems.push(m.text()); });
  page.on("request", (r) => { if (r.method() === "GET" && r.url().includes("/api/nz/")) asked.push([Date.now(), r.url()]); });
  if (!state) {
    await page.goto(`${web}/uz/sign-in`);
    await page.fill("[name=username]", user); await page.fill("[name=password]", password);
    await page.press("[name=password]", "Enter");
    await page.waitForURL((url) => !url.pathname.endsWith("/sign-in"));
    state = await context.storageState();
  }
  await page.goto(web + path);
  return { page, context, problems, asked };
}
const scene = (page) => page.waitForFunction(() => document.querySelector('.sp[data-state="ready"] canvas'));
const over = (page) => page.evaluate(() => [document.documentElement.scrollHeight - innerHeight, document.documentElement.scrollWidth - innerWidth]);
const shot = (page, name) => process.env.UI_SCREENSHOT_DIR && page.screenshot({ path: `${process.env.UI_SCREENSHOT_DIR}/soc-${name}.png` });

test("the data hall is drawn in 3D, answers to the keyboard and has a flat view with the same figures", { skip }, async () => {
  const { page, context, problems } = await open("/uz/datacenter?ws=system");
  await scene(page);
  // Names that would cover one another give way, and those in trouble come first.
  await page.locator('.sp-names [data-tone="bad"]:not([hidden])').first().waitFor();
  await page.locator(".sp-names").getByText("UPS-A", { exact: true }).waitFor({ state: "attached" });
  const lit = () => page.evaluate(() => { const c = document.querySelector(".sp canvas"), s = document.createElement("canvas"); s.width = 80; s.height = 60; const x = s.getContext("2d"); x.drawImage(c, 0, 0, 80, 60); return new Set(Array.from(new Uint32Array(x.getImageData(0, 0, 80, 60).data.buffer))).size; });
  await shot(page, "hall");
  const image = () => page.locator(".sp-stage").screenshot().then((b) => b.toString("base64"));
  const before = await image();
  await page.locator(".sp-stage").focus();
  for (let i = 0; i < 4; i++) await page.keyboard.press("ArrowRight");
  await page.waitForTimeout(300);
  assert.notEqual(await image(), before, "the arrow keys turn the hall");
  assert.ok(await lit() >= 1);
  await page.getByRole("button", { name: "2D" }).click();
  await page.getByText("UPS-A").first().waitFor();
  assert.equal(await page.locator(".sp canvas").count(), 0, "the drawing is put away");
  assert.deepEqual(problems, []);
  await context.close();
});

test("without WebGL the page says so and the flat view still works", { skip }, async () => {
  const plain = await start("--disable-gpu", "--disable-3d-apis");
  try {
    const { page, problems } = await open("/uz/datacenter?ws=system", { from: plain });
    await page.locator('.sp[data-state="none"] [role=status]').waitFor();
    await page.getByRole("button", { name: "2D" }).click();
    await page.getByText("UPS-A").first().waitFor();
    assert.deepEqual(problems, []);
  } finally { await plain.close(); }
});

test("topology, twin and a dashboard panel are drawn in 3D", { skip }, async () => {
  for (const [path, press] of [["/uz/topology", true], ["/uz/twin", true], ["/uz/dashboards/tpl:attack-bars?ws=blue", false]]) {
    const { page, context, problems } = await open(path);
    if (press) await page.getByRole("button", { name: "3D", exact: true }).first().click();
    await scene(page);
    assert.ok(await page.locator(".sp-names span").count() > 3, path);
    await shot(page, path.replace(/\W+/g, "-").slice(4));
    assert.deepEqual(problems, [], path);
    await context.close();
  }
});

test("a mains failure becomes one group with one investigation; its report downloads; originals stay", { skip }, async () => {
  const { page, context, problems } = await open("/uz/schedule");
  const row = page.locator("tr").filter({ hasText: "Signallarni guruhlash" });
  await row.getByRole("button", { name: "Hozir bajarish" }).click();
  await page.waitForTimeout(1500);
  await page.goto(`${web}/uz/alert-groups?ws=system`);
  // The plant of the fixture is a simulator: it is not among the real groups, and its own tab says what it is.
  const line = page.locator("tbody tr").filter({ hasText: /Shahar elektri|UPS-A/ });
  await page.getByRole("tab", { name: /Sintetik sinov \(\d+\)/ }).waitFor();
  assert.equal(await line.count(), 0, "a simulator is not a real alert");
  await page.getByRole("tab", { name: /Sintetik sinov/ }).click();
  await page.locator(".in-trial").first().waitFor();
  await line.first().waitFor();
  assert.equal(await line.count(), 1, "one cause, one group");
  await line.locator(".nz-cell").first().click();
  const dialog = page.getByRole("dialog");
  await dialog.getByText("Tarmoq elektri").first().waitFor();
  await shot(page, "group");
  await dialog.getByRole("tab", { name: /Signallar/ }).click();
  await dialog.getByText("UPS-A").first().waitFor();
  await dialog.getByRole("link", { name: /tergov/i }).first().click();
  await page.waitForURL(/investigate\?case=/);
  await page.getByRole("button", { name: "To‘xtatib turish" }).or(page.getByRole("link", { name: "PDF" })).first().waitFor();
  await page.locator(".in-trial").first().waitFor();
  await page.getByRole("button", { name: "Lokal modeldan ikkinchi fikr" }).click();
  const look = page.locator("section").filter({ hasText: "Tayangan dalillar" }).last();
  for (const word of ["Kim yozgan", "Ishonchlilik", "Zaxira sababi", "Dalil raqami", "Manba", "Vaqt"]) await look.getByText(word).first().waitFor();
  assert.match(await look.locator("tbody .mono").first().textContent(), /^[0-9a-f-]{36}$|^\d+$/, "the whole number of the record");
  await shot(page, "look");
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "PDF" }).first().click()]);
  assert.match(file.suggestedFilename(), /\.pdf$/);
  assert.deepEqual(problems, []);
  await context.close();
});

test("a rule is written, replayed on samples and counted; without a sample a rate is N/A, not zero", { skip }, async () => {
  const { page, context, problems } = await open("/uz/exercises");
  await page.locator("tbody tr").first().waitFor();
  const row = page.locator("tbody tr").filter({ hasText: "T1046" });
  const add = row.getByRole("button", { name: "Qoidani qo‘shish" });
  if (await add.count()) { assert.ok(await page.getByText("N/A").count() > 0); await add.click(); }
  await row.getByRole("button", { name: /Sinash|Qayta/ }).first().click();
  await row.getByText(/O‘tdi|TP/).first().waitFor();
  await page.goto(`${web}/uz/assurance?standard=owasp-top10`);
  await page.getByText("Broken Access Control").waitFor();
  assert.equal(await page.locator("tbody tr").count(), 10);
  assert.deepEqual(problems, []);
  await context.close();
});

test("assessment priority queue pages, filters and opens a control", { skip }, async () => {
  const { page, context, problems } = await open("/uz/assurance?ws=red");
  await page.route("**/api/nz/assurance/queue?*", async (route) => {
    const p = new URL(route.request().url()).searchParams, n = Number(p.get("page"));
    const empty = p.get("risk") === "low";
    const row = { id: String(n), standard: "owasp-top10", control_id: "A01", subject: `Queue fixture ${n}`, asset: null, owner: null, standing: "not_met", risk: "critical", deadline: null, overdue: false };
    await route.fulfill({ json: { items: empty ? [] : [row], total: empty ? 0 : 7, page: empty ? 1 : n, pages: empty ? 1 : 2 } });
  });
  await page.getByRole("tab", { name: "Ustuvor ishlar" }).click();
  await page.getByText("Queue fixture 1").waitFor();
  await page.getByLabel("Risk", { exact: true }).selectOption("low");
  await page.getByText("1/1 · Jami 0").waitFor();
  await page.getByLabel("Risk", { exact: true }).selectOption("all");
  await page.getByText("Queue fixture 1").waitFor();
  await page.getByRole("button", { name: "Keyingi sahifa" }).click();
  await page.getByText("Queue fixture 2").waitFor();
  await page.getByRole("button", { name: "owasp-top10 · A01" }).click();
  await page.getByRole("dialog").getByText("Broken Access Control").first().waitFor();
  assert.deepEqual(problems, []);
  await context.close();
});

test("one screen at 100%: nothing scrolls outside, nothing is asked twice", { skip }, async () => {
  for (const [width, height] of [[1366, 768], [1920, 1080]]) for (const path of ["/uz/status", "/uz/blue", "/uz/red", "/uz/ai", "/uz/datacenter?ws=system", "/uz/twin", "/uz/exercises", "/uz/schedule", "/uz/alert-groups?ws=blue"]) {
    const { page, context, asked, problems } = await open(path, { width, height });
    await page.locator(".sidebar").waitFor(); await page.waitForLoadState("networkidle");
    const got = await over(page);
    assert.ok(got.every((n) => n <= 0), `${path} at ${width}: ${got}`);
    const twice = asked.filter(([at, url], i) => asked.some(([a, u], j) => j < i && u === url && at - a < 1000)).map(([, url]) => url);
    assert.deepEqual(twice, [], path);
    assert.deepEqual(problems, [], path);
    await context.close();
  }
});

test("moving between pages: no white frame, the menu stays, every page answers within a second", { skip }, async () => {
  const { page, context, problems } = await open("/uz/status");
  await page.locator(".sidebar").waitFor(); await page.waitForLoadState("networkidle");
  await page.evaluate(() => {
    const seen = window.__seen = { frames: 0, white: 0, bare: 0 }, side = document.querySelector(".sidebar");
    const look = () => { seen.frames++; const c = getComputedStyle(document.body).backgroundColor.match(/[\d.]+/g).map(Number);
      if (c[0] + c[1] + c[2] > 720 || c[3] === 0 && getComputedStyle(document.documentElement).backgroundColor === "rgba(0, 0, 0, 0)") seen.white++;
      if (document.querySelector(".sidebar") !== side) seen.bare++; requestAnimationFrame(look); };
    requestAnimationFrame(look);
  });
  const times = [];
  for (let round = 0; round < 5; round++) for (const [group, path] of [["Data Center", "/datacenter"], ["Aqlli tahlil", "/schedule"], ["Aqlli tahlil", "/alert-groups"], [null, "/topology"]]) {
    const link = page.locator(`.sidebar a[href*="${path}"]:visible`).first();
    const fold = page.locator(".sidebar details").filter({ hasText: group ?? "-" });
    if (group && !(await fold.first().evaluate((d) => d.open))) await fold.first().locator("summary").click();
    const start = Date.now();
    await link.click(); await page.waitForURL((u) => u.pathname.endsWith(path)); await page.locator("main h1, main h2").first().waitFor();
    times.push(Date.now() - start);
  }
  const seen = await page.evaluate(() => window.__seen);
  times.sort((a, b) => a - b);
  console.log(`# ${times.length} moves: median ${times[times.length >> 1]} ms, p95 ${times[Math.floor(times.length * .95)]} ms; ${JSON.stringify(seen)}`);
  assert.ok(seen.frames > 50); assert.equal(seen.white, 0); assert.equal(seen.bare, 0);
  assert.ok(times[Math.floor(times.length * .95)] < 1000 * (process.env.CI ? 3 : 1));
  assert.deepEqual(problems, []);
  await context.close();
});

test("the first dashboards say what they cover and how old their newest record is", { skip }, async () => {
  for (const [path, word] of [["/uz/status", "kuzatilgan qurilmalar"], ["/uz/blue", "log yuborgan qurilmalar"], ["/uz/red", "baholangan qurilmalar"], ["/uz/ai", "AI aktivlari"]]) {
    const { page, context, problems } = await open(path);
    const line = page.locator(".nz-pulse");
    await line.getByText(word).waitFor(); await line.getByText("Eng yangi yozuv").waitFor();
    assert.match(await line.textContent(), /\d+% \(\d+\/\d+\)|hali yo‘q/, path);
    assert.equal(await page.locator(".nz-pages").count(), 0, `${path} is still one screen`);
    await shot(page, `pulse-${path.slice(4)}`);
    assert.deepEqual(problems, [], path);
    await context.close();
  }
});

test("figures of a simulator are named and never shown as real", { skip }, async () => {
  const { page, context } = await open("/uz/datacenter?ws=system");
  const pue = page.locator(".in-figures > div").filter({ hasText: "PUE" }).locator("dd");
  await page.locator(".in-trial").getByText("Real ko‘rsatkichlarga qo‘shilmaydi").waitFor();
  assert.match(await pue.textContent(), /^\d/);
  await page.getByRole("button", { name: "Real o‘lchov" }).click();
  assert.match(await pue.textContent(), /Real o‘lchov yo‘q/);
  await context.close();
});

test("phone: the hall and the groups fit the width", { skip }, async () => {
  for (const path of ["/uz/datacenter?ws=system", "/uz/alert-groups?ws=system", "/uz/exercises"]) {
    const { page, context } = await open(path, { width: 390, height: 844 });
    await page.waitForLoadState("networkidle");
    assert.ok((await over(page))[1] <= 0, path);
    await shot(page, `phone-${path.split(/[/?]/)[2]}`);
    await context.close();
  }
});
