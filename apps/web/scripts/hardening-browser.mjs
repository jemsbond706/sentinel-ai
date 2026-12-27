// What an administrator meets on an installation with the real policy (MFA_REQUIRED=admins): the second factor is set up
// before anything else opens, a stranger cannot lock the person out, alert mail and the syslog channel can be set.
//   HARDENING_USER=... HARDENING_PASSWORD=... an administrator without a second factor
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000", api = process.env.API_URL ?? "http://127.0.0.1:8000";
const username = process.env.HARDENING_USER, password = process.env.HARDENING_PASSWORD, shots = process.env.UI_SCREENSHOT_DIR;

function code(secret, shift = 0) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", bits = [...secret].map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2))), step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + shift));
  const mac = createHmac("sha1", key).update(step).digest(), at = mac.at(-1) & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1e6).padStart(6, "0");
}
async function shot(page, name) {
  if (!shots) return;
  await mkdir(shots, { recursive: true });
  await page.screenshot({ path: join(shots, `${name}.png`), fullPage: true });
}

test("an administrator sets up the second factor first, and nobody can keep them out after that", { skip: !password }, async () => {
  const browser = await chromium.launch({ executablePath: process.env.BROWSER_BIN || undefined });
  try {
    const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const page = await context.newPage();
    const enter = async (more) => {
      await page.goto(`${web}/uz/sign-in${more ? "?error=mfa_required" : ""}`);
      await page.fill('input[name="username"]', username);
      await page.fill('input[name="password"]', password);
      if (more) await page.fill('input[name="code"]', more);
      await page.press('input[name="password"]', "Enter");
      await page.waitForURL((u) => !u.pathname.endsWith("/sign-in"));
    };
    await enter();
    assert.match(page.url(), /\/uz\/account\/password$/);
    await page.getByText("ikki bosqichli kirish majburiy").waitFor();
    await shot(page, "mfa-required");
    // Another address leads back here.
    await page.goto(web + "/uz/assets");
    await page.waitForURL(/\/account\/password$/);

    // The password alone is not enough to tie the account to a phone.
    await page.locator('section input[name="password"]').fill(password);
    await page.locator('section input[name="enrollment_code"]').fill("0000-0000-0000-0000");
    await page.getByRole("button", { name: "Yoqish" }).click();
    await page.getByText("Ulash kodi noto‘g‘ri").waitFor();
    await page.locator('section input[name="enrollment_code"]').fill(process.env.HARDENING_ENROLLMENT);
    await page.getByRole("button", { name: "Yoqish" }).click();
    const secret = (await page.getByTestId("mfa-secret").innerText()).replaceAll(" ", "");
    await page.fill('input[name="code"]', code(secret, -1));
    await page.getByRole("button", { name: "Tasdiqlash" }).click();
    assert.equal((await page.getByTestId("recovery-codes").innerText()).split(/\s+/).length, 8);
    await page.getByRole("link", { name: "Kodlarni saqladim" }).click();
    await page.waitForURL((u) => !u.pathname.endsWith("/password"));
    await page.goto(web + "/uz/assets");
    assert.match(page.url(), /\/assets$/);

    // The cookie of the browser is not readable by scripts and opens nothing.
    const cookies = await context.cookies(), device = cookies.find((c) => c.name === "nazar_device");
    assert.ok(device?.httpOnly && device.sameSite === "Strict");
    await context.clearCookies({ name: "sentinel_session" });
    // A stranger uses up the attempts of this account and of the whole instance.
    const wrong = (name) => fetch(api + "/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: name, password: "wrong" }) }).then((r) => r.status);
    for (let i = 0; i < 12; i += 1) await wrong(username);
    for (let i = 0; i < 40; i += 1) await wrong(`nobody-${i}`);
    assert.equal(await wrong(username), 429);
    await enter(code(secret));
    await page.goto(web + "/uz/assets");
    assert.match(page.url(), /\/assets$/);

    await page.goto(web + "/uz/account/password");
    await page.getByText("Bu hisob uchun ikki bosqichli kirish majburiy").waitFor();
    assert.equal(await page.getByRole("button", { name: "O‘chirish" }).count(), 0);

    await page.goto(web + "/uz/settings/mail");
    await page.getByRole("heading", { name: "Email orqali ogohlantirish" }).waitFor();
    await page.getByLabel("Manzillar").fill("not an address");
    await page.getByRole("button", { name: "Saqlash" }).click();
    await page.locator("form .error").waitFor();
    await page.getByLabel("Manzillar").fill("duty@example.test");
    await page.getByRole("button", { name: "Saqlash" }).click();
    await page.waitForFunction(() => !document.querySelector("form .error"));
    await page.reload();
    assert.equal(await page.getByLabel("Manzillar").inputValue(), "duty@example.test");
    await shot(page, "alert-mail");

    await page.goto(web + "/uz/syslog?tab=sources&new=1");
    const name = `tls-${Date.now().toString(36)}`;
    await page.fill('form input[name="name"]', name);
    await page.fill('form input[name="network"]', `198.18.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}/32`);
    await page.locator('form.scope-form select[name="transport"]').selectOption("tls");
    await page.locator("form.scope-form button").click();
    await page.getByRole("status").first().waitFor();
    assert.equal(await page.getByLabel(`Kanal: ${name}`).inputValue(), "tls");
    await shot(page, "syslog-channel");
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 0, "no sideways scrolling on a phone");
  } finally { await browser.close(); }
});
