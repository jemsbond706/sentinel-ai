// Browser flow for platform administration: an operator issues an account with a one-time password, the new
// person is forced to choose their own password, and a non-operator never sees the platform module.
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const password = process.env.SMOKE_PASSWORD;
const shots = process.env.UI_SCREENSHOT_DIR;
const run = Date.now().toString(36);
let browser;

before(async () => { if (password) browser = await chromium.launch({ executablePath: process.env.BROWSER_BIN || undefined }); });
after(async () => { await browser?.close(); });

async function signIn(username, secret = password, viewport = { width: 1440, height: 1000 }) {
  const context = await browser.newContext({ viewport });
  const page = await context.newPage();
  await page.goto(web + "/en/sign-in");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(secret);
  await page.getByRole("button", { name: "Sign in" }).click();
  return { context, page };
}
const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
async function shot(page, name) {
  if (!shots) return;
  await mkdir(shots, { recursive: true });
  await page.screenshot({ path: join(shots, name), fullPage: true });
}

test("operator issues an account; the person must replace the one-time password", { skip: !password || !process.env.SMOKE_OPERATOR }, async () => {
  const { context, page } = await signIn("smoke-operator");
  const username = `ui-${run}`;
  let otp;
  try {
    await page.waitForURL(web + "/en");
    await page.getByRole("button", { name: /^Profile:/ }).click();
    await page.getByRole("link", { name: "Platform administration" }).first().click();
    await page.getByRole("heading", { level: 1, name: "Platform administration" }).waitFor();
    await page.goto(web + "/en/platform?tab=accounts&new=1");
    const form = page.locator("#new");
    await form.getByLabel("Username").fill(username);
    await form.getByLabel("Experience mode").selectOption("easy");
    await form.getByRole("button", { name: "New account" }).click();
    const box = page.getByRole("status").filter({ hasText: `One-time password for ${username}` });
    await box.waitFor();
    otp = (await box.locator(".otp").textContent()).trim();
    assert.match(otp, /^[A-Za-z0-9]{20}$/);
    assert.ok(!page.url().includes(otp), "the password never appears in the URL");
    await page.getByRole("row").filter({ hasText: username }).waitFor();
    assert.equal(await overflow(page), 0);
    await shot(page, "platform-accounts.png");
  } finally { await context.close(); }

  const person = await signIn(username, otp);
  try {
    await person.page.waitForURL(web + "/en/account/password");
    await person.page.getByText("Your account was issued a one-time password").waitFor();
    // Any other page sends the person back to the form.
    await person.page.goto(web + "/en/assets");
    await person.page.waitForURL(web + "/en/account/password");
    await person.page.getByLabel("One-time password").fill(otp);
    await person.page.getByLabel("New password", { exact: true }).fill(password + "-ui");
    await person.page.getByLabel("Repeat new password").fill(password + "-mismatch");
    await person.page.getByRole("button", { name: "Change password" }).click();
    await person.page.getByRole("alert").filter({ hasText: "The two new passwords differ." }).waitFor();
    await person.page.getByLabel("One-time password").fill(otp);
    await person.page.getByLabel("New password", { exact: true }).fill(password + "-ui");
    await person.page.getByLabel("Repeat new password").fill(password + "-ui");
    await person.page.getByRole("button", { name: "Change password" }).click();
    await person.page.getByText("Password changed.").waitFor();
    await person.page.goto(web + "/en/systems");
    await person.page.getByRole("heading", { level: 1, name: "Systems and projects" }).waitFor();
    assert.equal(person.page.url(), web + "/en/systems");
  } finally { await person.context.close(); }
});

test("organization admins do not see platform administration", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  try {
    await page.waitForURL(web + "/en");
    assert.equal(await page.getByRole("link", { name: "Platform administration" }).count(), 0);
    await page.goto(web + "/en/platform");
    await page.getByRole("alert").filter({ hasText: "Operator rights are granted only on the server" }).waitFor();
    await page.goto(web + "/en/systems");
    await page.getByRole("heading", { level: 1, name: "Systems and projects" }).waitFor();
    assert.ok(await page.getByRole("link", { name: "+ Assign a system" }).isVisible(), "org admins manage their own systems");
  } finally { await context.close(); }
});
