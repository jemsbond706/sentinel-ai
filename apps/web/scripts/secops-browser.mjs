// Browser flow for incidents, playbooks, vulnerabilities, MITRE ATT&CK, syslog sources and the roadmap pages.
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

async function signIn(username, viewport = { width: 1440, height: 1000 }) {
  const context = await browser.newContext({ viewport });
  // Expert mode shows every module group.
  await context.addCookies([{ name: "sentinel_mode", value: "expert", url: web }]);
  const page = await context.newPage();
  await page.goto(web + "/en/sign-in");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL(web + "/en");
  return { context, page };
}

async function shot(page, name) {
  if (!shots) return;
  await mkdir(shots, { recursive: true });
  await page.screenshot({ path: join(shots, name), fullPage: true });
}

const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

test("admin works an incident end to end in the browser", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  try {
    await page.goto(web + "/en/incidents?new=1");
    await page.getByRole("heading", { name: "Incidents", level: 1 }).waitFor();
    await page.getByLabel("Title").fill(`Ransom note on file server ${run}`);
    await page.locator("#new").getByLabel("Severity").selectOption("critical");
    await page.getByLabel("MITRE ATT&CK techniques").fill("T1486, t1490");
    await page.getByRole("button", { name: "New incident" }).click();
    await page.waitForURL(/\/en\/incidents\/[0-9a-f-]{36}\?result=saved/);
    await page.getByText("Saved.").waitFor();
    assert.ok(await page.getByRole("link", { name: "T1486" }).isVisible());

    await page.getByLabel("Attach playbook").selectOption("ransomware");
    await page.getByRole("button", { name: "Attach playbook" }).click();
    await page.getByRole("heading", { name: "Ransomware", level: 3 }).waitFor();
    const first = page.locator(".checklist li").first().getByRole("button");
    await first.click();
    await page.getByText("1 of 7 steps").waitFor();

    await page.getByLabel("New status").selectOption("contained");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByText("Saved.").waitFor();
    assert.ok(await page.locator(".incident-badges").getByText("Contained").isVisible());
    await page.getByLabel("New status").selectOption("resolved");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByText("Write a short note explaining this change.").waitFor();
    await shot(page, "incident-detail-en.png");

    await page.goto(web + "/en/mitre?q=T1486");
    await page.getByRole("heading", { name: "MITRE ATT&CK", level: 1 }).waitFor();
    const cell = page.locator("#T1486");
    assert.match(await cell.getAttribute("class"), /active/);
    await shot(page, "mitre-en.png");
  } finally { await context.close(); }
});

test("vulnerability register and playbook library render; viewer is read-only", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  try {
    await page.goto(web + "/en/vulnerabilities?new=1");
    await page.getByRole("heading", { name: "Vulnerabilities", level: 1 }).waitFor();
    await page.getByLabel("Title").fill(`OpenSSH regreSSHion ${run}`);
    await page.getByLabel("CVSS score (0.1–10)").fill("8.1");
    await page.getByLabel("CVE IDs (comma-separated)").fill(`CVE-2024-6387, CVE-2026-${String(10000 + Math.floor(Math.random() * 89999))}`);
    await page.getByRole("button", { name: "Record a vulnerability" }).click();
    await page.getByText("Saved.").waitFor();
    const row = page.locator("details.vuln[open]");
    assert.ok(await row.getByText("High").first().isVisible());
    assert.ok(await row.getByText("CVE-2024-6387").isVisible());
    await shot(page, "vulnerabilities-en.png");

    await page.goto(web + "/en/playbooks");
    await page.getByRole("heading", { name: "Response playbooks", level: 1 }).waitFor();
    assert.equal(await page.locator(".playbook-card").count(), 6);
    await shot(page, "playbooks-en.png");
  } finally { await context.close(); }

  const viewer = await signIn("smoke-viewer");
  try {
    await viewer.page.goto(web + "/en/incidents");
    await viewer.page.getByText("Only administrators can change records.").waitFor();
    assert.equal(await viewer.page.getByRole("button", { name: "New incident" }).count(), 0);
  } finally { await viewer.context.close(); }
});

test("every planned module opens an honest roadmap page; nothing overflows on a phone", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-user-other", { width: 375, height: 800 });
  try {
    for (const path of ["learning"]) {
      const response = await page.goto(`${web}/uz/${path}`);
      assert.equal(response.status(), 200, path);
      await page.getByText("Hali ishlamaydi").waitFor();
      assert.ok(await page.getByRole("heading", { name: "Xavfsizlik qoidalari" }).isVisible(), path);
      assert.ok(await overflow(page) <= 1, `${path} overflows`);
    }
    // With a streaming loading boundary the status can already be 200, so check the rendered not-found page.
    await page.goto(`${web}/uz/not-a-module`);
    await page.getByText("This page could not be found").waitFor();
    // Modules that used to be roadmap pages and now run on real data.
    for (const path of ["dashboards", "soc", "reports", "settings", "topics/ups", "incidents", "vulnerabilities", "playbooks", "mitre", "syslog", "siem", "hunting", "agents", "configs", "ai-shield", "pentest", "threat-map", "threat-map?demo=1"]) {
      await page.goto(`${web}/uz/${path}`);
      await page.locator("main h1").first().waitFor();
      assert.ok(await overflow(page) <= 1, `${path} overflows`);
      await shot(page, `${path.replace(/\W/g, "-")}-uz-375.png`);
    }
  } finally { await context.close(); }
});

test("each zone has its own live map, coverage on the home page; nothing overflows on a phone", { skip: !password }, async () => {
  for (const viewport of [{ width: 1440, height: 1000 }, { width: 375, height: 812 }]) {
    const { context, page } = await signIn("smoke-viewer", viewport);
    const errors = [];
    page.on("pageerror", (error) => errors.push(String(error)));
    try {
      for (const [path, selector] of [["/uz/status?view=details", ".system-map canvas"], ["/uz/blue?view=details", ".blue-map canvas"], ["/uz/red?view=details", ".red-radar canvas"], ["/uz?view=zones", ".coverage"]]) {
        await page.goto(web + path);
        const element = page.locator(selector).first();
        await element.waitFor();
        if (selector.endsWith("canvas")) {
          const box = await element.boundingBox();
          assert.ok(box.width >= viewport.width * 0.6 && box.height >= 300, `${path} map is large enough (${box.width}x${box.height})`);
        }
        assert.ok(await overflow(page) <= 1, `${path} at ${viewport.width}px`);
        await shot(page, `live-${path.replace(/\W/g, "-")}-${viewport.width}.png`);
      }
      await page.goto(web + "/uz/status?view=details");
      await page.getByRole("button", { name: "To‘liq ekran" }).first().waitFor();
      assert.deepEqual(errors, []);
    } finally {
      await context.close();
    }
  }
});

test("syslog page: admin registers, disables and removes a source; viewer only reads", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  const name = `edge-fw-${run}`;
  const network = `198.51.100.${1 + Math.floor(Math.random() * 254)}/32`;
  try {
    await page.goto(web + "/en/syslog?tab=sources&new=1");
    await page.getByRole("heading", { name: "Syslog", level: 1 }).waitFor();
    assert.ok(await page.getByRole("heading", { name: /Receiver: Online/ }).isVisible());
    await page.getByLabel("Network or address").fill("10.0.0.0/8");
    await page.getByLabel("Name", { exact: true }).fill(name);
    await page.getByRole("button", { name: "Register source" }).click();
    await page.getByText("The network is too large").waitFor();

    await page.getByLabel("Name", { exact: true }).fill(name);
    await page.getByLabel("Network or address").fill(network);
    await page.getByRole("button", { name: "Register source" }).click();
    await page.getByText("Source registered.").waitFor();
    const row = page.locator("tr", { hasText: name });
    assert.ok(await row.getByText(network).isVisible());
    await shot(page, "syslog-en-1440.png");

    await row.getByRole("button", { name: "Disable" }).click();
    await page.getByText("Source disabled.").waitFor();
    assert.ok(await page.locator("tr", { hasText: name }).getByRole("button", { name: "Enable" }).isVisible());

    await page.locator("tr", { hasText: name }).locator("summary", { hasText: "Remove" }).click();
    await page.locator("tr", { hasText: name }).getByRole("button", { name: "Remove source" }).click();
    await page.getByText("Source removed.").waitFor();
    assert.equal(await page.locator("tr", { hasText: name }).count(), 0);
  } finally { await context.close(); }

  const viewer = await signIn("smoke-viewer");
  try {
    await viewer.page.goto(web + "/en/syslog?tab=sources");
    await viewer.page.getByText("Viewers can read messages").waitFor();
    assert.equal(await viewer.page.getByRole("button", { name: "Register source" }).count(), 0);
    assert.equal(await viewer.page.getByRole("button", { name: "Disable" }).count(), 0);
  } finally { await viewer.context.close(); }
});

test("Red and Blue zones: their own environment and an operator console that answers from Nazar's data", { skip: !password }, async () => {
  // One sign-in for both screen sizes: logins are rate limited per account.
  const { context, page } = await signIn("smoke-viewer");
  try {
    for (const viewport of [{ width: 1440, height: 1000 }, { width: 375, height: 800 }]) {
      await page.setViewportSize(viewport);
      for (const zone of ["red", "blue"]) {
        await page.goto(`${web}/en/${zone}?view=details`);
        assert.equal(await page.locator(".app").getAttribute("data-zone"), zone);
        const input = page.locator(`#ops-${zone}-input`);
        // One click: the overview, ending with a plain next step.
        await page.locator(`.ops-${zone} .ops-chip`).first().click();
        await page.locator(`.ops-${zone} .ops-out.t-accent`).last().waitFor();
        // Typed: a command of the other team is refused, an unknown one too, and nothing leaves the console.
        await input.fill(zone === "red" ? "hunt password" : "check 10.0.0.1");
        await input.press("Enter");
        await page.getByText("belongs to the other team's console").waitFor();
        await input.fill("nmap -sS 10.0.0.0/24");
        await input.press("Enter");
        await page.getByText("command not found: nmap").waitFor();
        if (zone === "red") {
          await input.fill("check 10.0.10.30");
          await input.press("Enter");
          await page.locator(".ops-red .t-ok, .ops-red .t-bad").filter({ hasText: "10.0.10.30" }).last().waitFor();
        } else {
          await input.fill("ttp T1110");
          await input.press("Enter");
          await page.locator(".ops-blue .t-accent").filter({ hasText: "T1110" }).waitFor();
        }
        await input.fill("goto " + (zone === "red" ? "scope" : "incidents"));
        await input.press("Enter");
        await page.waitForURL(`${web}/en/${zone === "red" ? "scope" : "incidents"}`);
        assert.ok(await overflow(page) <= 1);
      }
      if (viewport.width > 1000) await shot(page, "zone-console.png");
    }
  } finally { await context.close(); }
});

test("SOAR: an administrator adds, switches off and deletes a rule; viewers only read", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  try {
    await page.goto(web + "/en/automation");
    await page.getByRole("heading", { name: "Waiting for a person" }).waitFor();
    await page.getByRole("heading", { name: "Connected systems and devices" }).waitFor();
    // Custom rule: the form lists only valid triggers and steps, the API refuses a block on a device alert.
    const name = `smoke-rule-${run}`;
    await page.locator(".soar-custom summary").click();
    await page.getByLabel("Name").fill(name);
    await page.locator('.soar-form select[name="trigger"]').selectOption("device_down");
    await page.getByLabel("Prepare a firewall block — an administrator approves").check();
    await page.getByRole("button", { name: "Create rule" }).click();
    await page.getByText("These steps do not fit this trigger.").waitFor();
    await page.locator(".soar-custom summary").click();
    await page.getByLabel("Name").fill(name);
    await page.locator('.soar-form select[name="trigger"]').selectOption("device_down");
    await page.getByLabel("Open an incident with the evidence").check();
    await page.getByLabel("Notify (Telegram, activity log)").check();
    await page.getByRole("button", { name: "Create rule" }).click();
    await page.getByText("Rule created.").waitFor();
    const rule = page.locator(".soar-rule", { hasText: name });
    await rule.getByRole("button", { name: "Turn off" }).click();
    await page.getByText("Rule turned off.").waitFor();
    await shot(page, "soar.png");
    await page.locator(".soar-rule", { hasText: name }).locator("summary", { hasText: "Delete" }).click();
    await page.locator(".soar-rule", { hasText: name }).getByRole("button", { name: "Delete this rule" }).click();
    await page.getByText("Rule deleted.").waitFor();
    assert.equal(await page.locator(".soar-rule", { hasText: name }).count(), 0);
    assert.ok(await overflow(page) <= 1);
  } finally { await context.close(); }

  const viewer = await signIn("smoke-viewer", { width: 375, height: 800 });
  try {
    await viewer.page.goto(web + "/en/automation");
    await viewer.page.getByText("Only an administrator can change rules.").waitFor();
    assert.equal(await viewer.page.getByRole("button", { name: "Create rule" }).count(), 0);
    assert.ok(await overflow(viewer.page) <= 1);
  } finally { await viewer.context.close(); }
});

test("File analysis: a ransomware-like script is flagged with reasons, without being run", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  try {
    await page.goto(web + "/en/malware");
    await page.locator('input[type="file"]').setInputFiles({
      name: `update-${run}.bat`, mimeType: "text/plain",
      buffer: Buffer.from("@echo off\r\nvssadmin delete shadows /all /quiet\r\nwevtutil cl System\r\necho Your files have been encrypted > README.txt\r\n"),
    });
    await page.getByRole("button", { name: "Analyse" }).click();
    await page.waitForURL(/\/en\/malware\/[0-9a-f-]{36}$/);
    await page.getByText(`Malicious: update-${run}.bat`).waitFor();
    await page.getByText("Deletes backups and shadow copies").waitFor();
    await page.getByText("Clears Windows event logs").waitFor();
    assert.ok(await overflow(page) <= 1);
    await shot(page, "malware-report.png");
    await page.goto(web + "/en/malware");
    await page.getByRole("link", { name: `update-${run}.bat` }).waitFor();
  } finally { await context.close(); }
});

test("Continuous assessment: a phone is assessed at once, with how to fix, and fixing it closes the finding", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  const name = `Smoke phone ${run}`;
  try {
    await page.goto(web + "/en/assessment");
    await page.getByRole("heading", { level: 1, name: "Continuous assessment" }).waitFor();
    await page.getByText("Add a phone or tablet").click();
    await page.getByLabel("Name").fill(name);
    await page.getByLabel("OS version").fill("11");
    await page.getByLabel("Screen lock (PIN/password)").selectOption("no");
    await page.getByRole("button", { name: "Add", exact: true }).click();
    await page.waitForURL(/\/en\/assessment\/mobile\/[0-9a-f-]{36}\?result=added$/);
    await page.getByText("Phone OS no longer gets security updates").waitFor();
    await page.getByText("No screen lock").waitFor();
    assert.ok(await overflow(page) <= 1);
    await shot(page, "assessment-phone.png");
    // The owner fixes it: the next assessment confirms and closes the finding.
    await page.getByLabel("OS version").fill("16");
    await page.getByLabel("Screen lock (PIN/password)").selectOption("yes");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await page.waitForURL(/\?result=saved$/);
    await page.getByRole("heading", { name: /Fixed \(confirmed by a re-check\)/ }).waitFor();
    await page.getByRole("button", { name: "Remove from assessment" }).click();
    await page.waitForURL(/\/en\/assessment\?result=deleted$/);
  } finally { await context.close(); }
});

test("Control audit: a loose firewall config is flagged with evidence and how to fix", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  try {
    await page.goto(web + "/en/control-audit");
    await page.getByRole("heading", { level: 1, name: "Firewall & control audit" }).waitFor();
    await page.locator("textarea[name='config']").fill(
      "-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp --dport 23 -j ACCEPT\n-A INPUT -p tcp --dport 3306 -j ACCEPT\n");
    await page.locator("input[name='name']").fill(`fw-${run}`);
    await page.getByRole("button", { name: "Audit", exact: true }).click();
    await page.waitForURL(/\/en\/control-audit\/[0-9a-f-]{36}$/);
    await page.getByText("A dangerous service is open to the whole internet").first().waitFor();
    await page.getByText("Telnet (23) open to the internet").first().waitFor();
    assert.ok(await overflow(page) <= 1);
    await shot(page, "control-audit.png");
    await page.goto(web + "/en/control-audit");
    await page.getByRole("link", { name: `fw-${run}` }).waitFor();
  } finally { await context.close(); }
});

test("Blue team defence: coverage grid and the safety note render", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  try {
    await page.goto(web + "/en/defense");
    await page.getByRole("heading", { level: 1, name: "Defence coverage & attack chains" }).waitFor();
    await page.getByRole("heading", { name: "Security-control coverage" }).waitFor();
    await page.getByText("Firewall", { exact: true }).first().waitFor();
    await page.getByText("SIEM & log collection").first().waitFor();
    assert.ok(await overflow(page) <= 1);
    await shot(page, "defense.png");
  } finally { await context.close(); }
});

test("AI red-team planner: an admin generates a scope-gated mobile plan with benign EICAR artifact", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-approver");
  try {
    await page.goto(web + "/en/redteam-ai");
    await page.getByRole("heading", { level: 1, name: "AI red-team planner" }).waitFor();
    await page.locator("input[name='target_name']").fill(`phones-${run}`);
    await page.locator("select[name='target_kind']").selectOption("mobile");
    await page.getByRole("button", { name: "Generate a plan" }).click();
    await page.waitForURL(/\/en\/redteam-ai\/[0-9a-f-]{36}$/);
    await page.getByRole("heading", { name: "Anti-malware control test" }).waitFor();
    await page.getByText("EICAR-STANDARD-ANTIVIRUS-TEST-FILE", { exact: false }).first().waitFor();
    await page.getByText("No approved scope").first().waitFor();
    assert.ok(await overflow(page) <= 1);
    await shot(page, "redteam-ai.png");
    await page.goto(web + "/en/redteam-ai");
    await page.getByRole("link", { name: `phones-${run}` }).waitFor();
  } finally { await context.close(); }
});

test("lab isolates each replay, pauses, rewinds and exports only visible test events", { skip: !password }, async () => {
  const { context, page } = await signIn("smoke-user-other", { width: 375, height: 800 });
  try {
    await page.goto(web + "/uz/lab");
    const lab = page.getByRole("region", { name: "Elektr va UPS" });
    const button = name => page.getByRole("button", { name, exact: true });
    await lab.getByText("mains=lost battery=86%").waitFor();
    await button("Keyingi bosqich").click();
    await lab.getByText("srv-backup unreachable checks=2").waitFor();
    await button("Davom etish").click();
    await button("Pauza").click();
    await button("Boshiga").click();
    assert.equal(await lab.getByText("srv-backup unreachable checks=2").count(), 0);
    await button("Filial aloqasi").click();
    await page.getByLabel("Tezlik", { exact: true }).selectOption("4");
    await button("Boshlash").click();
    await button("Takrorlash").waitFor();
    const href = await page.getByRole("link", { name: "Logni yuklash" }).getAttribute("href");
    const rows = JSON.parse(decodeURIComponent(href.slice(href.indexOf(",") + 1)));
    assert.equal(rows.length, 5);
    assert.ok(rows.every(row => row.synthetic && row.scenario === "network"));
    assert.ok(await overflow(page) <= 1);
    await button("Takrorlash").click();
    await button("Kirish nazorati").click();
    await button("Boshlash").waitFor();
    assert.equal(await page.getByText("reachable=3/3 loss=0%").count(), 0);
    await button("Zaxira nusxasi").click();
    await page.getByText("backup=B04 state=failed").waitFor();
  } finally { await context.close(); }
});
