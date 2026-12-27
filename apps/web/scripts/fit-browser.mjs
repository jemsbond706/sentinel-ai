// Every page on every kind of screen: nothing sticks out sideways and no empty strips are left at the sides.
//   BOARDS_USER=... BOARDS_PASSWORD=... an administrator
import assert from "node:assert/strict";
import { test } from "node:test";
import { chromium } from "playwright-core";

const web = process.env.WEB_URL ?? "http://127.0.0.1:3000";
const user = process.env.BOARDS_USER, password = process.env.BOARDS_PASSWORD;
const sizes = [[320, 640], [390, 844], [768, 1024], [1366, 768], [1920, 1080], [2560, 1440], [3440, 1440], [3840, 2160]];
const pages = `. ?view=zones account/password account/telegram agents ai ai-defense ai-defense/assets ai-defense/events ai-models ai-shield alert-groups alerts
 assessment assets assurance automation blue briefings calendar collectors configs connections control-audit coverage dashboards datacenter defense detections discover engine
 evidence exercises features graph handover healing hunting incidents insight integrations investigate kb knowledge lessons logs malware mitre monitoring operations passport
 pentest playbooks purple red redteam-ai replay reports schedule scope scores security settings settings/access settings/mail siem soc status syslog systems threat-map
 topology twin vulnerabilities webscan`.split(/\s+/);

test("every page fits every screen", { skip: !password, timeout: 900_000 }, async () => {
  const browser = await chromium.launch({ executablePath: process.env.BROWSER_BIN || undefined });
  const wrong = [];
  try {
    const page = await (await browser.newContext({ viewport: { width: 1366, height: 768 } })).newPage();
    await page.goto(`${web}/uz/sign-in`);
    await page.fill('input[name="username"]', user);
    await page.fill('input[name="password"]', password);
    await page.press('input[name="password"]', "Enter");
    await page.waitForURL((u) => !u.pathname.endsWith("/sign-in"));
    for (const path of pages) {
      await page.setViewportSize({ width: 1366, height: 768 });
      const answer = await page.goto(`${web}/uz/${path === "." ? "" : path}`);
      assert.equal(answer.status(), 200, path);
      await page.waitForLoadState("networkidle", { timeout: 4000 }).catch(() => {});
      for (const [width, height] of sizes) {
        await page.setViewportSize({ width, height });
        await page.waitForTimeout(150);
        const got = await page.evaluate(() => {
          const W = document.documentElement.clientWidth, content = document.querySelector(".content"), box = content.getBoundingClientRect();
          const parent = content.parentElement.getBoundingClientRect(), pad = parseFloat(getComputedStyle(content).paddingLeft);
          let right = 0, left = W;
          for (const e of content.querySelectorAll("*")) {
            const r = e.getBoundingClientRect();
            if (r.width > 40 && r.height > 0 && !e.closest(".sr-only")) { right = Math.max(right, Math.min(r.right, W)); left = Math.min(left, r.left); }
          }
          return { over: document.documentElement.scrollWidth - W, sides: Math.round(Math.max(box.left - parent.left, parent.right - box.right)), empty: Math.round(Math.max(box.right - pad - right, left - box.left - pad)) };
        });
        if (got.over > 0) wrong.push(`${path} at ${width}: ${got.over} px too wide`);
        if (got.sides > 2 || got.empty > 40) wrong.push(`${path} at ${width}: empty sides ${got.sides}/${got.empty}`);
      }
    }
  } finally { await browser.close(); }
  assert.deepEqual(wrong, []);
});
