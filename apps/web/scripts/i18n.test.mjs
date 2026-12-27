import assert from "node:assert/strict";
import test from "node:test";
import { copy } from "../app/ui-copy.ts";
import { messages } from "../app/messages.ts";
import { inventoryCopy } from "../app/inventory.ts";
import { monitoringCopy } from "../app/monitoring-copy.ts";
import { knowledgeCopy, modelsCopy } from "../app/knowledge-copy.ts";
import { logsCopy } from "../app/logs-copy.ts";
import { scopeCopy } from "../app/scope-copy.ts";
import { modulesCopy } from "../app/modules-copy.ts";
import { secopsCopy } from "../app/secops-copy.ts";
import { syslogCopy } from "../app/syslog-copy.ts";
import { platformCopy } from "../app/platform-copy.ts";
import { homeCopy } from "../app/home-copy.ts";
import { telegramCopy } from "../app/telegram-copy.ts";
import { metricsCopy } from "../app/metrics-copy.ts";
import { webscanCopy } from "../app/webscan-copy.ts";
import { siemCopy } from "../app/siem-copy.ts";
import { intelCopy } from "../app/intel-copy.ts";
import { collectorsCopy } from "../app/collectors-copy.ts";
import { dashboardCopy } from "../app/dashboard-copy.ts";
import { zonesCopy } from "../app/zones-copy.ts";
import { topologyCopy } from "../app/topology-copy.ts";
import { pentestCopy } from "../app/pentest-copy.ts";
import { aiCopy } from "../app/ai-defense-copy.ts";
import { utcStamp } from "../app/boards/format.ts";

function flatten(value, prefix = "") {
  if (Array.isArray(value)) return [[prefix + "[]" + value.length, value.every((item) => typeof item === "string" && item.trim())]];
  if (value && typeof value === "object") return Object.entries(value).flatMap(([key, child]) => flatten(child, prefix ? `${prefix}.${key}` : key));
  return [[prefix, typeof value === "string" ? value.trim().length > 0 : true]];
}

for (const [name, dictionary] of Object.entries({ ui: copy, messages, inventory: inventoryCopy, monitoring: monitoringCopy, knowledge: knowledgeCopy, models: modelsCopy, logs: logsCopy, scope: scopeCopy, modules: modulesCopy, secops: secopsCopy, syslog: syslogCopy, platform: platformCopy, home: homeCopy, telegram: telegramCopy, metrics: metricsCopy, webscan: webscanCopy, siem: siemCopy, intel: intelCopy, collectors: collectorsCopy, dashboard: dashboardCopy, zones: zonesCopy, topology: topologyCopy, pentest: pentestCopy, aiDefense: aiCopy })) {
  test(`${name}: every locale has identical, non-empty keys`, () => {
    const reference = flatten(dictionary.en);
    for (const locale of Object.keys(dictionary).filter((key) => key !== "en")) {
      const other = flatten(dictionary[locale]);
      assert.deepEqual(other.map(([key]) => key), reference.map(([key]) => key), `${name}.${locale} keys differ from en`);
      assert.ok(other.every(([, ok]) => ok), `${name}.${locale} has an empty string`);
    }
  });
}

test("template placeholders are preserved across locales", () => {
  const placeholders = (text) => (String(text).match(/\{\w+\}/g) ?? []).sort().join();
  const walk = (en, other, path) => {
    if (typeof en === "string") assert.equal(placeholders(other), placeholders(en), path);
    else if (en && typeof en === "object") for (const key of Object.keys(en)) walk(en[key], other[key], `${path}.${key}`);
  };
  walk(copy.en, copy.uz, "ui");
  walk(copy.en, copy.ru, "ui.ru");
  walk(aiCopy.en, aiCopy.uz, "aiDefense");
  walk(aiCopy.en, aiCopy.ru, "aiDefense.ru");
});

test("handover timestamps show absolute UTC across offsets and year boundaries", () => {
  assert.equal(utcStamp("2026-12-26T01:02:03+05:00"), "2026-12-25 20:02:03 UTC");
  assert.equal(utcStamp("2026-12-31T23:59:59-05:00"), "2027-01-01 04:59:59 UTC");
  assert.equal(utcStamp("2026-12-25T20:02:03Z"), "2026-12-25 20:02:03 UTC");
  for (const value of [null, undefined, "", "invalid", "2026-12-25T20:02:03"]) assert.equal(utcStamp(value), "—");
});
