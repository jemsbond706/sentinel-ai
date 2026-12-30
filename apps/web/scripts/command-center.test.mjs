import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as L from "../app/intel/command-logic.ts";
import { commandWords } from "../app/intel/words-command.ts";
import { allWords } from "../app/intel/words.ts";
import { boardWorkspace, homeOf, isPlace, isWorkspace, menuItems, menus, placeIds, places, workspaceIds, workspaceOf, wsHref } from "../app/workspaces.ts";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const ask = (query) => new URLSearchParams(query);
const agent = (id, more = {}) => ({ id, slug: id.toLowerCase(), name: `Agent ${id}`, group: "blue", kind: "analysis", purpose: "", implementation: "IMPLEMENTED", health: "READY", reason: "", connectors: [], ...more });
const agents = [
  agent("B01", { name: "Alert triage", purpose: "Ogohlantirishlarni saralaydi", connectors: [{ key: "siem", name: "SIEM" }] }),
  agent("S03", { group: "system", name: "Uzilishlar tahlili", health: "NOT_CONFIGURED", reason: "Zabbix ulanmagan", connectors: [{ key: "zabbix", name: "Zabbix" }, { key: "siem", name: "SIEM" }] }),
  agent("R07", { group: "red", name: "Scope guard", implementation: "PLANNED", health: "DISABLED" }),
  agent("C01", { group: "command", name: "Rahbar agent", purpose: "Bo‘limlar xulosasini yig‘adi", health: "DEGRADED" }),
];

test("the command center is a fifth place and never a dashboard workspace", () => {
  assert.deepEqual(workspaceIds, ["system", "blue", "red", "ai"]);
  assert.deepEqual(placeIds, ["system", "blue", "red", "ai", "command"]);
  assert.equal(isWorkspace("command"), false);
  assert.equal(isPlace("command"), true);
  assert.equal(boardWorkspace("command"), null);
  assert.equal(boardWorkspace("blue"), "blue");
  assert.equal(places.command.path, "/command");
  assert.ok(!("board" in places.command));
  for (const id of workspaceIds) assert.equal(places[id], (places)[id]);
  for (const text of [places.command.name, places.command.text]) { assert.equal(text.length, 3); assert.ok(text.every((s) => s.trim())); }
});
test("the command menu holds every section, each behind a permission module", () => {
  const items = menuItems("command"), paths = items.map((i) => i.href);
  for (const path of ["/command", "/command/director", "/command/agents", "/command/tasks", "/incidents", "/briefings", "/command/connectors", "/command/approvals", "/evidence", "/knowledge", "/command/audit", "/command/settings",
    "/command/soc-units", "/command/compliance", "/command/policies", "/command/audit-continuous", "/command/remediation", "/command/soc-effectiveness", "/command/head-report"])
    assert.ok(paths.includes(path), path);
  assert.equal(new Set(items.map((i) => i.id)).size, items.length);
  for (const item of items) { assert.ok(item.module, item.id); assert.equal(item.href.startsWith("/command") ? item.module : "agents", "agents", item.id); assert.equal(item.label.length, 3); }
  assert.deepEqual(menus.command.groups.map((g) => g.id), ["learn", "grc"]);
});
test("links and addresses: own pages need no word, borrowed pages say where they were opened", () => {
  assert.equal(wsHref("uz", "command", "/command/agents"), "/uz/command/agents");
  assert.equal(wsHref("uz", "blue", "/command"), "/uz/command");
  assert.equal(wsHref("ru", "command", "/incidents"), "/ru/incidents?ws=command");
  assert.equal(workspaceOf("/uz/command/agents/B01", null, "blue"), "command");
  assert.equal(workspaceOf("/uz/incidents", "command", "blue"), "command");
  assert.equal(workspaceOf("/uz/commander", null, "blue") === "command", false);
  // A dashboard page is never the command center's, whatever the address says.
  assert.notEqual(workspaceOf("/uz/dashboards/tpl:soc-main", "command", "blue"), "command");
  assert.equal(workspaceOf("/uz/dashboards/tpl:blue-main", null, "command") === "command", false);
  assert.equal(workspaceOf("/uz/discover", "command", "command") === "command", false);
  assert.equal(workspaceOf("/uz/reports", null, "command") === "command", false);
  assert.equal(workspaceOf("/uz/account", null, "command"), "command");
  assert.notEqual(workspaceOf("/uz/discover", "command", null), "command");
  assert.equal(homeOf("/evidence", "command"), "command");
  // The four workspaces behave as before.
  assert.equal(wsHref("uz", "blue", "/incidents"), "/uz/incidents");
  assert.equal(wsHref("uz", "ai", "/dashboards"), "/uz/dashboards?ws=ai");
  assert.equal(workspaceOf("/uz/dashboards", "red", "blue"), "red");
  assert.equal(workspaceOf("/uz", null, "ai"), "ai");
});
test("states have a tone, and what does not work is never green", () => {
  assert.deepEqual(L.HEALTH.map(L.healthTone), ["good", "warn", "bad", "", ""]);
  assert.deepEqual(L.IMPLEMENTATION.map(L.implementationTone), ["", "info", "info", "good"]);
  assert.deepEqual(L.CONNECTOR_STATES.map(L.connectorTone), ["", "good", "warn", "bad", "bad", ""]);
  assert.deepEqual(L.PLAN_STATES.map(L.planTone), ["warn", "good", "bad", "", "bad"]);
  assert.deepEqual(L.TASK_STATES.map(L.taskTone), ["info", "info", "warn", "warn", "warn", "good", "bad", "bad", "", "", "bad"]);
  assert.deepEqual(["ok", "warn", "bad", "info", "other"].map(L.levelTone), ["good", "warn", "bad", "info", ""]);
  for (const tone of [L.healthTone, L.taskTone, L.connectorTone, L.planTone, L.severityTone, L.verificationTone]) for (const odd of ["", "toString", "__proto__", null, undefined, "ready"]) assert.equal(tone(odd), "");
  assert.deepEqual(L.TASK_STATES.filter(L.isActive), ["QUEUED", "RUNNING", "WAITING_INPUT", "WAITING_APPROVAL", "RETRYING"]);
});
test("agent filter: group, health, readiness, connector and every word of the search", () => {
  const plain = L.readAgentFilter(ask(""));
  assert.deepEqual(plain, { q: "", group: "", health: "", implementation: "", connector: "", view: "cards", dense: false });
  const ids = (patch) => L.filterAgents(agents, { ...plain, ...patch }).map((a) => a.id);
  assert.deepEqual(ids({}), ["B01", "S03", "R07", "C01"]);
  assert.deepEqual(ids({ group: "system" }), ["S03"]);
  assert.deepEqual(ids({ health: "DISABLED" }), ["R07"]);
  assert.deepEqual(ids({ implementation: "PLANNED" }), ["R07"]);
  assert.deepEqual(ids({ connector: "siem" }), ["B01", "S03"]);
  assert.deepEqual(ids({ connector: "siem", group: "system" }), ["S03"]);
  assert.deepEqual(ids({ q: "b01" }), ["B01"]);
  assert.deepEqual(ids({ q: "  ZABBIX  ulanmagan " }), ["S03"]);
  assert.deepEqual(ids({ q: "zabbix triage" }), []);
  assert.deepEqual(ids({ q: "bo'limlar" }), ["C01"]);
  assert.deepEqual(ids({ q: "siem" }), ["B01", "S03"]);
  assert.deepEqual(ids({ q: "nothing-like-this" }), []);
  assert.deepEqual(L.connectorChoices(agents), [["siem", "SIEM"], ["zabbix", "Zabbix"]]);
  assert.deepEqual(L.countBy(agents, (a) => a.group), { blue: 1, system: 1, red: 1, command: 1 });
});
test("a filter survives the address, and an address cannot smuggle an unknown value", () => {
  const f = { q: "alert triage", group: "blue", health: "READY", implementation: "LIVE_VERIFIED", connector: "siem", view: "table", dense: true };
  const written = L.writeAgentFilter(f);
  assert.equal(written, "q=alert+triage&group=blue&health=READY&implementation=LIVE_VERIFIED&connector=siem&view=table&dense=1");
  assert.deepEqual(L.readAgentFilter(ask(written)), f);
  assert.equal(L.writeAgentFilter(L.readAgentFilter(ask(""))), "");
  assert.deepEqual(L.readAgentFilter(ask("group=admin&health=ready&implementation=DONE&connector=<script>&view=grid&dense=yes&q=" + "x".repeat(200))),
    { q: "x".repeat(80), group: "", health: "", implementation: "", connector: "", view: "cards", dense: false });
  const c = { q: "fw", category: "Network", status: "AUTH_FAILED", priority: "P0" };
  assert.deepEqual(L.readConnectorFilter(ask(L.writeConnectorFilter(c))), c);
  assert.deepEqual(L.readConnectorFilter(ask("status=UP&priority=P9&category=%3Cb%3E")), { q: "", category: "", status: "", priority: "" });
  assert.deepEqual(L.readTaskFilter(ask("agent=B01&state=FAILED")), { agent: "B01", state: "FAILED" });
  assert.deepEqual(L.readTaskFilter(ask("agent=B01%26x%3D1&state=done")), { agent: "", state: "" });
  assert.equal(L.writeTaskFilter({ agent: "", state: "RUNNING" }), "state=RUNNING");
});
test("connector filter", () => {
  const rows = [{ key: "zabbix", name: "Zabbix", category: "Monitoring", priority: "P0", status: "CONNECTED", reason: "" }, { key: "fortigate", name: "FortiGate", category: "Network", priority: "P1", status: "NOT_CONFIGURED", reason: "manzil kiritilmagan" }];
  const keys = (patch) => L.filterConnectors(rows, { q: "", category: "", status: "", priority: "", ...patch }).map((c) => c.key);
  assert.deepEqual(keys({}), ["zabbix", "fortigate"]);
  assert.deepEqual(keys({ status: "NOT_CONFIGURED" }), ["fortigate"]);
  assert.deepEqual(keys({ priority: "P0", category: "Monitoring" }), ["zabbix"]);
  assert.deepEqual(keys({ q: "manzil" }), ["fortigate"]);
  assert.deepEqual(keys({ category: "Network", priority: "P0" }), []);
});
test("periods, tabs, links, confidence, durations", () => {
  assert.deepEqual(["24", "168", "720", "12", "", null, "24h"].map(L.periodOf), [24, 168, 720, 24, 24, 24, 24]);
  assert.equal(L.tabOf("tests"), "tests");
  assert.equal(L.tabOf("admin"), "general");
  assert.equal(L.AGENT_TABS.length, 9);
  assert.deepEqual(["/incidents/7", "/evidence?id=1", "//evil.example", "https://evil.example", "javascript:alert(1)", "/\\evil", "/a b", "", null, "/x?next=http://e"].map(L.safePath), ["/incidents/7", "/evidence?id=1", null, null, null, null, null, null, null, null]);
  assert.deepEqual([0, 0.5, 0.994, 1, 1.2, -0.1, NaN, null, undefined].map(L.confidencePercent), [0, 50, 99, 100, null, null, null, null, null]);
  assert.deepEqual([350, 4200, 185_000, 0, -1, null, NaN].map(L.duration), ["350 ms", "4.2 s", "3 min 5 s", "0 ms", null, null, null]);
  assert.deepEqual([59, 600, 7200, 200_000, -5, null].map(L.age), [[0, "minutes"], [10, "minutes"], [2, "hours"], [2, "days"], null, null]);
  assert.deepEqual(["logs", 3, { text: "a" }, { name: "b", id: "c" }, { x: 1 }, null].map(L.plain), ["logs", "3", "a", "b", '{"x":1}', ""]);
  assert.deepEqual([L.within("  ab ", 3, 300), L.within("abc", 3, 300), L.within("x".repeat(301), 3, 300)], [false, true, false]);
});
test("agents come in six groups: the control assessment agents are the sixth", () => {
  assert.deepEqual([...L.GROUPS], ["blue", "system", "red", "ai", "command", "grc"]);
  const filter = L.readAgentFilter(ask("group=grc"));
  assert.equal(filter.group, "grc");
  assert.deepEqual(L.filterAgents([...agents, agent("C13", { group: "grc", name: "Control assessor" })], filter).map((a) => a.id), ["C13"]);
  assert.equal(allWords.cc_g_grc.split("|").length, 3);
});
test("every state, tab and section the pages can show has words in three languages", () => {
  const need = [
    ...L.GROUPS.map((x) => `cc_g_${x}`), ...L.HEALTH.map((x) => `cc_h_${x}`), ...L.IMPLEMENTATION.map((x) => `cc_i_${x}`), ...L.TASK_STATES.map((x) => `cc_s_${x}`), ...L.TRIGGERS.map((x) => `cc_t_${x}`),
    ...L.CONNECTOR_STATES.map((x) => `cc_c_${x}`), ...L.VERIFICATION.map((x) => `cc_v_${x}`), ...L.PLAN_STATES.map((x) => `cc_pl_${x}`), ...L.MODES.flatMap((x) => [`cc_mode_${x}`, `cc_mode_${x}_note`]),
    ...L.SEVERITIES.map((x) => `cc_sev_${x}`), ...L.SECTIONS.map((x) => `cc_sec_${x}`), ...L.PERIODS.map((x) => `cc_p_${x}`), ...L.AGENT_TABS.map((x) => `cc_tab_${x}`),
    ...["ok", "warn", "bad", "info"].map((x) => `cc_level_${x}`), ...["minutes", "hours", "days"].map((x) => `cc_age_${x}`), "cc_adapter_built", "cc_adapter_planned", "e_cc_too_short", "e_own_request", "e_permission_denied", "e_not_found",
  ];
  for (const key of need) assert.ok(Object.hasOwn(allWords, key), `no words for "${key}"`);
  for (const [key, text] of Object.entries(commandWords)) {
    assert.match(key, /^(cc_|e_)/, key);
    assert.equal(allWords[key], text, `${key} is overwritten by another file`);
    assert.equal(text.split("|").length, 3, key);
  }
  const others = read("../app/intel/words.ts") + read("../app/intel/words-soc.ts");
  for (const key of Object.keys(commandWords)) assert.ok(!new RegExp(`(^|[\\s,{])${key}: "`, "m").test(others), `${key} is also written elsewhere`);
  const mine = read("../app/intel/words-command.ts"), keys = [...mine.matchAll(/(?:^\s*|", )(\w+): "/gm)].map((m) => m[1]);
  assert.deepEqual(keys.filter((k, i) => keys.indexOf(k) !== i), []);
  assert.equal(keys.length, Object.keys(commandWords).length);
  const tabs = (n) => L.AGENT_TABS.map((x) => allWords[`cc_tab_${x}`].split("|")[n]);
  assert.deepEqual(tabs(0), ["Umumiy", "Vazifalar", "Natijalar va hisobotlar", "Dalillar", "Connectorlar", "Faoliyat jurnali", "Samaradorlik", "Sozlamalar va vakolatlar", "Sinovlar"]);
});
test("the pages never send the command center to a dashboard API and never show a number of their own", () => {
  const views = ["command.tsx", "command-agents.tsx"].map((f) => read(`../app/intel/${f}`)).join("\n");
  const paths = [...views.matchAll(/[`"](\/[a-z-]+)[/?`"$]/g)].map((m) => m[1]).filter((p) => !p.startsWith("/command"));
  assert.deepEqual(paths, []);
  assert.ok(!/workspace=/.test(views));
  assert.ok(!/Math\.random|\?\? 0\b(?!\})/.test(views.replaceAll("groups[g] ?? 0", "")));
  assert.match(read("../app/api/nz/[...path]/route.ts"), /"command-center"/);
});
