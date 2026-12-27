import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { allWords } from "../app/intel/words.ts";
import { hall, rackDeviceState, rackCounts } from "../app/viz/scenes.ts";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const views = readdirSync(new URL("../app/intel", import.meta.url)).filter((f) => f.endsWith(".tsx")).map((f) => read(`../app/intel/${f}`)).join("\n");
const api = (name) => read(`../../api/sentinel_api/${name}.py`);
const known = (key) => assert.ok(Object.hasOwn(allWords, key), `no words for "${key}"`);

test("every word has Uzbek, Russian and English, with the same placeholders", () => {
  for (const [key, text] of Object.entries(allWords)) {
    const parts = text.split("|");
    assert.equal(parts.length, 3, key);
    assert.ok(parts.every((p) => p.trim()), key);
    const holes = parts.map((p) => [...p.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join());
    assert.ok(holes[0] === holes[1] && holes[1] === holes[2], `${key}: ${holes}`);
  }
});
test("no key is written twice", () => {
  const keys = [...(read("../app/intel/words.ts") + read("../app/intel/words-soc.ts")).matchAll(/(?:^\s*|", )(?:"([\w-]+)"|([\w]+)): "/gm)].map((m) => m[1] ?? m[2]);
  assert.deepEqual(keys.filter((k, i) => keys.indexOf(k) !== i), []);
});
test("every word a page asks for exists", () => { for (const [, key] of views.matchAll(/\bt\("([^"]+)"/g)) known(key); });
test("every code the API can answer with has words", () => {
  for (const [, key] of api("coverage").matchAll(/^    "(\w+)": \("(\w+)", "/gm)) known(key === "stale" ? "coverage_stale" : key);
  for (const [, action] of api("coverage").matchAll(/^    "\w+": \("(\w+)", "/gm)) known(action);
  for (const [, key] of api("passport").matchAll(/out\.append\("(\w+)"\)/g)) known(key);
  for (const [, key] of api("investigate").matchAll(/facts\.append\(\s*\{\s*"code": "(\w+)"/g)) known(`fact_${key}`);
  for (const [, key] of api("investigate").matchAll(/causes\.append\(\s*\{\s*"code": "(\w+)"/g)) known(key);
  for (const [, key] of api("investigate").matchAll(/(?:actions|questions)\.append\("(\w+)"\)/g)) known(key);
  for (const [, key] of api("twin").matchAll(/actions\.append\("(\w+)"\)/g)) known(key);
  for (const [, code, action] of api("insight").matchAll(/"(so_\w+)"(?:, "(\w+)")?/g)) { known(code); if (action && !action.startsWith("so_")) known(action); }
  for (const code of ["disabled", "unreachable", "timeout", "model_missing", "bad_response", "http_error", "busy"]) known(`ai_${code}`); // ProviderError codes
  for (const [, a, b, c] of api("assistant").matchAll(/Refused\("(\w+)"\)|"ai_error": "(\w+)"|problem = "(\w+)"/g)) known(`ai_${a ?? b ?? c}`);
  for (const [, list] of api("assistant").matchAll(/^ACTIONS = \(([^)]+)\)/gm)) for (const [, action] of list.matchAll(/"(\w+)"/g)) known(action);
  for (const [, code] of api("insight").matchAll(/\badd\(\s*"(\w+)"/g)) known(code);
  for (const [, key] of api("healing").matchAll(/\badd\(\s*"(\w+)"/g)) known(key);
  for (const file of ["passport", "coverage", "twin", "detections", "investigate", "casework", "engine", "healing", "insight", "briefing", "mfa", "datacenter", "autopilot", "schedule", "assurance", "exchange", "second_look"])
    for (const [, code] of api(file).matchAll(/fail\(\s*\d{3},\s*"(\w+)"/g)) if (!["unauthorized"].includes(code)) assert.ok(Object.hasOwn(allWords, `e_${code}`), `${file}: no words for error "${code}"`);
  for (const [, code] of api("engine").matchAll(/Rejected\("(\w+)"\)/g)) known(code);
});
test("every code of a conclusion, a protocol and a measurement has words", () => {
  for (const [, key] of api("autopilot").matchAll(/facts\.append\(\s*\{\s*"code": "(\w+)"/g)) known(`fact_${key}`);
  for (const key of ["event", "outage", "datacenter", "ai", "slow"]) { known(`fact_seen_${key}`); known(`s_${key}`); }
  for (const [, key] of api("autopilot").matchAll(/causes\.append\(\s*\{\s*"code": "(\w+)"/g)) known(key);
  for (const [, key] of api("autopilot").matchAll(/missing\.append\(\s*\{\s*"code": "(\w+)"/g)) known(`m_${key}`);
  for (const [, key] of api("autopilot").matchAll(/actions\.(?:append|insert)\((?:0, )?\s*"(\w+)"/g)) known(key);
  for (const [, key] of api("autopilot").matchAll(/return "(\w+)"/g)) if (!["repeat"].includes(key)) known(`j_${key}`);
  for (const [, key] of api("autopilot").matchAll(/^\s+\("(\w+)", \d+, /gm)) known(`p_${key}`);
  const dc = api("datacenter"), metrics = dc.slice(dc.indexOf("METRICS: dict"), dc.indexOf("STATES ="));
  for (const [, key] of metrics.matchAll(/"(\w+)": \("/g)) known(key);
  for (const [, list] of dc.matchAll(/^EquipmentKind = Literal\[([^\]]+)\]/gm)) for (const [, key] of list.matchAll(/"(\w+)"/g)) known(key);
  for (const [, key] of api("schedule").matchAll(/^    "(\w+)": \(\{/gm)) known(`job_${key}`);
  for (const [, code] of api("dc_protocols").matchAll(/SourceError\(\s*"(\w+)"/g)) known(`e_${code}`);
});
test("score inputs, scenarios and device kinds have their own words", () => {
  const inputs = api("coverage").slice(api("coverage").indexOf("def scores"), api("coverage").indexOf("def snapshot"));
  for (const [, key] of inputs.matchAll(/"(\w+)": (?:up|len|n\b|logs|protected|good|timely|points|\[)/g)) known(`i_${key}`);
  for (const [, key] of read("../app/intel/twin.tsx").match(/const SCENARIOS = \[(.*)\]/)[1].matchAll(/"(\w+)"/g)) known(`sc_${key === "maintenance" ? "planned" : key}`);
  for (const key of ["server", "vm", "switch", "router", "firewall", "other"]) assert.ok(!/nosozlig|o‘chish|uzilish/.test(allWords[key]), key);
});

const snapshot = "2026-12-26T06:00:00Z";
const sample = (reachable, hoursAgo) => ({ reachable, observed_at: new Date(Date.parse(snapshot) - hoursAgo * 3600000).toISOString() });
test("rack display uses the server snapshot and passport 24-hour boundary", () => {
  assert.equal(rackDeviceState(sample(true, 0), snapshot), "up");
  assert.equal(rackDeviceState({ reachable: true, observed_at: "2026-12-25T11:00:00+05:00" }, snapshot), "up");
  assert.equal(rackDeviceState(sample(false, 24), snapshot), "down");
  for (const reachable of [true, false]) assert.equal(rackDeviceState(sample(reachable, 24.00001), snapshot), "stale");
  for (const item of [{ reachable: true, observed_at: null }, { reachable: false, observed_at: "invalid" }, sample(null, 1), sample(true, -1)]) assert.equal(rackDeviceState(item, snapshot), "unknown");
  assert.equal(rackDeviceState(sample(true, 1), null), "unknown");
  assert.equal(rackDeviceState(sample(false, 1), "invalid"), "unknown");
});
test("rack counts distinguish no current evidence from a measured zero", () => {
  assert.deepEqual(rackCounts([], snapshot), { up: null, down: null, stale: 0, unknown: 0 });
  assert.deepEqual(rackCounts([sample(true, 30), sample(false, 30), sample(null, 0)], snapshot), { up: null, down: null, stale: 2, unknown: 1 });
  assert.deepEqual(rackCounts([sample(true, 1), sample(false, 30)], snapshot), { up: 1, down: 0, stale: 1, unknown: 0 });
  assert.deepEqual(rackCounts([sample(false, 1), sample(false, 30)], snapshot), { up: 0, down: 1, stale: 1, unknown: 0 });
});
test("rack 3D tones show stale and unknown distinctly and do not conceal stale devices", () => {
  const cases = [[sample(true, 1), "good", "up", undefined], [sample(false, 1), "bad", "down", "bad"], [sample(true, 30), "warn", "stale", "warn"], [sample(false, 30), "warn", "stale", "warn"], [sample(null, 1), "mute", "unknown", "mute"]];
  for (const [q, tone, state, rackTone] of cases) {
    const d = { at: snapshot, rooms: [{ id: "room", name: "Synthetic room" }], racks: [{ id: "rack", room_id: "room", name: "Synthetic rack", units: 42, items: [{ ...q, asset_id: "asset", name: "Fixture", position: 1, height: 1 }] }], equipment: [] };
    const scene = hall(d, null, { device: (s) => s, kind: (k, s) => `${k}: ${s}` });
    assert.equal(scene.bodies.find((b) => b.id === "rack:rack").tone, rackTone);
    const device = scene.bodies.find((b) => b.id === "asset");
    assert.equal(device.tone, tone);
    assert.equal(device.note, `U1. ${state}`);
    assert.equal(device.quiet, state === "up");
  }
});
test("rack four status labels are available in all supported languages", () => {
  for (const key of ["up", "down", "stale", "unknown", "as_of"]) {
    known(key);
    assert.equal(allWords[key].split("|").filter((s) => s.trim()).length, 3);
  }
});
