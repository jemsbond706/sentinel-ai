import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { allWords } from "../app/intel/words.ts";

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
  const keys = [...read("../app/intel/words.ts").matchAll(/(?:^\s*|", )(?:"([\w-]+)"|([\w]+)): "/gm)].map((m) => m[1] ?? m[2]);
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
  for (const file of ["passport", "coverage", "twin", "detections", "investigate", "casework", "engine", "healing", "insight", "briefing", "mfa"])
    for (const [, code] of api(file).matchAll(/fail\(\s*\d{3},\s*"(\w+)"/g)) if (!["unauthorized"].includes(code)) assert.ok(Object.hasOwn(allWords, `e_${code}`), `${file}: no words for error "${code}"`);
  for (const [, code] of api("engine").matchAll(/Rejected\("(\w+)"\)/g)) known(code);
});
test("score inputs, scenarios and device kinds have their own words", () => {
  const inputs = api("coverage").slice(api("coverage").indexOf("def scores"), api("coverage").indexOf("def snapshot"));
  for (const [, key] of inputs.matchAll(/"(\w+)": (?:up|len|n\b|logs|protected|good|timely|points|\[)/g)) known(`i_${key}`);
  for (const [, key] of read("../app/intel/twin.tsx").match(/const SCENARIOS = \[(.*)\]/)[1].matchAll(/"(\w+)"/g)) known(`sc_${key === "maintenance" ? "planned" : key}`);
  for (const key of ["server", "vm", "switch", "router", "firewall", "other"]) assert.ok(!/nosozlig|o‘chish|uzilish/.test(allWords[key]), key);
});
