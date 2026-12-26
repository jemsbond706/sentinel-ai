import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { purpleWords } from "../app/intel/words-purple.ts";
import { conclusiveModelReview } from "../app/intel/review-presentation.ts";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const views = ["purple-lab", "rule-center", "ioc-catalog", "file-intel"].map((f) => read(`../app/intel/${f}.tsx`)).join("\n");

test("every Purple Lab word has Uzbek, Russian and English, with the same placeholders", () => {
  for (const [key, text] of Object.entries(purpleWords)) {
    const parts = text.split("|");
    assert.equal(parts.length, 3, key);
    assert.ok(parts.every((p) => p.trim()), key);
    const holes = parts.map((p) => [...p.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join());
    assert.ok(holes[0] === holes[1] && holes[1] === holes[2], `${key}: ${holes}`);
  }
});
test("every word the pages ask for exists", () => {
  for (const [, key] of views.matchAll(/\bp\("([^"]+)"/g)) assert.ok(Object.hasOwn(purpleWords, key), `no words for "${key}"`);
  // Keys built from API values: every value the API can answer with has words.
  for (const s of ["implemented", "tested_synthetic", "real_verification_required", "unavailable", "pending"]) assert.ok(Object.hasOwn(purpleWords, `st_${s}`), s);
  for (const s of ["draft", "published", "disabled"]) assert.ok(Object.hasOwn(purpleWords, `st_${s}`), s);
  for (const o of ["human", "ai", "scenario", "import"]) assert.ok(Object.hasOwn(purpleWords, `o_${o}`), o);
  for (const r of ["improved", "regressed", "unchanged", "mixed"]) assert.ok(Object.hasOwn(purpleWords, `result_${r}`), r);
  for (const s of ["detected", "partly", "missed", "not_run", "covered", "draft_only", "gap"]) assert.ok(Object.hasOwn(purpleWords, s), s);
  for (const s of ["present_not_verified", "unsigned", "not_applicable", "unreadable"]) assert.ok(Object.hasOwn(purpleWords, `sig_${s}`), s);
});
test("the API statuses in the integration matrix are the ones the page can name", () => {
  const api = read("../../api/sentinel_api/purple_lab.py");
  for (const [, s] of api.matchAll(/"status": "(\w+)"/g)) assert.ok(Object.hasOwn(purpleWords, `st_${s}`), s);
});
test("Blue Team has the lab, rule centre and IOC catalogue; Red Team reaches the lab from its own menu", () => {
  // workspaces.ts imports modules without extensions, so it is read as text here.
  const menus = read("../app/workspaces.ts"), blue = menus.slice(menus.indexOf("  blue: {"), menus.indexOf("  red: {")), red = menus.slice(menus.indexOf("  red: {"), menus.indexOf("  ai: {"));
  for (const path of ["/purple-lab", "/rule-center", "/ioc-catalog"]) assert.ok(blue.includes(`"${path}"`), path);
  assert.ok(red.includes('"/purple-lab"'));
  assert.ok(red.includes('"/lab"'), "the Red Team lab keeps its own entry");
});
test("the browser proxy forwards the new API prefixes", () => {
  const route = read("../app/api/nz/[...path]/route.ts");
  for (const prefix of ["purple-lab", "rule-center", "ioc-catalog"]) assert.ok(route.includes(`"${prefix}"`), prefix);
});

test("historical and insufficient model reviews cannot show a conclusive risk", () => {
  const evidence = [{ id: "fixture-1" }];
  assert.equal(conclusiveModelReview(undefined), false);
  assert.equal(conclusiveModelReview({ engine: "rules", enough: true, evidence }), false);
  assert.equal(conclusiveModelReview({ engine: "model", enough: false, evidence }), false);
  assert.equal(conclusiveModelReview({ engine: "model", evidence }), false);
  assert.equal(conclusiveModelReview({ engine: "model", enough: true, evidence: [] }), false);
  assert.equal(conclusiveModelReview({ engine: "model", enough: true, evidence }), true);
});
