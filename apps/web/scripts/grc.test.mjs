import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { GROUPS } from "../app/intel/command-logic.ts";
import * as G from "../app/intel/grc-logic.ts";
import { grcWords } from "../app/intel/words-grc.ts";
import { allWords } from "../app/intel/words.ts";
import { menuItems, menus } from "../app/workspaces.ts";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const ask = (query) => new URLSearchParams(query);
const A = "0f8fad5b-d9cb-469f-a165-70867728950e";

test("verdicts: nine of them, worst first, and only a proven pass is green", () => {
  assert.deepEqual([...G.VERDICTS], ["FAIL", "ERROR", "UNKNOWN", "STALE", "MANUAL_REVIEW_REQUIRED", "PARTIAL", "NOT_ASSESSED", "PASS", "NOT_APPLICABLE"]);
  assert.equal(new Set(G.VERDICTS).size, 9);
  for (const v of G.VERDICTS) assert.equal(G.verdictTone(v) === "good", v === "PASS", v);
  assert.equal(G.verdictTone("FAIL"), "bad");
  assert.equal(G.verdictTone("ERROR"), "bad");
  for (const v of ["UNKNOWN", "STALE", "PARTIAL"]) assert.equal(G.verdictTone(v), "warn");
  assert.equal(G.verdictTone("MANUAL_REVIEW_REQUIRED"), "info");
  assert.equal(G.verdictTone("NOT_ASSESSED"), "");
  assert.equal(G.verdictTone("NOT_APPLICABLE"), "");
  assert.equal(G.verdictTone("made up"), "");
  assert.equal(G.verdictTone(null), "");
});
test("every verdict has a full and a short label in three languages, and no two verdicts read the same", () => {
  for (const n of [0, 1, 2]) {
    const full = G.VERDICTS.map((v) => allWords[`gr_v_${v}`].split("|")[n]), short = G.VERDICTS.map((v) => allWords[`gr_vs_${v}`].split("|")[n]);
    assert.ok(full.every((s) => s.trim()) && short.every((s) => s.trim()));
    assert.equal(new Set(full).size, 9, `full labels, language ${n}`);
    assert.equal(new Set(short).size, 9, `short labels, language ${n}`);
  }
  assert.equal(allWords.gr_v_PASS.split("|")[0], "Bajarilgan");
  assert.equal(allWords.gr_v_STALE.split("|")[2], "Stale");
  const css = read("../app/intel/intel.css");
  for (const v of G.VERDICTS) assert.ok(css.includes(`.gr-v-${v} `), `no style for ${v}`);
});
test("a heat cell names its worst verdict and counts; nothing assigned is no cell", () => {
  assert.deepEqual(G.verdictCounts({ PASS: 5, FAIL: 2, STALE: 1, UNKNOWN: 0 }), [["FAIL", 2], ["STALE", 1], ["PASS", 5]]);
  assert.deepEqual(G.heatCell({ PASS: 5, FAIL: 2, STALE: 1 }), { verdict: "FAIL", n: 2, total: 8 });
  assert.deepEqual(G.heatCell({ PASS: 4, NOT_APPLICABLE: 1 }), { verdict: "PASS", n: 4, total: 5 });
  assert.deepEqual(G.heatCell({ PASS: 4, STALE: 1 }), { verdict: "STALE", n: 1, total: 5 });
  assert.deepEqual(G.heatCell({ NOT_APPLICABLE: 3 }), { verdict: "NOT_APPLICABLE", n: 3, total: 3 });
  assert.equal(G.heatCell({}), null);
  assert.equal(G.heatCell(null), null);
  assert.equal(G.heatCell({ PASS: 0, FAIL: -1, other: 4 }), null);
});
test("a percentage is the API's number or N/A, never 0% or 100% for nothing, and always beside its counts", () => {
  assert.equal(G.share(30), "30%");
  assert.equal(G.share(66.7), "66.7%");
  assert.equal(G.share(0), "0%");
  assert.equal(G.share(100), "100%");
  for (const none of [null, undefined, Number.NaN, Infinity, -1, 101]) assert.equal(G.share(none), "N/A");
  assert.equal(G.fraction(12, 40), "12 / 40");
  assert.equal(G.fraction(0, 0), "0 / 0");
  assert.equal(G.fraction(null, 40), "— / 40");
  assert.equal(G.fraction(undefined, undefined), "— / —");
  assert.equal(G.shareOf(30, 12, 40), "30% (12 / 40)");
  assert.equal(G.shareOf(null, 0, 0), "N/A (0 / 0)");
  assert.equal(G.shareOf(0, 0, 7), "0% (0 / 7)");
});
test("a control reference splits into assignment and control, in either address form, or is refused", () => {
  const want = { assignment: A, control: "AC-01" };
  assert.deepEqual(G.splitRef([A, "AC-01"]), want);
  assert.deepEqual(G.splitRef(`${A}/AC-01`), want);
  assert.deepEqual(G.splitRef([`${A}%2FAC-01`]), want);
  assert.deepEqual(G.splitRef([A.toUpperCase(), "AC-01"]), want);
  assert.deepEqual(G.splitRef([A, "LOG.2-3"]), { assignment: A, control: "LOG.2-3" });
  for (const bad of [null, undefined, "", [], [A], A, ["not-a-uuid", "AC-01"], [A, "ac-01"], [A, "AC-01", "more"], [A, "../x"], [A, ""], [`${A}%`, "AC-01"], [A, "A"]]) assert.equal(G.splitRef(bad), null, JSON.stringify(bad));
  assert.equal(G.controlPath(A, "AC-01"), `/command/compliance/${A}/AC-01`);
  assert.deepEqual(G.splitRef(G.controlPath(A, "AC-01").replace("/command/compliance/", "").split("/")), want);
});
test("the controls filter survives the address and refuses what it does not know", () => {
  const f = G.readControlFilter(ask("unit=SOC-1&domain=7&verdict=FAIL"));
  assert.deepEqual(f, { unit: "SOC-1", domain: "7", verdict: "FAIL" });
  assert.deepEqual(G.readControlFilter(ask(G.writeControlFilter(f))), f);
  assert.deepEqual(G.readControlFilter(ask("unit=ORG")), { unit: "ORG", domain: "", verdict: "" });
  assert.deepEqual(G.readControlFilter(ask("unit=a b&domain=27&verdict=GREAT")), { unit: "", domain: "", verdict: "" });
  assert.deepEqual(G.readControlFilter(ask("domain=0")), { unit: "", domain: "", verdict: "" });
  assert.deepEqual(G.readControlFilter(ask("domain=1e1&unit=<x>")), { unit: "", domain: "", verdict: "" });
  assert.equal(G.writeControlFilter({ unit: "", domain: "", verdict: "" }), "");
  assert.equal(G.findingTabOf("open"), "open");
  assert.equal(G.findingTabOf("closed"), "closed");
  assert.equal(G.findingTabOf("all"), "");
  assert.equal(G.findingTabOf(null), "");
});
test("the registry reads as a tree: SOC, its sites, their zones", () => {
  const u = (id, parent_id, kind, code) => ({ id, parent_id, kind, code });
  const tree = G.unitTree([u("z", "s2", "zone", "Z-1"), u("s2", "a", "site", "S-2"), u("b", null, "soc", "SOC-B"), u("s1", "a", "site", "S-1"), u("a", null, "soc", "SOC-A")]);
  assert.deepEqual(tree.map((x) => [x.unit.code, x.depth]), [["SOC-A", 0], ["S-1", 1], ["S-2", 1], ["Z-1", 2], ["SOC-B", 0]]);
  // A person limited to some parts may see a site without its SOC: it keeps the depth of its kind and is not lost.
  assert.deepEqual(G.unitTree([u("z", "gone", "zone", "Z-9"), u("s", "hidden", "site", "S-9")]).map((x) => [x.unit.code, x.depth]), [["S-9", 1], ["Z-9", 2]]);
  assert.deepEqual(G.unitTree([]), []);
  assert.deepEqual(G.UNIT_PARENT, { soc: null, site: "soc", zone: "site" });
});
test("a link that is stale or never made is never green and is called old", () => {
  assert.deepEqual([...G.LINKS], ["CONNECTED", "STALE", "NOT_CONNECTED", "OFFBOARDED"]);
  for (const link of G.LINKS) assert.equal(G.linkTone(link) === "good", link === "CONNECTED", link);
  assert.equal(G.linkIsOld("STALE"), true);
  assert.equal(G.linkIsOld("NOT_CONNECTED"), true);
  assert.equal(G.linkIsOld("CONNECTED"), false);
  assert.equal(G.linkIsOld("OFFBOARDED"), false);
  assert.equal(G.linkIsOld(null), false);
});
test("moves follow the policy: a finding is never closed by hand, an offboarded unit goes nowhere", () => {
  for (const state of G.FINDING_STATES) assert.ok(!G.findingMoves(state).includes("CLOSED_VERIFIED"), state);
  assert.deepEqual(G.findingMoves("OPEN"), ["IN_PROGRESS", "READY_FOR_RETEST"]);
  assert.deepEqual(G.findingMoves("CLOSED_VERIFIED"), []);
  assert.deepEqual(G.findingMoves("constructor"), []);
  assert.deepEqual(G.UNIT_MOVES.offboarded, []);
  assert.deepEqual(G.UNIT_MOVES.onboarding, ["active", "offboarded"]);
  assert.deepEqual(G.PROFILE_MOVES.draft, ["reviewed", "retired"]);
  assert.ok(!G.PROFILE_MOVES.draft.includes("active") && !G.PROFILE_MOVES.reviewed.includes("active"));
  for (const [from, to] of Object.entries(G.PROFILE_MOVES)) { assert.ok(G.PROFILE_STATES.includes(from), from); for (const s of to) assert.ok(G.PROFILE_STATES.includes(s), s); }
  assert.equal(G.profileStep("reviewed"), "review");
  assert.equal(G.profileStep("approved"), "approve");
  for (const s of ["draft", "active", "suspended", "retired"]) assert.equal(G.profileStep(s), "state");
  assert.deepEqual([...G.ASSIGNABLE], ["approved", "active"]);
});
test("an accepted risk is still failing, and its tone is never green", () => {
  assert.equal(G.acceptedStillFailing("ACCEPTED_UNTIL"), true);
  assert.equal(G.acceptedStillFailing("COMPENSATING_CONTROL"), true);
  assert.equal(G.acceptedStillFailing("NONE"), false);
  assert.equal(G.acceptedStillFailing("CLOSED_VERIFIED"), false);
  assert.equal(G.acceptedStillFailing(null), false);
  assert.equal(G.dispositionTone("ACCEPTED_UNTIL"), "warn");
  assert.equal(G.dispositionTone("COMPENSATING_CONTROL"), "warn");
  assert.equal(G.findingStateTone("OPEN"), "bad");
  assert.equal(G.requestTone("submitted"), "warn");
  assert.equal(G.requestTone("verified"), "good");
  for (const n of [0, 1, 2]) assert.ok(allWords.gr_still_failing.split("|")[n].trim());
  assert.equal(allWords.gr_still_failing.split("|")[2], "still failing");
});
test("what a person may do: the right itself, and only for the whole organization; own requests are not theirs to decide", () => {
  const all = { execute: true, approve: true, configure: true, export: true, scoped: false };
  for (const need of ["execute", "approve", "configure", "export"]) {
    assert.equal(G.may(all, need), true);
    assert.equal(G.may({ ...all, scoped: true }, need), false, `${need} while limited to units`);
    assert.equal(G.may({ ...all, [need]: false }, need), false);
  }
  assert.equal(G.may(null, "execute"), false);
  assert.equal(G.may(undefined, "export"), false);
  assert.equal(G.isOwn("aziz", "aziz"), true);
  assert.equal(G.isOwn("aziz", "vali"), false);
  assert.equal(G.isOwn("", ""), false);
  assert.equal(G.isOwn(null, "aziz"), false);
  assert.equal(G.isOwn("aziz", undefined), false);
});
test("pasted text and picked days are read strictly", () => {
  assert.deepEqual(G.pastedObject('{"format":"x","n":1}'), { format: "x", n: 1 });
  for (const bad of ["", "[]", "[1]", "null", "3", '"a"', "{broken"]) assert.equal(G.pastedObject(bad), null, bad);
  assert.deepEqual(G.pastedControls('[{"id":"AC-01"}]'), [{ id: "AC-01" }]);
  assert.deepEqual(G.pastedControls('{"key":"p","controls":[{"id":"AC-01"},{"id":"AC-02"}]}'), [{ id: "AC-01" }, { id: "AC-02" }]);
  for (const bad of ["", "[]", "{}", '{"controls":[]}', '{"controls":"x"}', "[1,2]", '[["a"]]', "nope"]) assert.equal(G.pastedControls(bad), null, bad);
  const end = G.endOfDay("2031-03-09");
  assert.match(end, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.equal(new Date(end).getTime(), new Date("2031-03-09T23:59:59").getTime());
  for (const bad of ["", "2031-3-9", "09.03.2031", "2031-13-40", "tomorrow"]) assert.equal(G.endOfDay(bad), null, bad);
  assert.deepEqual(G.facts({ min: 90, ok: true, none: null, list: [1, 2] }), [["min", "90"], ["ok", "true"], ["none", "—"], ["list", "[1,2]"]]);
  for (const none of [null, undefined, "text", 3, [1]]) assert.deepEqual(G.facts(none), []);
});
test("every state the pages can show has words in three languages, and the word table stands alone", () => {
  const need = [
    ...G.VERDICTS.flatMap((x) => [`gr_v_${x}`, `gr_vs_${x}`]), ...G.METHODS.map((x) => `gr_m_${x}`), ...G.SEVERITIES.map((x) => `gr_cr_${x}`), ...G.DISPOSITIONS.map((x) => `gr_dp_${x}`), ...G.FINDING_KINDS.map((x) => `gr_fk_${x}`),
    ...G.FINDING_STATES.map((x) => `gr_fs_${x}`), ...G.UNIT_KINDS.map((x) => `gr_k_${x}`), ...G.UNIT_STATES.map((x) => `gr_us_${x}`), ...G.UNIT_MODES.map((x) => `gr_mode_${x}`), ...G.CRITICALITY.map((x) => `gr_cr_${x}`),
    ...G.CLASSIFICATION.map((x) => `gr_cl_${x}`), ...G.LINKS.map((x) => `gr_link_${x}`), ...G.GAPS.map((x) => `gr_gap_${x}`), ...G.PROFILE_STATES.flatMap((x) => [`gr_ps_${x}`, `gr_to_${x}`]), ...G.REQUEST_STATES.map((x) => `gr_rs_${x}`),
    ...G.RUN_TRIGGERS.map((x) => `gr_rt_${x}`), ...["execute", "approve", "configure", "export"].map((x) => `gr_right_${x}`), ...["root", "unit"].map((x) => `gr_lv_${x}`), ...["engine", "import"].map((x) => `gr_src_${x}`),
    "gr_import_accepted", "gr_import_duplicate", "gr_badge_stale", "gr_badge_never", "e_gr_bad_json", "e_gr_bad_key", "e_gr_too_short10", "e_bad_expiry", "e_onboarding_incomplete", "e_not_manual", "e_nothing_to_accept", "e_seal_invalid",
    "e_scope_not_supported", "e_own_request", "cc_g_grc", "job_grc_round", "job_agent_round",
  ];
  for (const key of need) assert.ok(Object.hasOwn(allWords, key), `no words for "${key}"`);
  for (const [key, text] of Object.entries(grcWords)) {
    assert.match(key, /^(gr_|e_)/, key);
    assert.equal(allWords[key], text, `${key} is overwritten by another file`);
    const parts = text.split("|");
    assert.equal(parts.length, 3, key);
    assert.ok(parts.every((s) => s.trim()), key);
    assert.ok(!/[а-яё]/i.test(parts[0]), `${key}: Uzbek comes first and is written in Latin`);
    assert.ok(/[а-яё]/i.test(parts[1]) || !/[a-z]{4}/i.test(parts[1].replace(/SOC|OSCAL|JSON|DEMO|Nazar|AUTOMATED|MANUAL|HYBRID|controls|N\/A|OK/g, "")), `${key}: Russian comes second`);
    for (const hole of text.match(/\{\w+\}/g) ?? []) assert.ok(parts.every((s) => s.includes(hole)), `${key}: ${hole} is missing in a language`);
  }
  const others = ["words.ts", "words-soc.ts", "words-command.ts"].map((f) => read(`../app/intel/${f}`)).join("\n");
  for (const key of Object.keys(grcWords)) assert.ok(!new RegExp(`(^|[\\s,{])${key}: "`, "m").test(others), `${key} is also written elsewhere`);
  const mine = read("../app/intel/words-grc.ts"), keys = [...mine.matchAll(/(?:^\s*|", )(\w+): "/gm)].map((m) => m[1]);
  assert.deepEqual(keys.filter((k, i) => keys.indexOf(k) !== i), []);
  assert.equal(keys.length, Object.keys(grcWords).length);
});
test("every word the pages ask for exists", () => {
  const views = ["grc.tsx", "grc-controls.tsx", "grc-kit.tsx"].map((f) => read(`../app/intel/${f}`)).join("\n");
  const asked = new Set([...views.matchAll(/\bt\("([a-z0-9_A-Z]+)"/g)].map((m) => m[1]));
  assert.ok(asked.size > 200);
  for (const key of asked) assert.ok(Object.hasOwn(allWords, key), `no words for "${key}"`);
  for (const code of [...views.matchAll(/tooShort\("([a-z0-9_]+)"\)/g)].map((m) => m[1])) assert.ok(Object.hasOwn(allWords, `e_${code}`), `no words for error "${code}"`);
});
test("the sixth agent group and the seven pages are in the command center, not a place of their own", () => {
  assert.deepEqual([...GROUPS], ["blue", "system", "red", "ai", "command", "grc"]);
  const group = menus.command.groups.find((g) => g.id === "grc");
  assert.ok(group);
  assert.deepEqual(group.items.map((i) => i.href), ["/command/soc-units", "/command/compliance", "/command/policies", "/command/audit-continuous", "/command/remediation", "/command/soc-effectiveness", "/command/head-report"]);
  for (const item of group.items) { assert.equal(item.module, "agents"); assert.equal(item.label.length, 3); assert.ok(item.label.every((s) => s.trim())); }
  assert.deepEqual(group.items.map((i) => i.label[0]), ["Biriktirilgan SOC va obyektlar", "Axborot xavfsizligi talablarining bajarilishi", "Siyosatlar va nazorat talablari", "Uzluksiz audit", "Risklar va kamchiliklarni bartaraf etish", "SOC samaradorligi", "Markaziy rahbar xulosasi"]);
  assert.deepEqual(group.items.map((i) => i.label[0]), ["gr_units", "gr_compliance", "gr_policies", "gr_audit", "gr_remediation", "gr_effectiveness", "gr_report"].map((k) => allWords[k].split("|")[0]));
  assert.equal(new Set(menuItems("command").map((i) => i.id)).size, menuItems("command").length);
  for (const dir of ["soc-units", "compliance", "compliance/[...ref]", "policies", "audit-continuous", "remediation", "soc-effectiveness", "head-report"]) assert.match(read(`../app/[locale]/(app)/command/${dir}/page.tsx`), /grc\(props, /, dir);
});
test("the pages talk only to the control assessment API, show no number of their own and never keep the key", () => {
  const views = ["grc.tsx", "grc-controls.tsx", "grc-kit.tsx"].map((f) => read(`../app/intel/${f}`)).join("\n");
  const apis = [...new Set([...views.matchAll(/[`"](\/(?:command-center|iam)[a-z/-]*)/g)].map((m) => m[1].split("/").slice(0, 3).join("/")))].sort();
  assert.deepEqual(apis, ["/command-center/grc", "/iam/units"]);
  assert.ok(!/Math\.random|workspace=/.test(views));
  assert.ok(!/localStorage|sessionStorage|document\.cookie|indexedDB/.test(views));
  assert.ok(!/CLOSED_VERIFIED"\s*[,\]]\s*\/\/ offered/.test(views));
});
