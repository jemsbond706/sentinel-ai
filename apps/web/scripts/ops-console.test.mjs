import assert from "node:assert/strict";
import test from "node:test";
import { watchdogLabel, watchdogTone } from "../app/intel/schedule-watchdog.ts";
import { COMMANDS, SECTIONS, commandsFor, complete, consoleCopy, findTarget, format, helpLines, parseCommand, priority, threatLevel } from "../app/ops-console.ts";

const t = consoleCopy.en;

test("commands are parsed, validated and kept to their zone", () => {
  assert.deepEqual(parseCommand("red", "  check 10.0.0.5 "), { ok: true, name: "check", arg: "10.0.0.5", hours: 24, count: 10 });
  assert.equal(parseCommand("red", "check 10.0.0.0/24").ok, true);
  assert.equal(parseCommand("red", "check app.example.com").ok, true);
  assert.deepEqual(parseCommand("red", "check 10.0.0.5; rm -rf /"), { ok: false, error: "invalid", name: "check" });
  assert.deepEqual(parseCommand("red", "hunt failed"), { ok: false, error: "zone", name: "hunt" });
  assert.deepEqual(parseCommand("blue", "check 1.2.3.4"), { ok: false, error: "zone", name: "check" });
  assert.deepEqual(parseCommand("blue", "nmap -sS 10.0.0.1"), { ok: false, error: "unknown", name: "nmap" });
  assert.deepEqual(parseCommand("blue", "constructor"), { ok: false, error: "unknown", name: "constructor" });
  assert.deepEqual(parseCommand("blue", ""), { ok: false, error: "empty" });
  assert.deepEqual(parseCommand("blue", "hunt"), { ok: false, error: "missing", name: "hunt" });
  const hunt = parseCommand("blue", "hunt Failed password --hours 168");
  assert.deepEqual(hunt, { ok: true, name: "hunt", arg: "Failed password", hours: 168, count: 10 });
  assert.equal(parseCommand("blue", "hunt x --hours 9999").ok, false);
  assert.equal(parseCommand("blue", "intel 10.0.0.1").ok, true); // the API decides "public"; the shape is an IP
  assert.equal(parseCommand("blue", "intel evil.example").ok, false);
  assert.deepEqual(parseCommand("red", "ttp t1059.001"), { ok: true, name: "ttp", arg: "T1059.001", hours: 24, count: 10 });
  assert.equal(parseCommand("red", "cve CVE-2024-3400").ok, true);
  assert.equal(parseCommand("red", "cve ../../etc").ok, false);
  assert.deepEqual(parseCommand("red", "targets 5"), { ok: true, name: "targets", arg: "", hours: 24, count: 5 });
  assert.equal(parseCommand("red", "targets 500").ok, false);
  assert.equal(parseCommand("red", "goto scope").ok, true);
  assert.equal(parseCommand("red", "goto https://evil.example").ok, false);
  assert.equal(parseCommand("red", "goto siem").ok, false); // a Blue Team section
});

test("goto only knows fixed in-app paths", () => {
  for (const zone of ["red", "blue"]) for (const path of Object.values(SECTIONS[zone])) assert.match(path, /^\/[a-z-]+$/);
});

test("completion and help cover each zone's commands", () => {
  assert.deepEqual(complete("red", "re"), ["recon"]);
  assert.deepEqual(complete("blue", "goto in"), ["goto incidents", "goto intel"]);
  for (const zone of ["red", "blue"]) {
    const help = helpLines(zone, t, "").map((l) => l.text).join("\n");
    for (const name of commandsFor(zone)) assert.ok(help.includes(name), name);
  }
  for (const locale of ["uz", "ru"]) {
    for (const name of Object.keys(COMMANDS)) assert.ok(consoleCopy[locale].help[name], `${locale}.${name}`);
    assert.deepEqual(Object.keys(consoleCopy[locale].next).sort(), Object.keys(t.next).sort());
    assert.deepEqual(Object.keys(consoleCopy[locale].out).sort(), Object.keys(t.out).sort());
  }
});

test("threat level follows the worst real signal", () => {
  const calm = { critical: 0, high: 0, open: 0, attacks: 0, criticalAttacks: 0 };
  assert.equal(threatLevel(calm), 5);
  assert.equal(threatLevel({ ...calm, attacks: 3 }), 4);
  assert.equal(threatLevel({ ...calm, open: 1, attacks: 3 }), 3);
  assert.equal(threatLevel({ ...calm, criticalAttacks: 1 }), 2);
  assert.equal(threatLevel({ ...calm, critical: 1 }), 1);
});

const target = (name, over = {}) => ({
  id: name, name, kind: "server", ip: "10.0.0." + name.length, vendor: null, in_scope: true, last_tested: "2026-12-01T00:00:00Z",
  days_since_test: 15, active: false, findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, worst: null, device: "up", ...over,
});

test("targets: worst finding first, then never or longest-ago tested; every answer ends with a next step", () => {
  const list = [target("a"), target("bb", { days_since_test: null, last_tested: null }), target("ccc", { worst: "high" }), target("dddd", { in_scope: false })];
  assert.deepEqual([...list].sort(priority).map((x) => x.name), ["ccc", "bb", "a", "dddd"]);
  const lines = format.targets(t, { targets: list }, 10);
  assert.equal(lines.length, 1 + 3 + 1); // header, in-scope rows, next step
  assert.match(lines.at(-1).text, /^→ .*recon 10\.0\.0\.3/);
  assert.equal(findTarget(list, "CCC")?.name, "ccc");
  assert.equal(findTarget(list, "10.0.0.2")?.name, "bb");
  const recon = format.recon(t, list[3], null, "dddd");
  assert.ok(recon.some((l) => l.tone === "bad" && l.text.includes(t.out.outScope)));
  assert.match(recon.at(-1).text, /^→ /);
});

test("text from the API is printed as text", () => {
  const lines = format.hunt(t, { lines: [{ received_at: "2026-12-16T10:00:00Z", sender: "10.0.0.1", message: "<img src=x onerror=alert(1)>", source: null }], truncated: false }, "img", 24);
  assert.ok(lines.some((l) => l.text.includes("<img src=x onerror=alert(1)>")));
});

// Autonomous Operations Center: schedule snapshot is not a live worker health claim.
test("watchdog labels and warning tones remain explicit in all locales", () => {
  const states = ["no_history", "unknown", "claimed", "review_needed", "retry_wait", "retry_due", "retry_not_current", "retry_exhausted", "done", "failed", "cancelled"];
  for (const locale of ["uz", "ru", "en"]) {
    assert.equal(new Set(states.map((state) => watchdogLabel(locale, state))).size, states.length);
    assert.equal(watchdogLabel(locale, "future_state"), watchdogLabel(locale, "unknown"));
    assert.notEqual(watchdogLabel(locale, "claimed"), watchdogLabel(locale, "done"));
  }
  assert.equal(watchdogTone("review_needed"), "warn");
  assert.equal(watchdogTone("retry_not_current"), "warn");
  assert.equal(watchdogTone("failed"), "bad");
  assert.equal(watchdogTone("unknown"), "");
});
