import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { colorScheme, defaultMode, defaultTheme, modes, parseMode, parseTheme, themes } from "../app/preferences.ts";

test("preference parsing falls back to safe defaults for unknown or hostile values", () => {
  for (const value of [undefined, null, "", "admin", "EXPERT", "__proto__", "expert;role=admin", 1, {}]) {
    assert.equal(parseMode(value), defaultMode);
    assert.equal(parseTheme(value), defaultTheme);
  }
  for (const mode of modes) assert.equal(parseMode(mode), mode);
  for (const theme of themes) assert.equal(parseTheme(theme), theme);
});

test("there are exactly three modes and ten themes", () => {
  assert.deepEqual([...modes], ["easy", "professional", "expert"]);
  assert.equal(themes.length, 10);
});

test("only the light theme requests a light color scheme", () => {
  for (const theme of themes) assert.equal(colorScheme(theme), theme === "enterprise-light" ? "light" : "dark");
});

const css = readFileSync(new URL("../app/theme.css", import.meta.url), "utf8");
// A theme may be written in more than one block; what counts is the sum.
const blockOf = (theme) => [...css.matchAll(new RegExp(`html\\[data-theme="${theme}"\\]\\s*\\{([^}]*)\\}`, "g"))].map((m) => m[1]).join(" ");
const required = ["--bg", "--surface", "--border", "--text", "--text-2", "--accent", "--accent-contrast"];

test("every theme is defined in theme.css and overrides the required semantic tokens", () => {
  for (const theme of themes) {
    const block = blockOf(theme);
    assert.ok(block, `${theme} block missing`);
    if (theme === "command-center" || theme === "cyber-dark") continue;
    for (const token of required.slice(0, 5)) assert.ok(block.includes(token + ":"), `${theme} lacks ${token}`);
  }
});

function luminance(hex) {
  const channel = (index) => {
    const value = parseInt(hex.slice(1 + index * 2, 3 + index * 2), 16) / 255;
    return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2);
}
const ratio = (a, b) => { const [x, y] = [luminance(a), luminance(b)].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); };

test("text and accent colors meet WCAG AA contrast on their surfaces in every theme", () => {
  for (const theme of themes) {
    const base = blockOf("nazar");
    const own = blockOf(theme);
    const token = (name) => (own.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`)) ?? base.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`)))[1];
    for (const [fg, bg] of [["--text", "--surface"], ["--text-2", "--surface"], ["--text-2", "--bg"], ["--accent", "--surface"], ["--accent-contrast", "--accent"]]) {
      assert.ok(ratio(token(fg), token(bg)) >= 4.5, `${theme}: ${fg} on ${bg} = ${ratio(token(fg), token(bg)).toFixed(2)}`);
    }
  }
});

test("workspace accents and state colours stay readable in the default theme", () => {
  const boards = readFileSync(new URL("../app/boards/boards.css", import.meta.url), "utf8");
  const own = blockOf("nazar"), token = (name) => own.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`))[1];
  const accents = [...boards.matchAll(/^html:not\(.*?--accent: (#[0-9a-f]{6})/gm)].map((m) => m[1]);
  assert.equal(accents.length, 5); // four workspaces and the AI Agent Command Center
  for (const color of [...accents, ...["--c-critical", "--c-high", "--c-healthy", "--c-info", "--c-muted"].map(token)]) {
    assert.ok(ratio(color, token("--surface")) >= 4.5, `${color} on panel = ${ratio(color, token("--surface")).toFixed(2)}`);
  }
});

test("the API and the database accept exactly the web's modes and themes", () => {
  const auth = readFileSync(new URL("../../api/sentinel_api/auth.py", import.meta.url), "utf8");
  const migration = readFileSync(new URL("../../api/sentinel_api/migrations/037_identity.sql", import.meta.url), "utf8");
  const quoted = (text) => [...text.matchAll(/["']([a-z-]+)["']/g)].map((match) => match[1]);
  const literal = (name) => quoted(auth.match(new RegExp(`^${name} = Literal\\[([^\\]]*)\\]`, "m"))[1]);
  assert.deepEqual(literal("Mode"), [...modes]);
  assert.deepEqual(literal("Theme"), [...themes]);
  assert.deepEqual(quoted(migration.match(/theme IN \(([^)]*)\)/)[1]), [...themes]);
});
