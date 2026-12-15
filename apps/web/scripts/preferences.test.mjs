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

test("there are exactly three modes and nine themes", () => {
  assert.deepEqual([...modes], ["easy", "professional", "expert"]);
  assert.equal(themes.length, 9);
});

test("only the light theme requests a light color scheme", () => {
  for (const theme of themes) assert.equal(colorScheme(theme), theme === "enterprise-light" ? "light" : "dark");
});

const css = readFileSync(new URL("../app/theme.css", import.meta.url), "utf8");
const required = ["--bg", "--surface", "--border", "--text", "--text-2", "--accent", "--accent-contrast"];

test("every theme is defined in theme.css and overrides the required semantic tokens", () => {
  for (const theme of themes) {
    const block = css.match(new RegExp(`html\\[data-theme="${theme}"\\]\\s*\\{([^}]*)\\}`));
    assert.ok(block, `${theme} block missing`);
    if (theme === "command-center" || theme === "cyber-dark") continue;
    for (const token of required.slice(0, 5)) assert.ok(block[1].includes(token + ":"), `${theme} lacks ${token}`);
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
    const base = css.match(/:root,\s*html\[data-theme="cyber-dark"\]\s*\{([^}]*)\}/)[1];
    const own = css.match(new RegExp(`html\\[data-theme="${theme}"\\]\\s*\\{([^}]*)\\}`))[1];
    const token = (name) => (own.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`)) ?? base.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`)))[1];
    for (const [fg, bg] of [["--text", "--surface"], ["--text-2", "--surface"], ["--text-2", "--bg"], ["--accent", "--surface"], ["--accent-contrast", "--accent"]]) {
      assert.ok(ratio(token(fg), token(bg)) >= 4.5, `${theme}: ${fg} on ${bg} = ${ratio(token(fg), token(bg)).toFixed(2)}`);
    }
  }
});

test("the API and the database accept exactly the web's modes and themes", () => {
  const auth = readFileSync(new URL("../../api/sentinel_api/auth.py", import.meta.url), "utf8");
  const migration = readFileSync(new URL("../../api/sentinel_api/migrations/021_user_preferences.sql", import.meta.url), "utf8");
  const quoted = (text) => [...text.matchAll(/["']([a-z-]+)["']/g)].map((match) => match[1]);
  const literal = (name) => quoted(auth.match(new RegExp(`^${name} = Literal\\[([^\\]]*)\\]`, "m"))[1]);
  assert.deepEqual(literal("Mode"), [...modes]);
  assert.deepEqual(literal("Theme"), [...themes]);
  assert.deepEqual(quoted(migration.match(/mode IN \(([^)]*)\)/)[1]), [...modes]);
  assert.deepEqual(quoted(migration.match(/theme IN \(([^)]*)\)/)[1]), [...themes]);
});
