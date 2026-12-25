import assert from "node:assert/strict";
import test from "node:test";
import { currentResult, readAssets } from "../app/shell/search-result.ts";

test("device matches belong to the current query and session only", () => {
  const match = { query: "wan1", scope: "a", status: 200, rows: [{ id: "1", name: "wan1", address: "192.0.2.1" }] };
  assert.equal(currentResult(match, "wan2", "a"), null);
  assert.equal(currentResult(match, "wan1", "b"), null);
  assert.equal(currentResult(null, "wan1", "a"), null);
  assert.equal(currentResult(match, " wan1 ", "a"), match);
});

test("inventory failures remain distinct from an empty search", async () => {
  for (const status of [401, 403, 503, 504]) {
    assert.deepEqual(await readAssets(new Response("internal", { status })), { status, rows: [] });
  }
  assert.equal((await readAssets(null)).status, 503);
  assert.equal((await readAssets(new Response("invalid"))).status, 502);
  assert.equal((await readAssets(Response.json([{}]))).status, 502);
  assert.deepEqual(await readAssets(Response.json([])), { status: 200, rows: [] });
});

test("only fields used by the palette reach the client", async () => {
  const hit = { id: "a", name: "A", address: "192.0.2.1" };
  assert.deepEqual(await readAssets(Response.json([{ ...hit, private: true }])), { status: 200, rows: [hit] });
});
