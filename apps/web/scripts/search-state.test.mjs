import assert from "node:assert/strict";
import test from "node:test";
import { assetHits, failureOf, proxyStatus, searchKey, viewOf, worst } from "../app/shell/search-state.ts";

const A = searchKey("s1", "system", "alpha"), row = { id: "aaaaaaaa-0000-4000-8000-000000000001", name: "A", address: "192.0.2.1" };

test("an answer exists only for its own question: text, session, workspace and attempt", () => {
  const answer = { key: A, rows: [row], failure: null };
  assert.deepEqual(viewOf(answer, A), { status: "ready", rows: [row] });
  for (const other of [searchKey("s1", "system", "alphab"), searchKey("s2", "system", "alpha"), searchKey("s1", "red", "alpha"), searchKey("s1", "system", "alpha", 1)]) {
    assert.deepEqual(viewOf(answer, other), { status: "searching", rows: [] });
  }
  assert.deepEqual(viewOf(answer, searchKey("s1", "system", "a")), { status: "idle", rows: [] });
  assert.equal(searchKey("s1", "system", " alpha "), A, "spaces around the text are the same question");
});

test("parts of the key cannot run into each other", () => {
  assert.notEqual(searchKey("s", "system", 'x",null'), searchKey("s", null, "x"));
});

test("a failure keeps no rows and is never an empty answer", () => {
  assert.deepEqual(viewOf({ key: A, rows: [row], failure: "network" }, A), { status: "network", rows: [] });
  assert.deepEqual([200, 401, 403, 502, 503, 504, 500, 404].map(failureOf), [null, "signed_out", "forbidden", "invalid", "unavailable", "timeout", "unavailable", "unavailable"]);
  assert.equal(worst([{ status: "ready", rows: [] }, { status: "forbidden", rows: [] }, { status: "network", rows: [] }]), "network");
  assert.equal(worst([{ status: "ready", rows: [] }, { status: "searching", rows: [] }]), null);
});

test("upstream statuses become the documented ones", () => {
  assert.deepEqual([200, 401, 403, 404, 422, 302, 500, 502, 503, 504, 429].map(proxyStatus), [200, 401, 403, 502, 502, 502, 503, 502, 503, 504, 503]);
});

test("a broken upstream list is an error as a whole; extra fields do not pass", () => {
  assert.deepEqual(assetHits([{ ...row, secret: "x" }]), [row]);
  assert.deepEqual(assetHits([]), []);
  for (const bad of [null, {}, [null], [row, { id: "x", name: "B", address: "" }], [{ ...row, name: 5 }]]) assert.equal(assetHits(bad), null);
});
