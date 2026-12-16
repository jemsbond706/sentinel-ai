import assert from "node:assert/strict";
import { test } from "node:test";
import { lastHours } from "../app/viz/buckets.ts";

test("lastHours fills every hour of the window, newest last, and drops rows outside it", () => {
  const now = Date.parse("2026-12-16T11:40:00Z");
  const rows = [
    { at: "2026-12-16T11:00:00+00:00", values: { severe: 2 } },
    { at: "2026-12-16T09:00:00Z", values: { severe: 1, other: 3 } },
    { at: "2026-12-14T09:00:00Z", values: { severe: 9 } },
  ];
  const buckets = lastHours(rows, 24, now);
  assert.equal(buckets.length, 24);
  assert.equal(buckets[23].at, "2026-12-16T11:00:00.000Z");
  assert.equal(buckets[0].at, "2026-12-15T12:00:00.000Z");
  assert.deepEqual(buckets[23].values, { severe: 2 });
  assert.deepEqual(buckets[21].values, { severe: 1, other: 3 });
  assert.deepEqual(buckets[22].values, {});
  assert.equal(buckets.reduce((n, b) => n + (b.values.severe ?? 0), 0), 3);
});
