import assert from "node:assert/strict";
import test from "node:test";
import { healthBand, healthScore, latencyStats, layerGraph, scheduleFreshness, summarizeAlerts, summarizeAssets } from "../app/metrics.ts";

test("health score ignores unchecked devices and is null without any check", () => {
  assert.equal(healthScore({ up: 0, down: 0 }), null);
  assert.equal(healthScore({ up: 3, down: 1 }), 75);
  assert.equal(healthBand(null), "unknown");
  assert.equal(healthBand(100), "healthy");
  assert.equal(healthBand(80), "attention");
  assert.equal(healthBand(10), "critical");
});

test("asset summary counts reachability and kinds", () => {
  const summary = summarizeAssets([{ kind: "server", reachable: true }, { kind: "server", reachable: false }, { kind: "vm", reachable: null }]);
  assert.deepEqual([summary.total, summary.up, summary.down, summary.unknown], [3, 1, 1, 1]);
  assert.deepEqual(summary.byKind, { server: 2, vm: 1 });
});

test("alert summary derives MTTA/MTTR only from real timestamps", () => {
  const now = Date.parse("2026-01-01T12:00:00Z");
  const alerts = [
    { id: "1", asset_id: "a", device_name: "A", opened_at: "2026-01-01T11:00:00Z", acknowledged_at: "2026-01-01T11:10:00Z", resolved_at: "2026-01-01T11:30:00Z" },
    { id: "2", asset_id: "b", device_name: "B", opened_at: "2026-01-01T11:50:00Z", acknowledged_at: null, resolved_at: null },
  ];
  const summary = summarizeAlerts(alerts, now);
  assert.equal(summary.open, 1);
  assert.equal(summary.unacknowledged, 1);
  assert.equal(summary.meanTimeToAcknowledgeMs, 600000);
  assert.equal(summary.meanTimeToRecoverMs, 1800000);
  assert.equal(summary.byHour.length, 24);
  assert.equal(summary.byHour.reduce((a, b) => a + b, 0), 2);
  assert.equal(summarizeAlerts([], now).meanTimeToRecoverMs, null);
});

test("schedule freshness", () => {
  const now = Date.parse("2026-01-01T12:00:00Z");
  assert.equal(scheduleFreshness(null, now), "disabled");
  assert.equal(scheduleFreshness({ enabled: false, interval_seconds: 60, last_run: null, next_run: "" }, now), "disabled");
  assert.equal(scheduleFreshness({ enabled: true, interval_seconds: 60, last_run: null, next_run: "" }, now), "waiting");
  assert.equal(scheduleFreshness({ enabled: true, interval_seconds: 60, last_run: "2026-01-01T11:59:30Z", next_run: "" }, now), "fresh");
  assert.equal(scheduleFreshness({ enabled: true, interval_seconds: 60, last_run: "2026-01-01T11:50:00Z", next_run: "" }, now), "stale");
});

test("latency stats and graph layering", () => {
  assert.equal(latencyStats([{ latency_ms: null }]), null);
  assert.deepEqual(latencyStats([{ latency_ms: 10 }, { latency_ms: 30 }, { latency_ms: null }]), { count: 2, mean: 20, max: 30 });
  assert.deepEqual(layerGraph(["fw", "sw", "srv"], [{ source: "fw", target: "sw" }, { source: "sw", target: "srv" }]), [["fw"], ["sw"], ["srv"]]);
});
