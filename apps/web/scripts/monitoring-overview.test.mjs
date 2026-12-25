// Unit tests of the Monitoring centre model (docs/MONITORING_OVERVIEW.md). Synthetic data only.
import assert from "node:assert/strict";
import test from "node:test";
import { openAlerts, alertRows as validatedAlertRows, alertTarget as alertLinkTarget } from "../app/alert-rows.ts";
import {
  ALERT_LIMIT, pageWindow, firstFreshPage, LATEST_PAGE, CHART_COLUMNS, DEVICE_LIST_LIMIT, IMPORTANT_ROWS, REFRESH_SECONDS, REFRESH_STORAGE_KEY, SOURCE_KEYS,
  activityBuckets, chartEnd, visibleSummary, retiredTargets, assetState, alertOrigin, alertOrigins, reconcileAudit, advanceCenter, affectedDevice, alertMark, alertStats, auditStateOf, blankCenter, bodyScope, buildSignals,
  centerStatus, collectorEditable, emptySeen, failedSources, failureGroups, fill,
  filterSignals, formatUtc, importantSignals, isDenied, isUuid, latestSignals, markSeen, mergeSnapshot, needsSignIn, offlineSnapshot,
  overallStatus, parseAlerts, parseAudit, parseAuditBody, parseCollector, parseEvents, parseOverview, parseRefreshSeconds, parseScope,
  parseSummary, parseSystem, readSnapshot, scopeChanged, severityCounts, source, startCenter, toUtcMs, trackNew,
} from "../app/monitoring/model.ts";

// The shell's shape check of the alert list (app/alert-rows.ts), under the name the newer tests use.
const alertRows = validatedAlertRows;

// Synthetic session marks of two different sessions (the real ones are 16 hex characters as well).
const SCOPE_A = "aaaaaaaaaaaaaaaa";
const SCOPE_B = "bbbbbbbbbbbbbbbb";
const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const totals = (over = {}) => ({ devices: 0, up: 0, down: 0, stale: 0, unknown: 0, channels_alive: 0, channels: 0, ...over });
const device = (n, state = "up") => ({ id: uuid(n), name: `Device ${n}`, kind: "server", ip: `192.0.2.${n % 250}`, simulated: true, vendor: null, state, latency_ms: 3, observed_at: "2026-12-24T10:00:00+00:00" });
const alertRow = (n, over = {}) => ({ id: uuid(n), asset_id: uuid(1000 + n), device_name: `Device ${n}`, opened_at: "2026-12-24T10:00:00+00:00", acknowledged_at: null, resolved_at: null, ...over });
const eventRow = (id, over = {}) => ({ id, occurred_at: "2026-12-24T10:00:00+00:00", family: "attack", vendor: "fortinet", category: "ips", severity: "high", name: `Signal ${id}`, device: "fw-1", source: "edge", src_ip: "198.51.100.7", dst_ip: "192.0.2.10", src_port: 51000, dst_port: 443, action: "blocked", repeats: 4, message: "raw line", ...over });
const okSnapshot = (at, { events = [], alerts = [], scope = SCOPE_A, role = "admin" } = {}) => ({
  at,
  scope,
  overview: source("ok", parseOverview({ role, synthetic: true, schedule: null, assets: [] }), at),
  alerts: source("ok", parseAlerts(alerts), at),
  system: source("ok", parseSystem({ totals: totals(), devices: [] }), at),
  summary: source("ok", parseSummary({ counts: { attack: {} }, timeline: [] }), at),
  events: source("ok", parseEvents({ events, next: null }), at),
});

// --- T02 / S02 ---------------------------------------------------------------------------------------------

test("S02 system totals come from `totals`, zero stays zero and unknown never becomes zero", () => {
  const zero = parseSystem({ totals: totals(), devices: [], truncated: false, observed_at: "2026-12-24T10:00:00Z" });
  assert.deepEqual(zero.totals, { devices: 0, up: 0, down: 0, stale: 0, unknown: 0, channelsAlive: 0, channels: 0 });
  assert.equal(zero.truncated, false);

  const mixed = parseSystem({ totals: totals({ devices: 7, up: 3, down: 2, stale: 1, unknown: 1, channels_alive: 2, channels: 3 }), devices: [device(1), device(2, "down")] });
  assert.equal(mixed.totals.devices, 7, "the total is not the list length");
  assert.equal(mixed.devices.length, 2);
  assert.equal(mixed.truncated, true, "a list shorter than the total is partial even without the flag");

  for (const broken of [null, [], "x", {}, { totals: null }, { totals: totals({ up: -1 }) }, { totals: totals({ down: "2" }) }, { totals: { devices: 1 } }, { totals: totals({ channels: 1.5 }) }]) {
    assert.equal(parseSystem(broken), null);
  }
});

test("S02 the 120-device list and the 5000-device count are separate limits", () => {
  const many = Array.from({ length: 300 }, (_, i) => device(i + 1));
  const parsed = parseSystem({ totals: totals({ devices: 5000, up: 4990, down: 10 }), devices: many, truncated: true });
  assert.equal(parsed.devices.length, DEVICE_LIST_LIMIT);
  assert.equal(parsed.totals.devices, 5000);
  assert.equal(parsed.truncated, true);
  const exact = parseSystem({ totals: totals({ devices: 120, up: 120 }), devices: many.slice(0, 120), truncated: false });
  assert.equal(exact.truncated, false);
  assert.equal(parseSystem({ totals: totals({ devices: 1, unknown: 1 }), devices: [{ ...device(1), state: "weird" }] }).devices[0].state, "unknown");
});

test("S02 severity breakdown: missing level is 0, missing or broken breakdown is no data, repeats are not events", () => {
  assert.deepEqual(severityCounts({}), { total: 0, severe: 0, byLevel: { critical: 0, high: 0, medium: 0, low: 0, information: 0 } });
  const some = severityCounts({ critical: 2, high: 3, low: 5 });
  assert.equal(some.total, 10);
  assert.equal(some.severe, 5);
  assert.equal(some.byLevel.medium, 0);
  for (const broken of [undefined, null, [], "x", 3, { critical: "2" }, { high: -1 }, { medium: 1.5 }, { low: null }]) {
    assert.equal(severityCounts(broken), null);
  }
  assert.equal(parseSummary({ timeline: [] }).counts, null, "no breakdown");
  assert.equal(parseSummary({ counts: { attack: { high: "x" } }, timeline: [] }).counts, null, "broken breakdown");
  assert.equal(parseSummary({ counts: { attack: { high: 1 }, system: { critical: 9 } } }).counts.total, 1, "system family is not an attack signal");
  assert.equal(parseSummary(null), null);
  // Fifty events that each repeated 100 times are still fifty events.
  const counted = parseSummary({ counts: { attack: { high: 50 } }, attackers: [{ ip: "198.51.100.7", events: 50, repeats: 5000 }] });
  assert.equal(counted.counts.total, 50);
});

test("S02 an unknown severity key is never added to the total, and an answer with nothing usable is an error", () => {
  // A level outside the five known ones cannot be shown by level, so it must not slip into the total either.
  for (const odd of [{ critical: 1, urgent: 7 }, { null: 3 }, { Critical: 1 }, { high: 2, "": 1 }, { total: 9 }]) {
    assert.equal(severityCounts(odd), null, JSON.stringify(odd));
  }
  assert.equal(parseSummary({ counts: { attack: { high: 2, urgent: 7 } }, timeline: [] }).counts, null);
  const all = severityCounts({ critical: 1, high: 2, medium: 3, low: 4, information: 5 });
  assert.equal(all.total, 15);
  assert.equal(all.total, Object.values(all.byLevel).reduce((sum, n) => sum + n, 0), "the total is exactly the five levels");

  // Neither a breakdown nor a timeline: not a summary. `source` then reports the source as an error.
  for (const useless of [{}, { hours: 24 }, { counts: {} }, { counts: null, timeline: null }, { counts: { attack: { high: "x" } } },
    { counts: { system: { high: 1 } } }, { timeline: "x" }, { counts: [], timeline: {} }]) {
    assert.equal(parseSummary(useless), null, JSON.stringify(useless));
    assert.equal(source("ok", parseSummary(useless), 5).state, "error");
  }
  // One usable half is kept, the other stays "no data".
  assert.deepEqual(parseSummary({ timeline: [] }), { counts: null, timeline: [] });
  assert.equal(parseSummary({ counts: { attack: {} } }).timeline, null);
  assert.equal(parseSummary({ counts: { attack: {} } }).counts.total, 0, "an empty, valid breakdown is a confirmed zero");
});

test("S02 alert statistics inside the loaded page and the 100-alert coverage flag", () => {
  assert.equal(alertStats(null), null);
  assert.deepEqual(alertStats([]), { loaded: 0, open: 0, unacknowledged: 0, acknowledgedOpen: 0, resolved: 0, capped: false });
  const rows = parseAlerts([
    alertRow(1), alertRow(2, { acknowledged_at: "2026-12-24T10:05:00Z" }),
    alertRow(3, { acknowledged_at: "2026-12-24T10:05:00Z", resolved_at: "2026-12-24T10:09:00Z" }), alertRow(4, { resolved_at: "2026-12-24T10:09:00Z" }),
  ]);
  assert.deepEqual(alertStats(rows), { loaded: 4, open: 2, unacknowledged: 1, acknowledgedOpen: 1, resolved: 2, capped: false });
  const full = parseAlerts(Array.from({ length: ALERT_LIMIT }, (_, i) => alertRow(i + 1)));
  assert.equal(alertStats(full).capped, true);
  assert.equal(alertStats(full.slice(1)).capped, false);
  assert.equal(parseAlerts({ rows: [] }), null);
});

test("S02 a broken alert list is an error, never a shorter or an empty list; a real empty list is zero", () => {
  // The real empty answer: a confirmed "no alerts".
  assert.deepEqual(parseAlerts([]), []);
  assert.deepEqual(alertRows([]), []);
  assert.equal(alertStats(parseAlerts([])).open, 0);
  assert.equal(source("ok", parseAlerts([]), 5).state, "ok");

  // Anything in the list that is not an alert makes the whole answer unusable. `[null]` must not become
  // "0 open alerts", and one bad row among good ones must not become "one alert fewer".
  for (const bad of [[null], [7], ["x"], [[]], [{}], [{ id: "not-a-uuid" }], [alertRow(1), null], [null, alertRow(1)], [alertRow(1), { id: "not-a-uuid" }, alertRow(2)]]) {
    assert.equal(parseAlerts(bad), null, JSON.stringify(bad));
    assert.equal(alertStats(parseAlerts(bad)), null, "no figure is computed from a broken list");
    assert.equal(source("ok", parseAlerts(bad), 5).state, "error");
    assert.equal(alertRows(bad), null, `shell: ${JSON.stringify(bad)}`);
  }
  for (const notAList of [null, undefined, {}, "[]", 0]) assert.equal(alertRows(notAList), null);

  // The shell's check agrees with the page's on well-formed rows, and wants every field of the contract.
  assert.equal(alertRows([alertRow(1), alertRow(2, { acknowledged_at: "2026-12-24T10:05:00Z" })]).length, 2);
  assert.equal(alertRows([alertRow(1, { asset_id: null })]).length, 1, "a deleted device leaves a null asset link");
  for (const over of [{ device_name: null }, { opened_at: null }, { opened_at: "yesterday" }, { resolved_at: 5 }, { asset_id: "x" }]) {
    assert.equal(alertRows([alertRow(1, over)]), null, JSON.stringify(over));
  }

  // The 100-alert page: full and valid, it is counted and flagged as capped. With one broken row among the
  // hundred it is an error: ninety-nine alerts are not reported as the loaded coverage.
  const full = Array.from({ length: ALERT_LIMIT }, (_, i) => alertRow(i + 1));
  assert.equal(alertRows(full).length, ALERT_LIMIT);
  const stats = alertStats(parseAlerts(full));
  assert.deepEqual([stats.loaded, stats.open, stats.capped], [ALERT_LIMIT, ALERT_LIMIT, true]);
  for (const index of [0, 57, ALERT_LIMIT - 1]) {
    const damaged = full.map((row, i) => (i === index ? null : row));
    assert.equal(alertRows(damaged), null, `broken row ${index}`);
    assert.equal(parseAlerts(damaged), null, `broken row ${index}`);
  }
});

test("S02 the verdict rests on confirmed figures only", () => {
  const sys = (over) => parseSystem({ totals: totals(over), devices: [] });
  const calm = severityCounts({ low: 3 });
  const none = alertStats([]);
  assert.deepEqual(overallStatus(sys({ devices: 2, up: 2 }), calm, none), { level: "normal", partial: false, outdated: false, reasons: [] });
  assert.equal(overallStatus(sys({ devices: 2, up: 1, down: 1 }), calm, none).level, "critical");
  assert.equal(overallStatus(sys({ devices: 2, up: 2 }), severityCounts({ high: 1 }), none).level, "critical");
  assert.equal(overallStatus(sys({ devices: 2, up: 1, stale: 1 }), calm, none).level, "warning");
  assert.equal(overallStatus(sys({ devices: 2, up: 2 }), calm, alertStats(parseAlerts([alertRow(1)]))).level, "warning");
  // A missing source can never produce green, and it never hides a confirmed problem.
  assert.deepEqual(overallStatus(sys({ devices: 2, up: 2 }), null, none), { level: "unknown", partial: true, outdated: false, reasons: [] });
  assert.equal(overallStatus(null, null, null).level, "unknown");
  assert.equal(overallStatus(sys({ devices: 2, up: 1, down: 1 }), null, null).level, "critical");
});

test("S02 green needs fresh data, checked devices and live channels", () => {
  const sys = (over) => parseSystem({ totals: totals(over), devices: [] });
  const calm = severityCounts({ low: 3 });
  const none = alertStats([]);
  const healthy = sys({ devices: 2, up: 2, channels: 2, channels_alive: 2 });
  assert.equal(overallStatus(healthy, calm, none).level, "normal");

  // Outdated figures (a source failed in the latest round) cannot confirm that all is well.
  assert.deepEqual(overallStatus(healthy, calm, none, true), { level: "unknown", partial: false, outdated: true, reasons: [] });
  // ...but a problem they show is still shown.
  assert.equal(overallStatus(sys({ devices: 2, up: 1, down: 1 }), calm, none, true).level, "critical");
  assert.equal(overallStatus(sys({ devices: 2, up: 1, stale: 1 }), calm, none, true).level, "warning");

  // Devices nobody has checked yet are not "all clear".
  const unchecked = overallStatus(sys({ devices: 3, up: 2, unknown: 1 }), calm, none);
  assert.equal(unchecked.level, "warning");
  assert.deepEqual(unchecked.reasons, ["unchecked"]);
  assert.equal(overallStatus(sys({ devices: 1, unknown: 1 }), calm, none).level, "warning", "nothing checked at all");

  // A data channel that is down is not "all clear" either.
  const channels = overallStatus(sys({ devices: 2, up: 2, channels: 3, channels_alive: 2 }), calm, none);
  assert.equal(channels.level, "warning");
  assert.deepEqual(channels.reasons, ["channels"]);
  assert.equal(overallStatus(sys({ devices: 2, up: 2, channels: 1, channels_alive: 0 }), calm, none).level, "warning");

  // Totals that do not add up confirm nothing.
  assert.equal(overallStatus(sys({ devices: 5, up: 2 }), calm, none).level, "unknown");
  // Every reason is reported, the worst one decides.
  const many = overallStatus(sys({ devices: 4, up: 1, down: 1, stale: 1, unknown: 1, channels: 2, channels_alive: 1 }), severityCounts({ critical: 1 }), alertStats(parseAlerts([alertRow(1)])));
  assert.equal(many.level, "critical");
  assert.deepEqual(many.reasons, ["down", "severe", "stale", "unchecked", "channels", "openAlerts"]);
  // Nothing monitored and nothing reported, confirmed by every source: a real, fresh zero.
  assert.equal(overallStatus(sys(), severityCounts({}), none).level, "normal");
});

// --- T03 / S03 ---------------------------------------------------------------------------------------------

test("S03 the key is source + id: the same id from two sources stays two rows, a repeated row stays one", () => {
  const shared = uuid(7);
  const events = parseEvents({ events: [eventRow(shared), eventRow(shared), eventRow(9), eventRow(9)], next: null }).events;
  const alerts = parseAlerts([alertRow(7), alertRow(7)]);
  const signals = buildSignals(events, alerts);
  assert.deepEqual(signals.map((s) => s.key).sort(), [`alert:${shared}`, "siem:9", `siem:${shared}`].sort());
  // Building again from the same answers gives the same keys (a repeated response adds nothing).
  assert.deepEqual(buildSignals(events, alerts).map((s) => s.key), signals.map((s) => s.key));
  assert.deepEqual(buildSignals(null, null), []);
});

test("S03 levels are never invented and the raw log line is not carried", () => {
  const parsed = parseEvents({ events: [eventRow(1, { severity: "urgent" }), eventRow(2, { severity: undefined }), eventRow(3, { family: "system" })], next: 2 });
  assert.equal(parsed.more, true);
  assert.deepEqual(parsed.events.map((e) => [e.id, e.severity]), [["1", null], ["2", null]], "a row of another family is outside what was asked for");
  // A row that is not an event is a broken answer, never a shorter list.
  for (const bad of [[null], [7], [{ name: "no id" }], [eventRow(1), null], [eventRow(1), { id: "" }], [eventRow(1), { id: {} }]]) {
    assert.equal(parseEvents({ events: bad, next: null }), null, JSON.stringify(bad));
    assert.equal(source("ok", parseEvents({ events: bad, next: null }), 5).state, "error");
  }
  assert.equal("message" in parsed.events[0], false);
  const [alertSignal] = buildSignals(null, parseAlerts([alertRow(1)]));
  assert.equal(alertSignal.severity, null);
  assert.equal(alertSignal.status, "open");
  assert.equal(parseEvents({}), null);
  assert.equal(parseEvents({ events: {} }), null);
});

test("S03 important order: critical, high, then open unacknowledged alerts; newest first; stable on ties", () => {
  const events = parseEvents({ events: [
    eventRow(1, { severity: "high", occurred_at: "2026-12-24T10:30:00Z" }),
    eventRow(2, { severity: "critical", occurred_at: "2026-12-24T09:00:00Z" }),
    eventRow(3, { severity: "critical", occurred_at: "2026-12-24T09:30:00Z" }),
    eventRow(4, { severity: "medium", occurred_at: "2026-12-24T11:00:00Z" }),
    eventRow(5, { severity: "high", occurred_at: "2026-12-24T10:30:00Z" }),
    eventRow(6, { severity: null, occurred_at: "2026-12-24T11:30:00Z" }),
  ], next: null }).events;
  const alerts = parseAlerts([
    alertRow(1, { opened_at: "2026-12-24T11:45:00Z" }),
    alertRow(2, { opened_at: "2026-12-24T11:50:00Z", acknowledged_at: "2026-12-24T11:55:00Z" }),
    alertRow(3, { opened_at: "2026-12-24T11:59:00Z", resolved_at: "2026-12-24T12:00:00Z" }),
    alertRow(4, { opened_at: "2026-12-24T11:58:00Z", acknowledged_at: "2026-12-24T11:59:00Z", resolved_at: "2026-12-24T12:00:00Z" }),
  ]);
  const signals = buildSignals(events, alerts);
  const important = importantSignals(signals).map((s) => s.key);
  assert.deepEqual(important, ["siem:3", "siem:2", "siem:1", "siem:5", `alert:${uuid(1)}`]);
  // Input order does not matter: equal times fall back to the key.
  assert.deepEqual(importantSignals([...signals].reverse()).map((s) => s.key), important);
  // An acknowledged alert is not "important" and a closed one is never an active problem; both stay in "latest".
  assert.ok(!important.includes(`alert:${uuid(2)}`) && !important.includes(`alert:${uuid(3)}`) && !important.includes(`alert:${uuid(4)}`));
  const latest = latestSignals(signals);
  assert.equal(latest.length, 10);
  assert.equal(latest[0].key, `alert:${uuid(3)}`);
  assert.equal(latest.find((s) => s.key === `alert:${uuid(3)}`).status, "resolved");
  assert.equal(latest.find((s) => s.key === `alert:${uuid(2)}`).status, "acknowledged");
});

test("S03 times are normalized to UTC: zones, naive stamps, late arrivals and unreadable values", () => {
  assert.equal(toUtcMs("2026-12-24T15:00:00+05:00"), Date.parse("2026-12-24T10:00:00Z"));
  assert.equal(toUtcMs("2026-12-24T05:00:00-05:00"), Date.parse("2026-12-24T10:00:00Z"));
  assert.equal(toUtcMs("2026-12-24T10:00:00"), Date.parse("2026-12-24T10:00:00Z"), "no zone means UTC");
  assert.equal(toUtcMs("2026-12-24 10:00:00"), Date.parse("2026-12-24T10:00:00Z"));
  assert.equal(toUtcMs("2026-12-24T10:00:00.123456+00:00"), Date.parse("2026-12-24T10:00:00.123Z"));
  for (const bad of [null, undefined, "", "   ", "yesterday", 5, {}]) assert.equal(toUtcMs(bad), null);
  assert.equal(formatUtc(Date.parse("2026-12-24T10:00:05Z")), "2026-12-24 10:00:05 UTC");
  assert.equal(formatUtc(null), "—");

  // The same instant written in three zones ties; an event that arrived late still sorts by when it happened.
  const events = parseEvents({ events: [
    eventRow(30, { occurred_at: "2026-12-24T15:00:00+05:00" }),
    eventRow(10, { occurred_at: "2026-12-24T10:00:00Z" }),
    eventRow(20, { occurred_at: "2026-12-24T05:00:00-05:00" }),
    eventRow(99, { occurred_at: "2026-12-24T08:00:00Z" }),
    eventRow(40, { occurred_at: "2026-12-24T12:00:00+00:00" }),
    eventRow(50, { occurred_at: "garbage" }),
  ], next: null }).events;
  assert.deepEqual(latestSignals(buildSignals(events, null)).map((s) => s.id), ["40", "10", "20", "30", "99", "50"]);
});

test("S03 nine important signals: the tab shows eight, the ninth stays loaded", () => {
  const events = parseEvents({ events: Array.from({ length: 9 }, (_, i) => eventRow(i + 1, { severity: "critical", occurred_at: `2026-12-24T10:0${i}:00Z` })), next: null }).events;
  const important = importantSignals(buildSignals(events, null));
  assert.equal(important.length, 9);
  assert.equal(IMPORTANT_ROWS, 8);
  assert.deepEqual(important.slice(0, IMPORTANT_ROWS).map((s) => s.id), ["9", "8", "7", "6", "5", "4", "3", "2"]);
});

// --- T04 / S04 ---------------------------------------------------------------------------------------------

test("S04 strict UUID, audit states and audit parsing", () => {
  assert.equal(isUuid(uuid(1)), true);
  assert.equal(isUuid("ABCDEF00-0000-4000-8000-000000000001"), true);
  for (const bad of ["", "abc", "------------------------------------", "00000000-0000-4000-8000-00000000000", "00000000-0000-4000-8000-0000000000011",
    "00000000000040008000000000000001", `${uuid(1)}/events`, `../${uuid(1)}`, "0000000g-0000-4000-8000-000000000001", null, undefined, 7, [uuid(1)]]) {
    assert.equal(isUuid(bad), false, String(bad));
  }
  assert.deepEqual([200, 401, 403, 404, 500, 502, 503, 504, null].map(auditStateOf),
    ["ok", "unauthorized", "forbidden", "missing", "error", "error", "offline", "offline", "offline"]);
  assert.deepEqual(parseAudit([{ kind: "opened", occurred_at: "2026-12-24T10:00:00Z", actor_id: "secret" }, { kind: "<b>x</b>" }]),
    [{ kind: "opened", occurredAt: "2026-12-24T10:00:00Z" }, { kind: null, occurredAt: null }]);
  assert.equal(parseAudit({}), null);
  assert.deepEqual(parseAudit([]), [], "an empty trail is a valid answer");
  // A row that is not an object is a broken trail (an error in the panel), not a shorter or an empty one.
  for (const bad of [[null], [4], ["x"], [{ kind: "opened" }, null]]) {
    assert.equal(parseAudit(bad), null, JSON.stringify(bad));
    assert.equal(parseAuditBody({ events: bad }), null, JSON.stringify(bad));
  }
  assert.deepEqual(parseAuditBody({ events: [] }), []);
  assert.equal(parseAuditBody(null), null);
  assert.equal(parseAuditBody({ events: "x" }), null);
});

test("S04 audit times survive the trip backend -> route -> browser", () => {
  // What the backend sends (snake_case) ...
  const backend = [
    { kind: "opened", occurred_at: "2026-12-24T10:00:00+00:00", actor_id: null },
    { kind: "acknowledged", occurred_at: "2026-12-24T15:05:00+05:00", actor_id: "secret-actor" },
    { kind: "recovered", occurred_at: "2026-12-24T10:09:00Z", actor_id: null },
  ];
  // ... is what the server loader keeps (this is also what a direct `?alert=` link renders) ...
  const direct = parseAudit(backend);
  assert.deepEqual(direct.map((item) => item.occurredAt), ["2026-12-24T10:00:00+00:00", "2026-12-24T15:05:00+05:00", "2026-12-24T10:09:00Z"]);
  // ... and what the route sends on as JSON (camelCase) must be read back unchanged by the browser.
  const wire = JSON.parse(JSON.stringify({ scope: SCOPE_A, events: direct }));
  const clicked = parseAuditBody(wire);
  assert.deepEqual(clicked, direct, "a clicked alert shows the same audit as a direct link");
  assert.ok(clicked.every((item) => toUtcMs(item.occurredAt) !== null), "every time is a real time, not a dash");
  assert.deepEqual(clicked.map((item) => formatUtc(toUtcMs(item.occurredAt))),
    ["2026-12-24 10:00:00 UTC", "2026-12-24 10:05:00 UTC", "2026-12-24 10:09:00 UTC"]);
  assert.equal(JSON.stringify(wire).includes("secret-actor"), false, "the actor never travels to the browser");
  assert.equal(bodyScope(wire), SCOPE_A);

  // The browser contract is camelCase only; unusable values become "no time", never a made-up one.
  assert.deepEqual(parseAuditBody({ events: [{ kind: "opened", occurred_at: "2026-12-24T10:00:00Z" }] }), [{ kind: "opened", occurredAt: null }]);
  assert.deepEqual(parseAuditBody({ events: [{ kind: "<b>x</b>", occurredAt: 5 }, { kind: "retired", occurredAt: " 2026-12-24T10:00:00Z " }] }),
    [{ kind: null, occurredAt: null }, { kind: "retired", occurredAt: "2026-12-24T10:00:00Z" }]);
  for (const bad of [undefined, [], "x", {}, { events: null }, { events: {} }]) assert.equal(parseAuditBody(bad), null);
  for (const bad of [null, [], {}, { scope: "A".repeat(16) }, { scope: "abc" }, { scope: 5 }]) assert.equal(bodyScope(bad), null);
});

test("S04 the affected device is matched by identifier or exact name, and missing fields stay empty", () => {
  const system = parseSystem({ totals: totals({ devices: 2, up: 1, down: 1 }), devices: [{ ...device(1001, "down"), name: "Build VM" }, { ...device(2), name: "fw-1" }] });
  const [alertSignal] = buildSignals(null, parseAlerts([alertRow(1, { device_name: "Build VM" })]));
  assert.deepEqual(affectedDevice(alertSignal, system, null), { id: uuid(1001), name: "Build VM", address: "192.0.2.1", state: "down", latencyMs: 3 });
  const [siemSignal] = buildSignals(parseEvents({ events: [eventRow(1, { device: "FW-1" })], next: null }).events, null);
  assert.equal(affectedDevice(siemSignal, system, null).id, uuid(2));
  const [unknown] = buildSignals(parseEvents({ events: [eventRow(2, { device: "nobody", source: null })], next: null }).events, null);
  assert.deepEqual(affectedDevice(unknown, system, null), { id: null, name: "nobody", address: null, state: null, latencyMs: null });
  const [bare] = buildSignals(parseEvents({ events: [eventRow(3, { device: null, source: null, name: null, category: null })], next: null }).events, null);
  assert.equal(affectedDevice(bare, system, null), null);
  assert.equal(bare.title, null);
});

// --- T05 / S05 ---------------------------------------------------------------------------------------------

test("S05 only the allowed refresh intervals are accepted", () => {
  assert.deepEqual([...REFRESH_SECONDS], [0, 30, 60, 300]);
  assert.equal(REFRESH_STORAGE_KEY, "nazar.monitoring.refreshSeconds");
  for (const ok of [0, 30, 60, 300]) {
    assert.equal(parseRefreshSeconds(ok), ok);
    assert.equal(parseRefreshSeconds(String(ok)), ok);
  }
  for (const bad of [null, undefined, "", "5", "31", "1e2", "30 ", " 60", "060", "300.0", -30, 29.5, 3000, NaN, "NaN", "true", {}, [], "<script>"]) {
    assert.equal(parseRefreshSeconds(bad), 0, String(bad));
  }
});

test("S05 the first good answer of a source is its baseline; later new keys are counted once", () => {
  let seen = trackNew(emptySeen, ["siem:1", "siem:2"], null);
  assert.deepEqual(seen.fresh, [], "baseline announces nothing");
  assert.equal(seen.alert, null, "alerts have not answered yet");
  seen = trackNew(seen, ["siem:1", "siem:2"], ["alert:a"]);
  assert.deepEqual(seen.fresh, [], "the alert baseline arrives later and is not new either");
  seen = trackNew(seen, ["siem:3", "siem:2", "siem:1"], ["alert:a", "alert:b"]);
  assert.deepEqual(seen.fresh, ["siem:3", "alert:b"]);
  seen = trackNew(seen, ["siem:3", "siem:3", "siem:1"], ["alert:b"]);
  assert.deepEqual(seen.fresh, ["siem:3", "alert:b"], "repeated ids are not counted again");
  seen = trackNew(seen, null, null);
  assert.deepEqual(seen.fresh, ["siem:3", "alert:b"], "a failed round changes nothing");
  seen = markSeen(seen);
  assert.deepEqual(seen.fresh, []);
  seen = trackNew(seen, ["siem:3", "siem:2"], ["alert:a"]);
  assert.deepEqual(seen.fresh, [], "ids seen before never come back as new, even after they left the page");
  assert.equal(markSeen(seen), seen);
});

test("S05 a failed refresh keeps the last good data and time, marks it stale, and recovers", () => {
  const first = startCenter(okSnapshot(1000, { events: [eventRow(1)], alerts: [alertRow(1)] }));
  assert.equal(first.goodAt, 1000);
  assert.deepEqual(first.seen.fresh, []);
  assert.deepEqual(failedSources(first.snapshot), []);

  const down = advanceCenter(first, offlineSnapshot(2000));
  assert.equal(down.goodAt, 1000, "the last successful time is kept");
  assert.equal(down.snapshot.at, 2000);
  assert.equal(down.snapshot.events.state, "offline");
  assert.equal(down.snapshot.events.stale, true);
  assert.equal(down.snapshot.events.okAt, 1000);
  assert.equal(down.snapshot.events.data.events.length, 1, "old rows stay visible");
  assert.deepEqual(down.seen, first.seen, "an outage announces nothing");

  // SIEM alone fails: devices and alerts keep updating.
  const partial = okSnapshot(3000, { events: [], alerts: [alertRow(1), alertRow(2)] });
  partial.events = source("error", null, 3000);
  partial.summary = source("offline", null, 3000);
  const mixed = advanceCenter(down, partial);
  assert.deepEqual(failedSources(mixed.snapshot), ["summary", "events"]);
  assert.equal(mixed.snapshot.alerts.stale, false);
  assert.equal(mixed.snapshot.alerts.data.length, 2);
  assert.deepEqual(mixed.seen.fresh, [`alert:${uuid(2)}`]);
  assert.equal(mixed.goodAt, 1000);

  const back = advanceCenter(mixed, okSnapshot(4000, { events: [eventRow(1), eventRow(2)], alerts: [alertRow(1), alertRow(2)] }));
  assert.equal(back.goodAt, 4000);
  assert.equal(back.snapshot.events.stale, false);
  assert.deepEqual(back.seen.fresh, [`alert:${uuid(2)}`, "siem:2"]);
});

test("S05 a source that never answered has no data to call stale, and its first answer is a baseline", () => {
  const cold = okSnapshot(1000);
  cold.events = source("offline", null, 1000);
  const start = startCenter(cold);
  assert.equal(start.goodAt, null);
  assert.equal(start.snapshot.events.stale, false);
  assert.equal(start.snapshot.events.data, null);
  const later = advanceCenter(start, okSnapshot(2000, { events: [eventRow(1), eventRow(2)] }));
  assert.deepEqual(later.seen.fresh, []);
  assert.equal(later.goodAt, 2000);
});

test("S05 a key is announced once per session, however many keys were seen in between", () => {
  // Baseline, then one signal that will later scroll out of the loaded page.
  let seen = trackNew(emptySeen, ["siem:first"], ["alert:first"]);
  seen = trackNew(seen, ["siem:returning"], ["alert:returning"]);
  assert.deepEqual(seen.fresh, ["siem:returning", "alert:returning"]);
  seen = markSeen(seen);

  // Far more than 5000 other keys pass through (the size at which old keys used to be forgotten).
  const total = 12_000;
  for (let from = 0; from < total; from += 50) {
    const page = Array.from({ length: 50 }, (_, i) => `siem:bulk-${from + i}`);
    seen = trackNew(seen, page, page.map((key) => key.replace("siem:", "alert:")));
  }
  assert.equal(seen.fresh.length, total * 2);
  assert.equal(new Set(seen.fresh).size, seen.fresh.length, "no key was counted twice on the way");
  seen = markSeen(seen);

  // The old keys come back: they were seen in this session, so they are not new.
  seen = trackNew(seen, ["siem:returning", "siem:first", "siem:bulk-0", "siem:bulk-4999", "siem:bulk-5000"], ["alert:returning", "alert:first", "alert:bulk-0"]);
  assert.deepEqual(seen.fresh, [], "a returning key was announced as new again");
  seen = trackNew(seen, ["siem:returning", "siem:really-new"], null);
  assert.deepEqual(seen.fresh, ["siem:really-new"]);
  assert.equal(seen.siem.length, total + 3, "every key of the session is remembered exactly once");
});

// --- T07: session, organization and role changes -----------------------------------------------------------

test("S07 a refused source keeps nothing: 403 and 401 remove the earlier data, an outage does not", () => {
  assert.deepEqual([isDenied("forbidden"), isDenied("unauthorized"), isDenied("error"), isDenied("offline"), isDenied("ok")], [true, true, false, false, false]);
  const first = startCenter(okSnapshot(1000, { events: [eventRow(1)], alerts: [alertRow(1)] }));

  for (const state of ["forbidden", "unauthorized"]) {
    const next = okSnapshot(2000, { events: [eventRow(1)], alerts: [alertRow(1)] });
    next.alerts = source(state, null, 2000);
    next.overview = source(state, null, 2000);
    const after = advanceCenter(first, next);
    assert.deepEqual(after.snapshot.alerts, { state, data: null, okAt: null, stale: false }, `${state}: alert data must go`);
    assert.deepEqual(after.snapshot.overview, { state, data: null, okAt: null, stale: false }, `${state}: role and assets must go`);
    assert.equal(after.snapshot.events.data.events.length, 1, "a source that still answers is untouched");
    assert.deepEqual(buildSignals(after.snapshot.events.data.events, after.snapshot.alerts.data).map((s) => s.key), ["siem:1"]);
    assert.equal(alertStats(after.snapshot.alerts.data), null, "no figure is computed from removed data");
    assert.equal(after.goodAt, 1000);

    // Access comes back: fresh data, and what was already seen is not announced as new.
    const back = advanceCenter(after, okSnapshot(3000, { events: [eventRow(1)], alerts: [alertRow(1)] }));
    assert.equal(back.snapshot.alerts.data.length, 1);
    assert.deepEqual(back.seen.fresh, []);
  }

  // The contrast: an outage or a server error keeps the last good answer, marked as old.
  for (const state of ["offline", "error"]) {
    const next = okSnapshot(2000);
    next.alerts = source(state, null, 2000);
    const after = advanceCenter(first, next);
    assert.equal(after.snapshot.alerts.data.length, 1, state);
    assert.equal(after.snapshot.alerts.stale, true, state);
  }
});

test("S07 another session starts from nothing: no data, no seen keys and no time of the earlier one survive", () => {
  const a = startCenter(okSnapshot(1000, { events: [eventRow(1), eventRow(2)], alerts: [alertRow(1)], scope: SCOPE_A, role: "admin" }));
  assert.equal(a.snapshot.scope, SCOPE_A);
  assert.equal(a.snapshot.overview.data.role, "admin");

  // Same page, the browser is now signed in to organization B as a viewer. B's first answer is partly broken,
  // which is exactly when leftovers of A would otherwise be "kept as the last good answer".
  const next = okSnapshot(2000, { events: [eventRow(900, { name: "B signal" })], alerts: [], scope: SCOPE_B, role: "viewer" });
  next.system = source("error", null, 2000);
  next.summary = source("offline", null, 2000);
  assert.equal(scopeChanged(a.snapshot, next), true);
  const b = advanceCenter(a, next);
  assert.equal(b.snapshot.scope, SCOPE_B);
  assert.equal(b.snapshot.overview.data.role, "viewer", "the role is the new session's");
  assert.deepEqual(b.snapshot.events.data.events.map((event) => event.id), ["900"]);
  assert.deepEqual(b.snapshot.alerts.data, []);
  assert.deepEqual(b.snapshot.system, { state: "error", data: null, okAt: null, stale: false }, "A's devices are not kept as stale data");
  assert.deepEqual(b.snapshot.summary, { state: "offline", data: null, okAt: null, stale: false });
  assert.equal(b.goodAt, null, "A's last good time is not B's");
  assert.deepEqual(b.seen, { siem: ["siem:900"], alert: [], fresh: [] }, "B starts with its own baseline; A's keys are forgotten");
  assert.equal(JSON.stringify(b).includes("Signal 1"), false, "nothing of A is left in the state");
  assert.equal(JSON.stringify(b).includes(uuid(1)), false);

  // Back to A: again a clean start, so B's rows are gone and nothing is announced as "new".
  const again = advanceCenter(b, okSnapshot(3000, { events: [eventRow(1)], alerts: [alertRow(1)], scope: SCOPE_A }));
  assert.deepEqual(again.snapshot.events.data.events.map((event) => event.id), ["1"]);
  assert.deepEqual(again.seen.fresh, []);

  // The same session, and a round that never arrived (unknown scope), change nothing about whose data it is.
  assert.equal(scopeChanged(a.snapshot, okSnapshot(2000)), false);
  assert.equal(scopeChanged(a.snapshot, offlineSnapshot(2000)), false);
  const down = advanceCenter(a, offlineSnapshot(2000));
  assert.equal(down.snapshot.scope, SCOPE_A);
  assert.equal(down.snapshot.events.data.events.length, 2);
  // A same-session change of role arrives as data and is simply the newest answer.
  assert.equal(advanceCenter(a, okSnapshot(2000, { role: "viewer" })).snapshot.overview.data.role, "viewer");
});

test("S07 the session mark is strict, and a snapshot without one is not used", () => {
  assert.equal(parseScope(SCOPE_A), SCOPE_A);
  for (const bad of [null, undefined, "", "abc", "A".repeat(16), "a".repeat(15), "a".repeat(17), "g".repeat(16), 5, {}, [SCOPE_A]]) {
    assert.equal(parseScope(bad), null, String(bad));
  }
  const wire = JSON.parse(JSON.stringify(okSnapshot(10)));
  assert.equal(readSnapshot(wire).scope, SCOPE_A);
  for (const scope of [undefined, null, "", "not-a-scope", 7]) assert.equal(readSnapshot({ ...wire, scope }), null, String(scope));
});

test("S09 collector rows are checked before they reach the panel", () => {
  const good = {
    mode: "mock", role: "admin", enabled: true,
    targets: [{ address: "192.0.2.9", protocol: "snmpv3" }, { address: "192.0.2.3", protocol: "telnet" }, null, { protocol: "icmp" }],
    devices: [
      { name: "Build VM", address: "192.0.2.9", protocol: "icmp", observed_at: "2026-12-24T10:00:00Z", reachable: false, error: "timeout" },
      { name: "Odd", address: "192.0.2.4", protocol: "ftp", observed_at: 5, reachable: "yes", error: "<b>boom</b>" },
      { name: "no address" }, { address: "192.0.2.5" }, null, "x", 7,
    ],
  };
  assert.deepEqual(parseCollector(good), {
    enabled: true, role: "admin",
    targets: [{ address: "192.0.2.9", protocol: "snmpv3" }],
    devices: [
      { name: "Build VM", address: "192.0.2.9", protocol: "icmp", observed_at: "2026-12-24T10:00:00Z", reachable: false, error: "timeout" },
      { name: "Odd", address: "192.0.2.4", protocol: null, observed_at: null, reachable: null, error: null },
    ],
    // Rows were left out, so this is not the whole configuration.
    complete: false,
  });
  // The role fails closed and "enabled" must be a real true.
  assert.equal(parseCollector({ ...good, role: "owner" }).role, "viewer");
  assert.equal(parseCollector({ ...good, enabled: "true" }).enabled, false);
  assert.deepEqual(parseCollector({ devices: [], targets: [] }), { enabled: false, role: "viewer", targets: [], devices: [], complete: false });
  for (const bad of [null, undefined, [], "x", {}, { devices: [] }, { targets: [] }, { devices: {}, targets: [] }, { devices: [], targets: "x" }]) {
    assert.equal(parseCollector(bad), null);
    assert.equal(source("ok", parseCollector(bad), 5).state, "error");
  }
});

test("S07 the collector form needs both sources to confirm the administrator and a completely read configuration", () => {
  const whole = { role: "admin", enabled: true, targets: [{ address: "192.0.2.9", protocol: "icmp" }], devices: [{ name: "Build VM", address: "192.0.2.9" }] };
  const overview = (role) => source("ok", parseOverview({ role, synthetic: true, schedule: null, assets: [] }), 5);
  const collector = (raw) => source("ok", parseCollector(raw), 5);
  assert.equal(parseCollector(whole).complete, true);
  assert.equal(collectorEditable(overview("admin"), collector(whole)), true);

  // One source alone is never enough, whichever one it is.
  assert.equal(collectorEditable(overview("viewer"), collector(whole)), false, "/collector says admin, /monitoring says viewer");
  assert.equal(collectorEditable(overview("admin"), collector({ ...whole, role: "viewer" })), false, "/monitoring says admin, /collector says viewer");
  for (const state of ["forbidden", "unauthorized", "error", "offline"]) {
    assert.equal(collectorEditable(source(state, null, 5), collector(whole)), false, `/monitoring ${state}`);
    assert.equal(collectorEditable(overview("admin"), source(state, null, 5)), false, `/collector ${state}`);
  }
  // A role kept from an earlier round (the latest attempt failed) confirms nothing now.
  const stale = { ...overview("admin"), state: "offline", stale: true };
  assert.equal(collectorEditable(stale, collector(whole)), false);

  // Any row that could not be read makes the answer partial. Saving replaces the whole configuration, so a
  // partial answer is never editable, even for an administrator confirmed twice.
  const partials = [
    { ...whole, targets: [...whole.targets, null] },
    { ...whole, targets: [...whole.targets, { address: "192.0.2.3", protocol: "telnet" }] },
    { ...whole, targets: [...whole.targets, { protocol: "icmp" }] },
    { ...whole, devices: [...whole.devices, null] },
    { ...whole, devices: [...whole.devices, { name: "no address" }] },
  ];
  for (const raw of partials) {
    const parsed = parseCollector(raw);
    assert.equal(parsed.complete, false, JSON.stringify(raw));
    assert.equal(parsed.targets.length, 1, "the readable part is still shown");
    assert.equal(collectorEditable(overview("admin"), collector(raw)), false, JSON.stringify(raw));
  }
});

// --- T06 / S06 ---------------------------------------------------------------------------------------------

test("S06 chart: 25 columns cover the rolling 24 hours, empty hours are zeros, rows outside are dropped", () => {
  const now = Date.parse("2026-12-24T11:40:00Z");
  const timeline = parseSummary({ timeline: [
    { hour: "2026-12-24T11:00:00+00:00", attacks: 5, severe: 2, problems: 1 },
    { hour: "2026-12-23T11:00:00+00:00", attacks: 3, severe: 3, problems: 0 },
    { hour: "2026-12-23T10:00:00+00:00", attacks: 9, severe: 9, problems: 9 },
    { hour: "2026-12-24T12:00:00+00:00", attacks: 7, severe: 0, problems: 0 },
    { hour: "2026-12-24T14:00:00+05:00", attacks: 4, severe: 1, problems: 2 },
  ] }).timeline;
  assert.equal(timeline.length, 5);
  const buckets = activityBuckets(timeline, now);
  assert.equal(CHART_COLUMNS, 25);
  assert.equal(buckets.length, 25);
  assert.equal(buckets[24].at, "2026-12-24T11:00:00.000Z", "last column: the current, partial hour");
  assert.equal(buckets[0].at, "2026-12-23T11:00:00.000Z", "first column: the partial hour the window starts in");
  assert.deepEqual(buckets[24].values, { severe: 2, other: 3, problems: 1 });
  assert.deepEqual(buckets[0].values, { severe: 3, other: 0, problems: 0 });
  assert.deepEqual(buckets[22].values, { severe: 1, other: 3, problems: 2 }, "09:00 UTC written with a +05:00 offset");
  assert.deepEqual(buckets[10].values, { severe: 0, other: 0, problems: 0 }, "an hour without a row is a real zero");
  const sum = (key) => buckets.reduce((total, bucket) => total + bucket.values[key], 0);
  assert.deepEqual([sum("severe"), sum("other"), sum("problems")], [6, 6, 3], "the 10:00 row of yesterday and the future row are outside");
  // The standard of other pages (24 columns) is still available and drops the oldest partial hour.
  const standard = activityBuckets(timeline, now, 24);
  assert.equal(standard.length, 24);
  assert.equal(standard[0].at, "2026-12-23T12:00:00.000Z");
  // `severe` can never exceed `attacks`, so "other" is never negative.
  assert.throws(() => activityBuckets([{ at: now, attacks: 1, severe: 4, problems: 0 }], now), RangeError);
});

test("S06 a timeline row that cannot be read makes the timeline no data, and an absent count is not zero", () => {
  const good = { hour: "2026-12-24T11:00:00+00:00", attacks: 5, severe: 2, problems: 1 };
  const summary = (timeline) => parseSummary({ counts: { attack: { high: 2, low: 3 } }, timeline });
  assert.deepEqual(summary([good]).timeline, [{ at: Date.parse("2026-12-24T11:00:00Z"), attacks: 5, severe: 2, problems: 1 }]);
  assert.equal(summary([]).timeline, null, "nonzero totals conflict with an empty timeline");
  assert.equal(parseSummary({ counts: { attack: {} }, timeline: [{ ...good, attacks: 0, severe: 0, problems: 0 }] }).timeline[0].attacks, 0);

  const broken = [
    [null], [7], ["x"], [good, null],
    [{ ...good, hour: "bad" }], [{ ...good, hour: undefined }],
    // A count that is absent, null or not a count is unknown. It used to be read as 0 and drawn as a quiet hour.
    [{ hour: good.hour }], [{ hour: good.hour, attacks: 5, severe: 2 }], [{ hour: good.hour, attacks: 5, problems: 1 }], [{ hour: good.hour, severe: 2, problems: 1 }],
    [{ ...good, attacks: null }], [{ ...good, severe: "2" }], [{ ...good, problems: -1 }], [{ ...good, attacks: 1.5 }],
    [good, { ...good, hour: "2026-12-24T10:00:00Z", problems: undefined }],
  ];
  for (const rows of broken) {
    const parsed = summary(rows);
    assert.equal(parsed.timeline, null, JSON.stringify(rows));
    // The other half of the summary is still usable, so the source answers; the page says it is incomplete.
    assert.equal(parsed.counts.total, 5);
  }
  // Nothing usable at all is an error of the source.
  assert.equal(parseSummary({ timeline: [null] }), null);
  assert.equal(parseSummary({ counts: { attack: { high: "x" } }, timeline: [{ hour: good.hour }] }), null);
  for (const notAList of [undefined, null, {}, "x", 5]) assert.equal(summary(notAList).timeline, null);
});

test("S06 filters combine with search, search covers loaded rows only, and reset restores everything", () => {
  const events = parseEvents({ events: [
    eventRow(1, { severity: "critical", name: "SQL injection", device: "fw-1" }),
    eventRow(2, { severity: "low", name: "Port scan", device: "fw-2" }),
    eventRow(3, { severity: "high", name: "Brute force", device: null, source: "edge-syslog" }),
  ], next: null }).events;
  const alerts = parseAlerts([alertRow(1, { device_name: "Build VM" }), alertRow(2, { device_name: "fw-1" })]);
  const signals = buildSignals(events, alerts);
  const keys = (list) => list.map((s) => s.key).sort();
  assert.equal(filterSignals(signals, "all", "").length, 5);
  assert.deepEqual(keys(filterSignals(signals, "security", "")), ["siem:1", "siem:2", "siem:3"]);
  assert.deepEqual(keys(filterSignals(signals, "device", "")), keys(signals.filter((s) => s.source === "alert")));
  assert.deepEqual(keys(filterSignals(signals, "high", "")), ["siem:1", "siem:3"]);
  assert.deepEqual(keys(filterSignals(signals, "all", "  FW-1 ")), [`alert:${uuid(2)}`, "siem:1"].sort());
  assert.deepEqual(keys(filterSignals(signals, "high", "fw-1")), ["siem:1"]);
  assert.deepEqual(keys(filterSignals(signals, "device", "build")), [`alert:${uuid(1)}`]);
  assert.deepEqual(keys(filterSignals(signals, "security", "edge-syslog")), []);
  assert.deepEqual(filterSignals(signals, "all", "no such thing"), []);
  assert.deepEqual(filterSignals(signals, "device", "sql"), []);
  assert.deepEqual(filterSignals(signals, "all", "198.51.100.7"), [], "search is by name or device, not by hidden fields");
  assert.deepEqual(filterSignals(signals, "all", ""), signals, "reset shows every loaded row again");
  // Filtering never touches the indicators: they are computed from the sources, not from the list.
  assert.equal(alertStats(alerts).open, 2);
});

// --- T07 / T09 ---------------------------------------------------------------------------------------------

test("S07 the role is display-only and fails closed; untrusted text stays plain text", () => {
  assert.equal(parseOverview({ role: "admin", synthetic: true, schedule: null, assets: [] }).role, "admin");
  for (const role of ["viewer", "ADMIN", "owner", "", null, undefined, 1, true]) {
    assert.equal(parseOverview({ role, synthetic: true, schedule: null, assets: [] }).role, "viewer", String(role));
  }
  const html = "<img src=x onerror=alert(1)>";
  const [signal] = buildSignals(parseEvents({ events: [eventRow(1, { name: html, device: html })], next: null }).events, null);
  assert.equal(signal.title, html, "kept as a plain string; React escapes it when rendering");
  const overview = parseOverview({ role: "viewer", synthetic: true, schedule: { enabled: true, interval_seconds: 60, last_run: null, next_run: "2026-12-24T10:00:00Z" },
    assets: [{ id: uuid(1), name: "A", address: "192.0.2.1", reachable: null, latency_ms: null, secret: "x" }] });
  assert.deepEqual(overview.assets, [{ id: uuid(1), name: "A", address: "192.0.2.1", observedAt: null, reachable: null, latencyMs: null }]);
  assert.deepEqual(overview.schedule, { enabled: true, intervalSeconds: 60, lastRun: null, nextRun: "2026-12-24T10:00:00Z" });
  // A row that is not a device makes the answer unusable, here and in the live device list alike.
  for (const assets of [[null], [7], [{ name: "no id" }], [{ id: uuid(1), name: "A" }, null]]) {
    assert.equal(parseOverview({ role: "admin", synthetic: true, schedule: null, assets }), null, JSON.stringify(assets));
    assert.equal(parseSystem({ totals: totals({ devices: 1, up: 1 }), devices: assets }), null, JSON.stringify(assets));
  }
  assert.equal(parseSystem({ totals: totals() }), null, "a device list that is not a list");
});

// --- Verdict of the whole page, failure wording, session change -------------------------------------------------

test("S02/S09 the verdict needs all five sources: any one failing, refused, outdated or partial takes green away", () => {
  const healthy = () => startCenter(okSnapshot(1000)).snapshot;
  assert.deepEqual(centerStatus(healthy()), { status: { level: "normal", partial: false, outdated: false, reasons: [] }, missing: [], stale: [] });

  for (const key of SOURCE_KEYS) {
    // First load: the source has nothing.
    for (const state of ["error", "offline", "forbidden", "unauthorized"]) {
      const snapshot = healthy();
      snapshot[key] = source(state, null, 1000);
      const first = centerStatus(snapshot);
      assert.equal(first.status.level, "unknown", `${key} ${state} on the first load`);
      assert.equal(first.status.partial, true, `${key} ${state}`);
      assert.deepEqual(first.missing, [key], `${key} ${state}`);
      assert.deepEqual(first.stale, [], `${key} ${state}: nothing is outdated on a first load`);
      assert.equal(first.status.outdated, false);
    }
    // Polling, an outage: the last good data stays, marked outdated, and cannot confirm "All clear".
    for (const state of ["error", "offline"]) {
      const next = okSnapshot(2000);
      next[key] = source(state, null, 2000);
      const after = centerStatus(advanceCenter(startCenter(okSnapshot(1000)), next).snapshot);
      assert.equal(after.status.level, "unknown", `${key} ${state} while polling`);
      assert.equal(after.status.outdated, true, `${key} ${state}`);
      assert.deepEqual(after.stale, [key]);
      assert.deepEqual(after.missing, [], "the kept data is still shown");
    }
    // Polling, a refusal: the data is removed, so it is missing, not outdated.
    for (const state of ["forbidden", "unauthorized"]) {
      const next = okSnapshot(2000);
      next[key] = source(state, null, 2000);
      const after = centerStatus(advanceCenter(startCenter(okSnapshot(1000)), next).snapshot);
      assert.equal(after.status.level, "unknown", `${key} ${state} while polling`);
      assert.deepEqual(after.stale, []);
      assert.deepEqual(after.missing, [key]);
    }
    // Recovery brings green back.
    const down = okSnapshot(2000);
    down[key] = source("error", null, 2000);
    const back = advanceCenter(advanceCenter(startCenter(okSnapshot(1000)), down), okSnapshot(3000));
    assert.equal(centerStatus(back.snapshot).status.level, "normal", `${key} recovered`);
  }

  // A summary that answered with one half only is incomplete as well.
  for (const half of [{ counts: { attack: {} } }, { timeline: [] }, { counts: { attack: {} }, timeline: [null] }]) {
    const snapshot = healthy();
    snapshot.summary = source("ok", parseSummary(half), 1000);
    assert.equal(snapshot.summary.state, "ok");
    const partial = centerStatus(snapshot);
    assert.equal(partial.status.level, "unknown", JSON.stringify(half));
    assert.deepEqual(partial.missing, ["summary"]);
  }

  // A failing source never hides a problem the others confirm.
  const problem = okSnapshot(1000, { alerts: [alertRow(1)] });
  problem.events = source("error", null, 1000);
  assert.equal(centerStatus(problem).status.level, "warning");
  problem.system = source("ok", parseSystem({ totals: totals({ devices: 2, up: 1, down: 1 }), devices: [] }), 1000);
  assert.equal(centerStatus(problem).status.level, "critical");
  // `overallStatus` itself: incomplete data cannot confirm anything.
  const sys = parseSystem({ totals: totals({ devices: 2, up: 2 }), devices: [] });
  assert.equal(overallStatus(sys, severityCounts({}), alertStats([]), false, true).level, "normal");
  assert.deepEqual(overallStatus(sys, severityCounts({}), alertStats([]), false, false), { level: "unknown", partial: true, outdated: false, reasons: [] });
});

test("S05/S09 a first-load failure, a refusal and outdated data are three different things", () => {
  // First load: nothing was ever shown, so nothing is "the last good data".
  const first = okSnapshot(1000);
  first.events = source("offline", null, 1000);
  first.summary = source("error", null, 1000);
  first.alerts = source("forbidden", null, 1000);
  first.system = source("unauthorized", null, 1000);
  assert.deepEqual(failureGroups(startCenter(first).snapshot), { stale: [], denied: ["alerts", "system"], failed: ["summary", "events"] });

  // Polling after a good round: outages keep data (stale), refusals remove it (denied).
  const next = okSnapshot(2000);
  next.events = source("offline", null, 2000);
  next.summary = source("error", null, 2000);
  next.alerts = source("forbidden", null, 2000);
  next.system = source("unauthorized", null, 2000);
  const later = advanceCenter(startCenter(okSnapshot(1000)), next).snapshot;
  assert.deepEqual(failureGroups(later), { stale: ["summary", "events"], denied: ["alerts", "system"], failed: [] });
  assert.deepEqual(failureGroups(startCenter(okSnapshot(1000)).snapshot), { stale: [], denied: [], failed: [] });
  // Every failing source is in exactly one group.
  for (const snapshot of [startCenter(first).snapshot, later]) {
    const groups = failureGroups(snapshot);
    assert.deepEqual([...groups.stale, ...groups.denied, ...groups.failed].sort(), [...failedSources(snapshot)].sort());
  }
});

test("S07 a session change learnt outside a refresh leaves nothing: the page is blank until the new session answers", () => {
  const a = startCenter(okSnapshot(1000, { events: [eventRow(1)], alerts: [alertRow(1)], scope: SCOPE_A, role: "admin" }));
  const blank = blankCenter(SCOPE_B, 2000);
  assert.equal(blank.snapshot.scope, SCOPE_B);
  assert.ok(SOURCE_KEYS.every((key) => blank.snapshot[key].data === null && blank.snapshot[key].stale === false));
  assert.deepEqual(blank.seen, emptySeen);
  assert.equal(blank.goodAt, null);
  assert.equal(blank.snapshot.overview.data, null, "no role, so no write control");
  assert.equal(JSON.stringify(blank).includes("Signal 1"), false);
  assert.equal(centerStatus(blank.snapshot).status.level, "unknown");

  // A's late answer (same scope as the page had before) would be a session change again if it were folded in:
  // it is recognized as foreign to what the page now shows, so the caller must not use it.
  const lateA = okSnapshot(2500, { events: [eventRow(1)], alerts: [alertRow(1)], scope: SCOPE_A });
  assert.equal(scopeChanged(blank.snapshot, lateA), true, "A's late answer does not belong to the page any more");
  // B's own first answer is folded in as a baseline: its rows are not announced as new.
  const b = advanceCenter(blank, okSnapshot(3000, { events: [eventRow(900)], alerts: [], scope: SCOPE_B, role: "viewer" }));
  assert.equal(scopeChanged(blank.snapshot, b.snapshot), false);
  assert.deepEqual(b.seen, { siem: ["siem:900"], alert: [], fresh: [] });
  assert.equal(b.snapshot.overview.data.role, "viewer");
  assert.equal(b.goodAt, 3000);
  assert.equal(JSON.stringify(b).includes(uuid(1)), false, "nothing of A is left");
  assert.equal(a.snapshot.scope, SCOPE_A, "the earlier state object itself is untouched");
});

test("S04/S05 the mark of an open alert changes when its state changes or when it leaves the list", () => {
  const open = parseAlerts([alertRow(1), alertRow(2)]);
  const acknowledged = parseAlerts([alertRow(1, { acknowledged_at: "2026-12-24T10:05:00Z" }), alertRow(2)]);
  const closed = parseAlerts([alertRow(1, { acknowledged_at: "2026-12-24T10:05:00Z", resolved_at: "2026-12-24T10:09:00Z" }), alertRow(2)]);
  const gone = parseAlerts([alertRow(2)]);
  const marks = [open, acknowledged, closed, gone].map((list) => alertMark(list, uuid(1)));
  assert.equal(new Set(marks).size, 4, "each state has its own mark");
  assert.equal(marks[3], "absent");
  assert.equal(alertMark(open, uuid(1)), alertMark(parseAlerts([alertRow(2), alertRow(1)]), uuid(1)), "unchanged alert, unchanged mark");
  assert.equal(alertMark(open, uuid(2)), alertMark(gone, uuid(2)), "another alert leaving does not touch this one");
  assert.equal(alertMark([], uuid(1)), "absent");
});

test("S09 every source is judged on its own: malformed, empty and failed answers", () => {
  assert.deepEqual(source("ok", null, 5), { state: "error", data: null, okAt: null, stale: false }, "a 200 with an unusable body is an error");
  assert.deepEqual(source("forbidden", null, 5), { state: "forbidden", data: null, okAt: null, stale: false });
  assert.equal(parseSummary({}), null, "an empty object is not a summary");
  for (const empty of [null, undefined, "", 0, [], "{}"]) {
    assert.equal(parseSystem(empty), null);
    assert.equal(parseSummary(empty), null);
    assert.equal(parseEvents(empty), null);
    assert.equal(parseOverview(empty), null);
  }
  assert.equal(parseAlerts(null), null);
  assert.deepEqual(parseAlerts([]), [], "an empty list is a valid, empty result");
  assert.deepEqual(parseEvents({ events: [], next: null }), { events: [], more: false });

  const snapshot = okSnapshot(10);
  assert.equal(needsSignIn(snapshot), false);
  snapshot.system = source("unauthorized", null, 10);
  assert.equal(needsSignIn(snapshot), true);

  const wire = JSON.parse(JSON.stringify(okSnapshot(10, { events: [eventRow(1)] })));
  assert.equal(readSnapshot(wire).events.data.events[0].id, "1");
  for (const bad of [null, [], {}, { at: "x" }, { ...wire, at: NaN }, { ...wire, at: 1e20 }]) {
    assert.equal(readSnapshot(bad), null);
  }
  assert.deepEqual(failedSources(readSnapshot({ ...wire, alerts: undefined, system: { state: "great" } })), ["alerts", "system"]);
  assert.equal(readSnapshot({ ...wire, summary: { ...wire.summary, okAt: 1e20 } }).summary.state, "error");
  assert.equal(parseSystem({ totals: totals({ devices: 1, up: 1 }), devices: [device(1, "down")] }), null);
  const merged = mergeSnapshot(okSnapshot(1), offlineSnapshot(2));
  assert.deepEqual(failedSources(merged), ["overview", "alerts", "system", "summary", "events"]);
  assert.ok(SOURCE_KEYS.every((key) => merged[key].stale === true && merged[key].data !== null));
  assert.equal(merged.scope, SCOPE_A, "an undelivered round does not change whose data it is");
});

test("fill replaces placeholders and drops unknown ones", () => {
  assert.equal(fill("{up} of {total}", { up: 3, total: 4 }), "3 of 4");
  assert.equal(fill("{n} {missing}!", { n: 0 }), "0 !");
});

test("S09 a deleted asset keeps its alert, malformed lifecycle fields never create an open alert", () => {
  const historic = alertRow(1, { asset_id: null, resolved_at: "2026-12-24T10:10:00Z" });
  assert.deepEqual(validatedAlertRows([historic]), [historic]);
  assert.deepEqual(alertLinkTarget(historic), { target: "monitoring", id: historic.id });
  assert.deepEqual(alertLinkTarget(alertRow(2)), { target: "assets", id: uuid(1002) });
  assert.deepEqual(validatedAlertRows([]), []);
  for (const bad of [{ id: "invalid" }, { opened_at: "unknown" }, { resolved_at: undefined }, { acknowledged_at: "" }]) {
    assert.equal(validatedAlertRows([historic, alertRow(2, bad)]), null);
  }
});

test("S07 an unknown target outside the fixtures or invalid collector switch blocks replacement", () => {
  const original = { role: "admin", enabled: true, targets: [{ address: "192.0.2.9", protocol: "icmp" }], devices: [{ name: "VM", address: "192.0.2.9" }] };
  for (const invalid of [{ devices: [] }, { enabled: 1 }, { enabled: undefined }, { targets: [...original.targets, ...original.targets] }]) {
    const data = parseCollector({ ...original, ...invalid });
    assert.equal(data.complete, false);
    assert.equal(collectorEditable(okSnapshot(1).overview, source("ok", data, 1)), false);
  }
});

test("S04 a historical alert cannot acquire the identity of a different device with its old name", () => {
  const [alert] = buildSignals(null, parseAlerts([alertRow(3, { asset_id: null, device_name: "Device 1" })]));
  const live = parseSystem({ totals: totals({ devices: 1, up: 1 }), devices: [device(1)] });
  assert.deepEqual(affectedDevice(alert, live, null), { name: "Device 1", id: null, address: null, state: null, latencyMs: null });
});

test("S05 partial summaries preserve last success and fresh severe events prevent a green verdict", () => {
  const prior = startCenter(okSnapshot(10));
  const partial = okSnapshot(20);
  partial.summary = source("ok", parseSummary({ counts: { attack: {} } }), 20);
  const next = advanceCenter(prior, partial);
  assert.equal(next.goodAt, 10);
  assert.equal(advanceCenter(next, okSnapshot(30)).goodAt, 30);
  const conflict = okSnapshot(40, { events: [eventRow(1, { severity: "critical" })] });
  assert.equal(centerStatus(conflict).status.level, "critical");
});

test("S02 inconsistent channel, device and hourly totals cannot produce an all-clear", () => {
  for (const override of [{ devices: 2, up: 1 }, { channels_alive: 2, channels: 1 }]) {
    assert.equal(parseSystem({ totals: totals(override), devices: [] }), null);
  }
  const snapshot = okSnapshot(10);
  const hour = new Date().toISOString();
  const inconsistent = parseSummary({ counts: { attack: {} }, timeline: [{ hour, attacks: 1, severe: 1, problems: 0 }] });
  snapshot.summary = source("ok", inconsistent, 10);
  assert.equal(inconsistent.counts, null);
  assert.equal(centerStatus(snapshot).status.level, "critical");
  assert.equal(parseSummary({ counts: { attack: {} }, timeline: [{ hour, attacks: 1, severe: 2, problems: 0 }] }).timeline, null);
});

test("S04 a source is not a device and ambiguous names give no asset link", () => {
  const system = parseSystem({ totals: totals({ devices: 2, up: 2 }), devices: [device(1), { ...device(2), name: "Device 1" }] });
  for (const name of ["Device 1", null]) {
    const [signal] = buildSignals(parseEvents({ events: [eventRow(1, { device: name, source: "Device 1" })] }).events, null);
    assert.equal(affectedDevice(signal, system, null)?.id ?? null, null);
  }
});

test("S07 settings allow a missing schedule only when explicitly null and reject malformed intervals", () => {
  for (const schedule of [undefined, {}, { enabled: "false", interval_seconds: 30 }, ...[4, 3601, 7.5, "5"].map((interval_seconds) => ({ enabled: true, interval_seconds }))]) {
    assert.equal(parseOverview({ role: "admin", assets: [], schedule }), null);
  }
  for (const interval_seconds of [5, 3600]) {
    assert.equal(parseOverview({ role: "admin", assets: [], schedule: { enabled: false, interval_seconds } }).schedule.intervalSeconds, interval_seconds);
  }
});

test("S09 individual corrupt responses never reach the view model", () => {
  for (const key of SOURCE_KEYS) {
    const wire = okSnapshot(10);
    wire[key].data = key === "summary" ? null : {};
    const result = readSnapshot(wire);
    assert.equal(result[key].state, "error");
    assert.deepEqual(failedSources(result), [key]);
    assert.doesNotThrow(() => startCenter(result));
  }
});

test("S02 all consumers count duplicate alerts once and reject malformed lifecycle timestamps", () => {
  assert.equal(openAlerts([alertRow(1), alertRow(1)]).length, 1);
  for (const field of ["openedAt", "acknowledgedAt", "resolvedAt"]) {
    const snapshot = okSnapshot(1, { alerts: [alertRow(1)] });
    snapshot.alerts.data[0][field] = "bad";
    assert.equal(readSnapshot(snapshot).alerts.state, "error");
  }
});

test("S05 a collector outage cannot advance the last successful time", () => {
  const first = startCenter(okSnapshot(10));
  const stale = advanceCenter(first, { ...okSnapshot(20), collector: source("offline", null, 20) });
  assert.equal(stale.goodAt, 10);
});

test("S06 summary rejects another period and includes the first signal in a new UTC hour", () => {
  assert.equal(parseSummary({ hours: 48, counts: { attack: {} }, timeline: [] }), null);
  const hour = "2026-12-25T12:00:00Z";
  const rows = parseSummary({ hours: 24, counts: { attack: { critical: 1 } }, timeline: [{ hour, attacks: 1, severe: 1, problems: 0 }] });
  assert.equal(activityBuckets(rows.timeline, Date.parse(hour) + 50).at(-1).values.severe, 1);
});

test("S02 contradictory SIEM totals never display quiet hours or hide severe activity", () => {
  const snapshot = okSnapshot(1);
  const data = parseSummary({ hours: 24, counts: { attack: { critical: 1 } }, timeline: [] });
  assert.equal(data.timeline, null);
  assert.equal(data.counts, null);
  snapshot.summary = source("ok", data, 1);
  const current = readSnapshot(snapshot);
  assert.equal(centerStatus(current).status.level, "critical");
  assert.ok(centerStatus(current).missing.includes("summary"));
});

test("S06 the chart keeps the SQL window when a response arrives in the following hour", () => {
  const start = Date.parse("2026-12-25T11:59:58Z");
  const end = start + 3000;
  const old = [{ at: Date.parse("2026-12-24T11:00:00Z"), attacks: 1, severe: 1, problems: 0 }];
  const fresh = [{ ...old[0], at: end - 1000 }];
  assert.equal(activityBuckets(old, chartEnd(old, start, end))[0].values.severe, 1);
  assert.equal(activityBuckets(fresh, chartEnd(fresh, start, end)).at(-1).values.severe, 1);
});

test("S05 new indicator counts only visible keys after the page rolls over", () => {
  const start = startCenter(okSnapshot(1));
  const first = advanceCenter(start, okSnapshot(2, { events: [eventRow(1)] }));
  const second = advanceCenter(first, okSnapshot(3, { events: Array.from({ length: 50 }, (_, i) => eventRow(i + 2)) }));
  assert.equal(second.seen.fresh.length, 50);
  assert.ok(!second.seen.fresh.includes("siem:1"));
  assert.ok(second.seen.siem.includes("siem:1"));
});

test("S03 strict calendar timestamps and sub-millisecond ordering", () => {
  for (const resolved_at of ["0", "2026-02-29T00:00:00Z", "2026-04-31T01:01:01Z", "2026-01-01T24:00:00Z"]) {
    const row = alertRow(1, { resolved_at });
    assert.equal(alertRows([row]), null);
    assert.equal(parseAlerts([row]), null);
  }
  const events = parseEvents({ events: [eventRow(1, { occurred_at: "2026-12-24T12:00:00.123100Z" }), eventRow(2, { occurred_at: "2026-12-24T12:00:00.123900Z" })] });
  const signals = buildSignals(events.events, null);
  assert.equal(latestSignals(signals)[0].id, "2");
  assert.equal(importantSignals(signals)[0].id, "2");
});

test("S02 missing simulation flags remain labelled and totals respect the API limit", () => {
  for (const synthetic of [undefined, "false", 0, null]) {
    assert.equal(parseOverview({ synthetic, schedule: null, assets: [] }).synthetic, true);
  }
  assert.equal(parseOverview({ synthetic: false, schedule: null, assets: [] }).synthetic, false);
  assert.equal(parseSystem({ totals: totals({ devices: 5001, up: 5001 }), devices: [] }), null);
  assert.equal(needsSignIn({ ...okSnapshot(1), collector: source("unauthorized", null, 1) }), true);
});

test("S07 deleted inventory fixtures remain explicit policy targets", () => {
  const targets = [{ address: "192.0.2.3", protocol: "icmp" }];
  const data = parseCollector({ enabled: true, role: "admin", devices: [], targets });
  assert.ok(data.complete);
  assert.deepEqual(retiredTargets(data), targets);
  assert.equal(parseCollector({ ...data, targets: [...targets, null] }).complete, false);
});

test("S06 summary risk survives contradictory hours on both sides of the visible range", () => {
  const now = Date.UTC(2026, 11, 25);
  for (const offset of [-26, 1]) {
    const timeline = [{ hour: new Date(now + offset * 3600000).toISOString(), severe: 1, attacks: 1, problems: 0 }];
    const summary = parseSummary({ hours: 24, counts: { attack: { high: 1 } }, timeline });
    const snapshot = readSnapshot({ ...okSnapshot(now), summary: source("ok", summary, now) });
    assert.equal(snapshot.summary.data.timeline, null);
    assert.equal(snapshot.summary.data.counts.severe, 1);
    assert.ok(centerStatus(snapshot).status.reasons.includes("severe"));
    assert.equal(visibleSummary(parseSummary({ timeline }), now).conflictingRisk, true);
  }
});

test("S02 individual alert provenance and S04 audit updates use identifiers", () => {
  const now = Date.UTC(2026, 11, 25);
  const snapshot = okSnapshot(now);
  const alert = parseAlerts([alertRow(1, { asset_id: uuid(1) })])[0];
  snapshot.alerts = source("ok", [alert, { ...alert, id: uuid(33), assetId: uuid(2) }], now);
  snapshot.system = source("ok", parseSystem({ totals: totals({ devices: 2, up: 2 }),
    devices: [{ ...device(1), simulated: false }, device(2)] }), now);
  assert.equal(alertOrigin(snapshot, alert), "liveDevice");
  assert.equal(alertOrigin(snapshot, { ...alert, assetId: null }), "unknownOrigin");
  assert.equal(alertOrigins(snapshot), "mixedOrigins");
  const at = new Date(now).toISOString();
  const changed = reconcileAudit(snapshot, { state: "ok", id: alert.id, events: [{ kind: "recovered", occurredAt: at }] });
  assert.equal(changed.alerts.data[0].resolvedAt, at);
  assert.equal(changed.alerts.data[1].resolvedAt, null);
});

test("S04 a scheduled observation is fresh only for fifteen minutes", () => {
  const at = Date.UTC(2026, 11, 25);
  const sample = (minutes) => ({ reachable: true, observedAt: new Date(at - 60_000 * minutes).toISOString() });
  assert.equal(assetState(sample(15), at), "up");
  assert.equal(assetState(sample(20), at), "stale");
  assert.equal(assetState(sample(-1), at), "unknown");
  assert.equal(assetState({ reachable: true, observedAt: null }, at), "unknown");
});

test("S02 a newer scheduled failure overrides an all-clear verdict without rewriting live totals", () => {
  const now = Date.UTC(2026, 11, 25);
  const snapshot = okSnapshot(now);
  snapshot.system = source("ok", parseSystem({ totals: totals({ devices: 1, up: 1, channels: 1, channels_alive: 1 }),
    devices: [{ ...device(1), observed_at: new Date(now - 90000).toISOString() }] }), now);
  assert.equal(centerStatus(snapshot).status.level, "normal");
  snapshot.overview.data.assets.push({ id: uuid(1), reachable: false, observedAt: new Date(now - 1000).toISOString() });
  assert.equal(centerStatus(snapshot).status.level, "critical");
  assert.equal(snapshot.system.data.totals.up, 1);
});

test("S02 a sample taken during the load counts at response time without changing request order", () => {
  const now = Date.UTC(2026, 11, 25);
  const snapshot = okSnapshot(now);
  snapshot.receivedAt = now + 800;
  snapshot.system = source("ok", parseSystem({ totals: totals({ devices: 1, up: 1 }),
    devices: [{ ...device(1), observed_at: new Date(now - 1000).toISOString() }] }), now);
  snapshot.overview.data.assets.push({ id: uuid(1), reachable: false, observedAt: new Date(now + 500).toISOString() });
  const current = startCenter(snapshot).snapshot;
  assert.equal(current.at, now);
  assert.equal(centerStatus(current).status.level, "critical");
});

test("S04 a device name alone cannot resolve against a missing, incomplete or stale inventory", () => {
  const [signal] = buildSignals(parseEvents({ events: [eventRow(1, { device: "Device 1" })] }).events, null);
  const system = parseSystem({ totals: totals({ devices: 1, up: 1 }), devices: [device(1)] });
  const overview = { assets: [{ id: uuid(1), name: "Device 1", address: "192.0.2.1" }] };
  for (const [live, stale] of [[null, false], [{ ...system, truncated: true }, false], [system, true]]) {
    assert.deepEqual(affectedDevice(signal, live, overview, 0, stale),
      { id: null, name: "Device 1", address: null, state: null, latencyMs: null });
  }
});

test("S04 malformed audit entries do not hide later valid transitions", () => {
  const [alert] = parseAlerts([alertRow(1)]);
  const snapshot = okSnapshot(1000, { alerts: [alertRow(1)] });
  const time = "2026-12-24T11:30:00Z";
  const events = ["acknowledged", "recovered"].flatMap((kind) => [{ kind, occurredAt: "bad" }, { kind, occurredAt: time }]);
  const next = reconcileAudit(snapshot, { id: alert.id, state: "ok", events });
  assert.equal(next.alerts.data[0].acknowledgedAt, time);
  assert.equal(next.alerts.data[0].resolvedAt, time);
});

test("monitoring pagination keeps every loaded record reachable once and clamps after refresh", () => {
  for (const size of [5, IMPORTANT_ROWS, LATEST_PAGE]) {
    for (const total of [0, 1, size, size + 1, 100, 150]) {
      const ids = Array.from({ length: total }, (_, i) => i);
      const pages = Math.max(1, Math.ceil(total / size));
      const shown = [];
      for (let i = 1; i <= pages; i++) {
        const range = pageWindow(total, i, size);
        assert.equal(range.pages, pages);
        assert.equal(range.page, i);
        const batch = ids.slice(range.start, range.end);
        assert.ok(batch.length <= size);
        shown.push(...batch);
      }
      assert.deepEqual(shown, ids);
      assert.equal(pageWindow(total, 500, size).page, pages);
    }
  }
  assert.deepEqual(pageWindow(7, 9, 5), { start: 5, end: 7, page: 2, pages: 2, total: 7 });
});

test("reveal selects the first page with a new signal even when new rows span pages", () => {
  const rows = Array.from({ length: 50 }, (_, i) => ({ key: String(i) }));
  assert.equal(firstFreshPage(rows, ["49", "20"]), 2);
  assert.equal(firstFreshPage(rows, ["49", "19"]), 1);
  assert.equal(firstFreshPage(rows, ["missing"]), 1);
});
