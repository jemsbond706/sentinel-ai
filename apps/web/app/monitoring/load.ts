import { references } from "./navigation";
import { load, loadAlerts, loadMonitoring, type Loaded } from "../api";
import { hasSessionCookie, inventoryRequest, sessionScope } from "../session";
import {
  ALERT_LIMIT, EVENT_LIMIT, visibleSummary, chartEnd, auditStateOf, isUuid, parseAlerts, parseAudit, parseCollector, parseEvents, parseOverview, parseSummary,
  parseSystem, source, type AuditState, type CollectorData, type Snapshot, type Source,
} from "./model";

// Server-only loaders of the Monitoring centre. Every request goes through `inventoryRequest`, so it carries the
// caller's own session, the 5 second timeout and no cache. The API alone decides the organization and the role.

function toSource<T>(loaded: Loaded<unknown>, parse: (raw: unknown) => T | null): Source<T> {
  if (loaded.state !== "ok") return source<T>(loaded.state, null, loaded.at);
  // A 200 answer with an unexpected shape is an error of that source, never an empty result.
  return source("ok", parse(loaded.data), loaded.at);
}

/** Six independent sources, requested in parallel and judged one by one. `scope` marks the session they were
 * loaded with, so the browser can tell when a later round belongs to somebody else. */
export async function loadSnapshot(): Promise<Snapshot> {
  const at = Date.now();
  const [scope, overview, alerts, system, summary, events, collector] = await Promise.all([
    sessionScope(),
    loadMonitoring(),
    loadAlerts(),
    load<unknown>("/live/system"),
    // Scope and ordering use the start time. The chart must include the response hour at a UTC rollover.
    load<unknown>("/siem/summary?hours=24").then((result) => ({ ...result, at: Date.now() })),
    load<unknown>(`/siem/events?family=attack&hours=24&limit=${EVENT_LIMIT}`),
    loadCollectorPanel(),
  ]);
  const summaryData = toSource(summary, (raw) => raw && typeof raw === "object" && "hours" in raw && raw.hours === 24 ? parseSummary(raw) : null);
  if (summaryData.data?.timeline) {
    summaryData.okAt = chartEnd(summaryData.data.timeline, at, summary.at);
    summaryData.data = visibleSummary(summaryData.data, summaryData.okAt);
  }
  const snapshot: Snapshot = {
    at, receivedAt: Date.now(), collector,
    alertsCapped: alerts.state === "ok" && alerts.data.length >= ALERT_LIMIT,
    scope,
    overview: toSource(overview, parseOverview),
    alerts: toSource(alerts, parseAlerts),
    system: toSource(system, parseSystem),
    summary: summaryData,
    events: toSource(events, parseEvents),
  };
  const ids = snapshot.alerts.data?.map((a) => a.id) ?? [];
  snapshot.navigation = {
    system: await references("assets", snapshot.system.data?.devices.map((row) => row.id) ?? []),
    overview: await references("assets", snapshot.overview.data?.assets.map((row) => row.id) ?? []),
    alerts: await references("monitoring", ids),
    alertAssets: await references("assets", snapshot.alerts.data?.map((row) => row.assetId) ?? []),
    incidents: await references("incidents", ids),
    events: await references("siem", snapshot.events.data?.events.map((e) => e.srcIp) ?? []),
  };
  return snapshot;
}

/** Collector status for the settings block. Rows that do not fit the panel's contract never reach it. */
export async function loadCollectorPanel(): Promise<Source<CollectorData>> {
  return toSource(await load<unknown>("/collector"), parseCollector);
}

/** Audit trail of one alert. Loaded only for a selected alert; the identifier is checked before any request. */
export async function loadAudit(id: string): Promise<AuditState> {
  if (!isUuid(id)) return { id, state: "missing", events: [] };
  if (!(await hasSessionCookie())) return { id, state: "unauthorized", events: [] };
  const response = await inventoryRequest(`/monitoring/alerts/${id.toLowerCase()}/events`);
  const state = auditStateOf(response ? response.status : null);
  if (state !== "ok" || !response) return { id, state, events: [] };
  try {
    // Backend contract here (`occurred_at`); the browser reads this application's route with `parseAuditBody`.
    const events = parseAudit(await response.json());
    return events ? { id, state: "ok", events } : { id, state: "error", events: [] };
  } catch {
    return { id, state: "error", events: [] };
  }
}
