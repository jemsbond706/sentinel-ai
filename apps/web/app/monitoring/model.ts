// Pure, dependency-free model of the Monitoring centre. Imported by server components, client components and
// node tests. Nothing here invents a value: a figure that the backend did not confirm is `null`, never zero.

export const SEVERITIES = ["critical", "high", "medium", "low", "information"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const REFRESH_SECONDS = [0, 30, 60, 300] as const;
export type RefreshSeconds = (typeof REFRESH_SECONDS)[number];
export const REFRESH_STORAGE_KEY = "nazar.monitoring.refreshSeconds";

/** Limits of the backend contracts this page reads (apps/api/sentinel_api/{monitoring,siem,live_maps}.py). */
export const ALERT_LIMIT = 100;
export const EVENT_LIMIT = 50;
export const DEVICE_LIST_LIMIT = 120;
export const DEVICE_COUNT_LIMIT = 5000;
export const IMPORTANT_ROWS = 8;
/** Signal rows on one page: as many as a screen of this height shows without pushing the rest of the page away. */
export const feedRows = (height: number, full = false): number =>
  full ? Math.max(6, Math.floor((height - 210) / 53)) : height < 720 ? 6 : height < 1000 ? IMPORTANT_ROWS : height < 1300 ? 12 : 16;
/** One page of a list. A page that no longer exists (the list became shorter) falls back to the last one. */
export function pageOf<T>(list: readonly T[], page: number, size: number): { rows: T[]; page: number; pages: number } {
  const pages = Math.max(1, Math.ceil(list.length / size)), at = Math.min(Math.max(0, page), pages - 1);
  return { rows: list.slice(at * size, (at + 1) * size), page: at, pages };
}
export const CHART_COLUMNS = 25;

const HOUR = 3_600_000;

// ---------------------------------------------------------------------------------------------------------
// Small validators

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const count = (value: unknown): number | null =>
  typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : null;
const text = (value: unknown, max = 200): string | null =>
  typeof value === "string" && value.trim() ? value.trim().slice(0, max) : null;
const port = (value: unknown): number | null => {
  const n = count(value);
  return n !== null && n <= 65535 ? n : null;
};
const isSeverity = (value: unknown): value is Severity => SEVERITIES.some((s) => s === value);

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Strict UUID shape (8-4-4-4-12 hex). Anything else never reaches the API. */
export function isUuid(value: unknown): value is string {
  return typeof value === "string" && UUID.test(value);
}

/** Only the allowed polling intervals survive; anything else means "manual". */
export function parseRefreshSeconds(value: unknown): RefreshSeconds {
  const raw = typeof value === "number" ? String(value) : typeof value === "string" ? value : "";
  return REFRESH_SECONDS.find((seconds) => String(seconds) === raw) ?? 0;
}

/** `{name}` placeholders. Unknown names become an empty string. */
export function fill(template: string, values: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (_, key: string) => String(values[key] ?? ""));
}

// ---------------------------------------------------------------------------------------------------------
// Time: everything is compared and shown in UTC

/** Milliseconds since the epoch. A timestamp without a zone is read as UTC; garbage is null. */
export function toUtcMs(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const raw = value.trim();
  const fields = /^(\d{4}-\d\d-\d\d)[T ]([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(\.\d{1,6})?(Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d)?$/i.exec(raw);
  if (!fields || fields[1].startsWith("0000")) return null;
  const day = new Date(fields[1] + "T00:00:00Z");
  if (!Number.isFinite(day.valueOf()) || !day.toISOString().startsWith(fields[1])) return null;
  const ms = Date.parse(raw.replace(" ", "T") + (fields[6] ? "" : "Z"));
  return Number.isFinite(ms) ? ms : null;
}

/** Locale-independent, so the server and the browser always print the same text. */
export function formatUtc(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return "—";
  return new Date(ms).toISOString().slice(0, 19).replace("T", " ") + " UTC";
}
export const formatUtcText = (value: unknown): string => formatUtc(toUtcMs(value));

// ---------------------------------------------------------------------------------------------------------
// Sources

export type SourceState = "ok" | "unauthorized" | "forbidden" | "error" | "offline";
const SOURCE_STATES: readonly SourceState[] = ["ok", "unauthorized", "forbidden", "error", "offline"];
/** `data` is the last good answer; `stale` says the latest attempt failed and `data` is older than `state`. */
export type Source<T> = { state: SourceState; data: T | null; okAt: number | null; stale: boolean };

export const SOURCE_KEYS = ["overview", "alerts", "system", "summary", "events"] as const;
export type SourceKey = (typeof SOURCE_KEYS)[number];

export type DeviceState = "up" | "down" | "stale" | "unknown";
const DEVICE_STATES: readonly DeviceState[] = ["up", "down", "stale", "unknown"];
export type SystemDevice = {
  id: string; name: string; ip: string | null; state: DeviceState; latencyMs: number | null;
  observedAt: string | null; simulated: boolean | null; vendor: string | null;
};
export type SystemTotals = {
  devices: number; up: number; down: number; stale: number; unknown: number; channelsAlive: number; channels: number;
};
export type SystemData = { totals: SystemTotals; observedAt: string | null; devices: SystemDevice[]; truncated: boolean };

export type SeverityCounts = { total: number; severe: number; byLevel: Record<Severity, number> };
export type TimelineRow = { at: number; attacks: number; severe: number; problems: number };
export type SummaryData = { conflictingRisk?: boolean; counts: SeverityCounts | null; timeline: TimelineRow[] | null };

export type SignalEvent = {
  id: string; occurredAt: string | null; severity: Severity | null; name: string | null; category: string | null;
  vendor: string | null; device: string | null; source: string | null; srcIp: string | null; dstIp: string | null;
  srcPort: number | null; dstPort: number | null; action: string | null; repeats: number | null;
};
export type EventsData = { events: SignalEvent[]; more: boolean };

export type AlertItem = {
  id: string; assetId: string | null; deviceName: string | null;
  openedAt: string | null; acknowledgedAt: string | null; resolvedAt: string | null;
};

export type OverviewAsset = { observedAt: string | null; id: string; name: string; address: string | null; reachable: boolean | null; latencyMs: number | null };
export type OverviewData = {
  role: "admin" | "viewer"; synthetic: boolean;
  schedule: { enabled: boolean; intervalSeconds: number; lastRun: string | null; nextRun: string | null } | null;
  assets: OverviewAsset[];
};

export type CollectorProtocol = "icmp" | "snmpv3";
export type CollectorData = {
  enabled: boolean; role: "admin" | "viewer";
  /** False when a target or a device row of the answer could not be read and was left out. */
  complete: boolean;
  targets: { address: string; protocol: CollectorProtocol }[];
  devices: { name: string; address: string; protocol: CollectorProtocol | null; observed_at: string | null;
    reachable: boolean | null; error: "unreachable" | "timeout" | null }[];
};

const SCOPE = /^[0-9a-f]{16}$/;
/** The opaque mark of the session a snapshot was loaded with. Anything else is "unknown" (null). */
export const parseScope = (value: unknown): string | null => (typeof value === "string" && SCOPE.test(value) ? value : null);

export type Snapshot = {
  at: number;
  receivedAt?: number;
  navigation?: Partial<Record<"system" | "overview" | "events" | "alerts" | "incidents" | "alertAssets", Record<string, string>>>;
  alertsCapped?: boolean;
  collector?: Source<CollectorData>;
  /** Changes whenever the session (and so, possibly, the organization) changes. Null: not known for this round. */
  scope: string | null;
  overview: Source<OverviewData>; alerts: Source<AlertItem[]>; system: Source<SystemData>;
  summary: Source<SummaryData>; events: Source<EventsData>;
};

export function source<T>(state: SourceState, data: T | null, at: number): Source<T> {
  return state === "ok" && data !== null
    ? { state: "ok", data, okAt: at, stale: false }
    : { state: state === "ok" ? "error" : state, data: null, okAt: null, stale: false };
}

/** `/live/system`: every total must be a real count, otherwise the whole source is unusable. */
export function parseSystem(raw: unknown): SystemData | null {
  if (!isRecord(raw) || !isRecord(raw.totals)) return null;
  const t = raw.totals;
  const devices = count(t.devices), up = count(t.up), down = count(t.down), stale = count(t.stale), unknown = count(t.unknown);
  const channelsAlive = count(t.channels_alive), channels = count(t.channels);
  if (devices === null || devices > DEVICE_COUNT_LIMIT || up === null || down === null || stale === null || unknown === null
    || channelsAlive === null || channels === null || channelsAlive > channels
    || up + down + stale + unknown !== devices) return null;
  // The list must be a list of devices. A row that is not a device makes the whole answer unusable: dropping
  // it would show a shorter list as if it were the real one.
  if (!Array.isArray(raw.devices)) return null;
  const list: SystemDevice[] = [];
  const remaining = { up, down, stale, unknown };
  const identities = new Set<string>();
  for (const row of raw.devices) {
    if (!isRecord(row)) return null;
    const id = text(row.id, 64), name = text(row.name);
    if (!id || !name) return null;
    const state = DEVICE_STATES.find((s) => s === row.state) ?? "unknown";
    if (--remaining[state] < 0 || identities.has(id)) return null;
    identities.add(id);
    list.push({
      id, name, ip: text(row.ip, 64),
      state,
      latencyMs: typeof row.latency_ms === "number" && Number.isFinite(row.latency_ms) && row.latency_ms >= 0 ? row.latency_ms : null,
      observedAt: text(row.observed_at, 64), simulated: typeof row.simulated === "boolean" ? row.simulated : null, vendor: text(row.vendor, 64),
    });
    if (list.length === DEVICE_LIST_LIMIT) break;
  }
  return {
    totals: { devices, up, down, stale, unknown, channelsAlive, channels },
    observedAt: text(raw.observed_at, 64),
    devices: list,
    // The list is a drawing sample. The total always comes from `totals`, never from the list length.
    truncated: raw.truncated === true || devices > list.length,
  };
}

/** `counts.attack` of `/siem/summary`. A valid breakdown without a level means 0 for that level; a missing or
 * malformed breakdown is null ("no data"). A key that is not one of the five levels makes the whole breakdown
 * unusable: such a count can be neither shown by level nor silently added to the total. `repeats` is not part
 * of it and is never added. */
export function severityCounts(raw: unknown): SeverityCounts | null {
  if (!isRecord(raw)) return null;
  const byLevel: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, information: 0 };
  for (const [key, value] of Object.entries(raw)) {
    const n = count(value);
    if (n === null || !isSeverity(key)) return null;
    byLevel[key] = n;
  }
  const total = SEVERITIES.reduce((sum, level) => sum + byLevel[level], 0);
  return { total, severe: byLevel.critical + byLevel.high, byLevel };
}

/** The hourly rows of `/siem/summary`. Every row must carry a readable hour and three real counts: a row that
 * does not would otherwise be drawn as a quiet hour, and an absent count is unknown, not zero. One such row
 * makes the whole timeline "no data" (null). An empty list is a valid, quiet timeline. */
function parseTimeline(raw: unknown): TimelineRow[] | null {
  if (!Array.isArray(raw)) return null;
  const timeline: TimelineRow[] = [];
  for (const row of raw) {
    if (!isRecord(row)) return null;
    const at = toUtcMs(row.hour);
    const attacks = count(row.attacks), severe = count(row.severe), problems = count(row.problems);
    if (at === null || attacks === null || severe === null || problems === null || severe > attacks) return null;
    timeline.push({ at, attacks, severe, problems });
  }
  return timeline;
}

/** `/siem/summary`. An answer with neither a usable severity breakdown nor a timeline is not an answer at all
 * (null, so the source is an error). One usable half is kept; the other stays "no data" and the page says the
 * source is incomplete (see `centerStatus`). */
export function parseSummary(raw: unknown): SummaryData | null {
  if (!isRecord(raw) || (raw.hours !== undefined && raw.hours !== 24)) return null;
  const counts = isRecord(raw.counts) ? severityCounts(raw.counts.attack) : null;
  const timeline = parseTimeline(raw.timeline);
  // Totals and hourly rows cover the same query window. Do not certify a quiet period if they disagree.
  if (counts && timeline && (timeline.reduce((n, row) => n + row.attacks, 0) !== counts.total
    || timeline.reduce((n, row) => n + row.severe, 0) !== counts.severe)) {
    // Neither source of totals wins. Preserve risk without inventing an hourly distribution.
    return { counts: null, timeline: null, conflictingRisk: counts.severe > 0 || timeline.some((row) => row.severe > 0) };
  }
  if (counts === null && timeline === null) return null;
  return { counts, timeline };
}

/** `/siem/events`. The raw log line (`message`) is deliberately not carried to the page. A row that is not an
 * event (no object, no identifier) makes the answer unusable: it is an error of the source, never a shorter
 * list. A row of another family is outside what this page asked for (`family=attack`) and is left out. */
export function parseEvents(raw: unknown): EventsData | null {
  if (!isRecord(raw) || !Array.isArray(raw.events)) return null;
  const events: SignalEvent[] = [];
  for (const row of raw.events) {
    if (!isRecord(row)) return null;
    const id = typeof row.id === "number" && Number.isFinite(row.id) ? String(row.id) : text(row.id, 64);
    if (!id) return null;
    if (row.family !== undefined && row.family !== "attack") continue;
    events.push({
      id, occurredAt: text(row.occurred_at, 64), severity: isSeverity(row.severity) ? row.severity : null,
      name: text(row.name), category: text(row.category, 64), vendor: text(row.vendor, 64), device: text(row.device),
      source: text(row.source), srcIp: text(row.src_ip, 64), dstIp: text(row.dst_ip, 64),
      srcPort: port(row.src_port), dstPort: port(row.dst_port), action: text(row.action, 64), repeats: count(row.repeats),
    });
  }
  return { events, more: raw.next !== null && raw.next !== undefined };
}

/** `/monitoring/alerts`. An empty list is a real "no alerts". A list with a row that is not an alert is not:
 * counting the rest would turn an unknown number of alerts into a confirmed one, so the source is an error. */
export function parseAlerts(raw: unknown): AlertItem[] | null {
  if (!Array.isArray(raw)) return null;
  const alerts: AlertItem[] = [];
  const seen = new Set<string>();
  for (const row of raw) {
    if (!isRecord(row) || !isUuid(row.id)) return null;
    if (toUtcMs(row.opened_at) === null || (row.acknowledged_at !== null && toUtcMs(row.acknowledged_at) === null)
      || (row.resolved_at !== null && toUtcMs(row.resolved_at) === null)) return null;
    if (seen.has(row.id.toLowerCase())) continue;
    seen.add(row.id.toLowerCase());
    alerts.push({
      id: row.id.toLowerCase(), assetId: isUuid(row.asset_id) ? row.asset_id.toLowerCase() : null,
      deviceName: text(row.device_name), openedAt: text(row.opened_at, 64),
      acknowledgedAt: text(row.acknowledged_at, 64), resolvedAt: text(row.resolved_at, 64),
    });
  }
  return alerts;
}

/** `/monitoring`. The role is display-only (the API decides every write); anything unexpected means viewer. */
export function parseOverview(raw: unknown): OverviewData | null {
  if (!isRecord(raw) || !Array.isArray(raw.assets)) return null;
  const s = raw.schedule;
  const interval = isRecord(s) ? count(s.interval_seconds) : null;
  if (s !== null && (!isRecord(s) || typeof s.enabled !== "boolean" || interval === null || interval < 5 || interval > 3600)) return null;
  const assets: OverviewAsset[] = [];
  for (const row of raw.assets) {
    if (!isRecord(row)) return null;
    const id = text(row.id, 64), name = text(row.name);
    if (!id || !name) return null;
    assets.push({
      id, name, address: text(row.address, 64), observedAt: text(row.observed_at, 64),
      reachable: typeof row.reachable === "boolean" ? row.reachable : null,
      latencyMs: typeof row.latency_ms === "number" && Number.isFinite(row.latency_ms) && row.latency_ms >= 0 ? row.latency_ms : null,
    });
  }
  return {
    role: raw.role === "admin" ? "admin" : "viewer",
    synthetic: raw.synthetic !== false,
    schedule: isRecord(s) && interval !== null
      ? { enabled: s.enabled === true, intervalSeconds: interval, lastRun: text(s.last_run, 64), nextRun: text(s.next_run, 64) }
      : null,
    assets,
  };
}

export const AUDIT_KINDS = ["opened", "acknowledged", "recovered", "retired"] as const;
export type AuditKind = (typeof AUDIT_KINDS)[number];
export type AuditEvent = { kind: AuditKind | null; occurredAt: string | null };
export type AuditState = {
  id: string; state: "loading" | "ok" | "missing" | "forbidden" | "unauthorized" | "error" | "offline"; events: AuditEvent[];
};

/** `/monitoring/alerts/{id}/events`. The actor identifier is not carried to the page. A row that is not an
 * object makes the trail unusable (an error), so a broken answer is never shown as a shorter or empty trail. */
export function parseAudit(raw: unknown): AuditEvent[] | null {
  if (!Array.isArray(raw)) return null;
  const events: AuditEvent[] = [];
  for (const row of raw) {
    if (!isRecord(row)) return null;
    events.push({ kind: AUDIT_KINDS.find((kind) => kind === row.kind) ?? null, occurredAt: text(row.occurred_at, 64) });
  }
  return events;
}

/** Body of this application's own audit route: `{ scope, events: [{ kind, occurredAt }] }`. This is the contract
 * between the route and the browser (camelCase), not the backend's (`occurred_at`), so it has its own validator. */
export function parseAuditBody(raw: unknown): AuditEvent[] | null {
  if (!isRecord(raw) || !Array.isArray(raw.events)) return null;
  const events: AuditEvent[] = [];
  for (const row of raw.events) {
    if (!isRecord(row)) return null;
    events.push({ kind: AUDIT_KINDS.find((kind) => kind === row.kind) ?? null, occurredAt: text(row.occurredAt, 64) });
  }
  return events;
}

/** The session mark this application's own routes put next to their data (null when absent or malformed). */
export const bodyScope = (raw: unknown): string | null => (isRecord(raw) ? parseScope(raw.scope) : null);

/** `/collector`. Both lists must be lists. A row that does not fit the panel's contract is not shown, and then
 * the answer is marked incomplete (`complete: false`): saving the form replaces the whole configuration, so a
 * form built from a partial answer would silently delete the targets it could not read. An incomplete answer
 * is therefore read-only (see `collectorEditable`). */
export function parseCollector(raw: unknown): CollectorData | null {
  if (!isRecord(raw) || !Array.isArray(raw.devices) || !Array.isArray(raw.targets)) return null;
  const protocol = (value: unknown): CollectorProtocol | null => (value === "icmp" || value === "snmpv3" ? value : null);
  let complete = typeof raw.enabled === "boolean";
  const targets: CollectorData["targets"] = [];
  for (const row of raw.targets) {
    const address = isRecord(row) ? text(row.address, 64) : null;
    const kind = isRecord(row) ? protocol(row.protocol) : null;
    if (address && isRecord(row) && row.address === address && kind) targets.push({ address, protocol: kind });
    else complete = false;
  }
  const devices: CollectorData["devices"] = [];
  for (const row of raw.devices) {
    const name = isRecord(row) ? text(row.name) : null;
    const address = isRecord(row) ? text(row.address, 64) : null;
    if (!isRecord(row) || !name || !address) { complete = false; continue; }
    devices.push({
      name, address, protocol: protocol(row.protocol), observed_at: text(row.observed_at, 64),
      reachable: typeof row.reachable === "boolean" ? row.reachable : null,
      error: row.error === "unreachable" || row.error === "timeout" ? row.error : null,
    });
  }
  // Inventory removal leaves valid policy rows behind. Only known simulator fixtures
  // (sentinel_api/collector.py DEVICES) can be retired; unknown rows remain read-only.
  const addresses = new Set(devices.map((device) => device.address));
  if (addresses.size !== devices.length || targets.some(({ address }) => !addresses.has(address) && !/^192\.0\.2\.[1-6]$/.test(address))
      || new Set(targets.map((target) => target.address)).size !== targets.length) complete = false;
  return { enabled: raw.enabled === true, role: raw.role === "admin" ? "admin" : "viewer", targets, devices, complete };
}

export function retiredTargets(data: Pick<CollectorData, "devices" | "targets">) {
  const active = new Set(data.devices.map((device) => device.address));
  return data.targets.filter((target) => !active.has(target.address));
}

/** The collector form is offered only when BOTH `/monitoring` and `/collector` confirm the administrator role
 * for this session and the collector answer was read completely. Display only: the API decides every write. */
export function collectorEditable(overview: Source<OverviewData>, collector: Source<CollectorData>): boolean {
  return overview.state === "ok" && overview.data?.role === "admin"
    && collector.state === "ok" && collector.data?.role === "admin" && collector.data.complete;
}

/** Maps the HTTP status of an audit request to a state the panel can explain. */
export function auditStateOf(status: number | null): AuditState["state"] {
  if (status === null) return "offline";
  if (status === 200) return "ok";
  if (status === 401) return "unauthorized";
  if (status === 403) return "forbidden";
  if (status === 404) return "missing";
  return status === 503 || status === 504 ? "offline" : "error";
}

// ---------------------------------------------------------------------------------------------------------
// Snapshots over time

// Check the normalized browser contract too. Reuse the backend validators after translating field names.
// The result must match the canonical value exactly, so malformed optional values cannot become defaults.
function matches(value: unknown, canonical: unknown): boolean {
  if (value === canonical) return true;
  if (Array.isArray(canonical)) return Array.isArray(value) && value.length === canonical.length
    && canonical.every((v, i) => matches(value[i], v));
  return isRecord(value) && isRecord(canonical) && Object.keys(value).length === Object.keys(canonical).length
    && Object.entries(canonical).every(([k, v]) => matches(value[k], v));
}

function fields(row: unknown): Record<string, unknown> {
  if (!isRecord(row)) return {};
  return Object.fromEntries(Object.entries(row).map(([k, v]) => [k.replace(/[A-Z]/g, (letter) => "_" + letter.toLowerCase()), v]));
}

function validData(key: SourceKey | "collector", data: unknown): boolean {
  if (key === "alerts") return Array.isArray(data) && matches(data, parseAlerts(data.map(fields)));
  if (!isRecord(data)) return false;
  switch (key) {
    case "overview":
      return Array.isArray(data.assets) && matches(data, parseOverview({
        ...data, assets: data.assets.map(fields), schedule: data.schedule === null ? null : fields(data.schedule),
      }));
    case "system":
      return Array.isArray(data.devices) && matches(data, parseSystem({
        ...fields(data), totals: fields(data.totals), devices: data.devices.map(fields),
      }));
    case "events":
      return Array.isArray(data.events) && matches(data, parseEvents({ events: data.events.map(fields), next: data.more ? 1 : null }));
    case "summary": {
      if (data.timeline === null && data.counts === null) return typeof data.conflictingRisk === "boolean";
      const timeline = Array.isArray(data.timeline) ? data.timeline.map((row) => {
        if (!isRecord(row) || typeof row.at !== "number" || !Number.isFinite(new Date(row.at).valueOf())) return null;
        return { ...row, hour: new Date(row.at).toISOString() };
      }) : null;
      return matches(data, parseSummary({ counts: { attack: isRecord(data.counts) ? data.counts.byLevel : null }, timeline }));
    }
    case "collector": {
      const parsed = parseCollector(data);
      return !!parsed && matches(data, { ...parsed, complete: parsed.complete && data.complete === true });
    }
  }
}

// Keep a full chart window inside the Date range, even at the boundary.
const timestamp = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= 8_640_000_000_000_000 - CHART_COLUMNS * HOUR;

/** An invalid envelope cannot identify the session. A damaged payload affects only its own block. */
export function readSnapshot(raw: unknown): Snapshot | null {
  if (!isRecord(raw) || !timestamp(raw.at) || parseScope(raw.scope) === null) return null;
  const result: Record<string, unknown> = { ...raw, receivedAt: timestamp(raw.receivedAt) && raw.receivedAt >= raw.at ? raw.receivedAt : raw.at };
  for (const key of [...SOURCE_KEYS, "collector"] as const) {
    const item = raw[key];
    if (!isRecord(item) || !SOURCE_STATES.some((state) => state === item.state)) {
      result[key] = source("error", null, raw.at);
      continue;
    }
    if (item.state !== "ok") result[key] = source(item.state as SourceState, null, raw.at);
    else if (item.data == null || !validData(key, item.data) || !timestamp(item.okAt)) {
      result[key] = source("error", null, raw.at);
    } else if (key === "summary") {
      result[key] = { ...item, data: visibleSummary(item.data as SummaryData, item.okAt) };
    }
  }
  return result as unknown as Snapshot;
}

export function scheduleVersion(data: OverviewData) {
  return JSON.stringify(data.schedule ? [data.schedule.enabled, data.schedule.intervalSeconds] : null);
}

export function collectorVersion(data: Pick<CollectorData, "enabled" | "targets" | "devices">) {
  return JSON.stringify([data.enabled, data.targets.map((row) => [row.address, row.protocol]).sort(),
    data.devices.map((row) => row.address).sort()]);
}

/** A refresh that could not be delivered at all (network down, timeout, malformed answer). */
export function offlineSnapshot(at: number): Snapshot {
  const none = <T,>(): Source<T> => ({ state: "offline", data: null, okAt: null, stale: false });
  return { at, scope: null, overview: none(), alerts: none(), system: none(), summary: none(), events: none() };
}

/** The API said this session may not read the source (any more): nothing of it may stay on the page. */
export const isDenied = (state: SourceState): boolean => state === "forbidden" || state === "unauthorized";

function mergeSource<T>(previous: Source<T>, next: Source<T>): Source<T> {
  if (next.state === "ok" && next.data !== null) return { state: "ok", data: next.data, okAt: next.okAt, stale: false };
  // Access was refused: the earlier answer is removed, not shown as "outdated".
  if (isDenied(next.state)) return { state: next.state, data: null, okAt: null, stale: false };
  // An outage: keep the last good answer and its time; say honestly that it is old.
  return { state: next.state, data: previous.data, okAt: previous.okAt, stale: previous.data !== null };
}

/** True when `next` was loaded with another session than `previous`. An unknown scope (an undelivered round)
 * changes nothing. */
export const scopeChanged = (previous: Snapshot, next: Snapshot): boolean =>
  next.scope !== null && previous.scope !== next.scope;

/** Merges two rounds of the SAME session. Callers check `scopeChanged` first (see `advanceCenter`). */
export function mergeSnapshot(previous: Snapshot, next: Snapshot): Snapshot {
  const alerts = mergeSource(previous.alerts, next.alerts);
  // These transitions are irreversible for an alert UUID. An older list may
  // arrive after the audit, but it must not resurrect acknowledged or closed rows.
  // Only merge rows still visible in this session, never a missing or denied row.
  if (alerts.state === "ok" && alerts.data && previous.alerts.data && previous.scope === next.scope) {
    const known = new Map(previous.alerts.data.map((row) => [row.id, row]));
    alerts.data = alerts.data.map((row) => {
      const prior = known.get(row.id);
      return prior ? { ...row, acknowledgedAt: prior.acknowledgedAt ?? row.acknowledgedAt,
        resolvedAt: prior.resolvedAt ?? row.resolvedAt } : row;
    });
  }
  return {
    at: next.at,
    receivedAt: next.receivedAt ?? next.at,
    navigation: Object.fromEntries((["system", "overview", "events", "alerts", "incidents", "alertAssets"] as const).map((key) => {
      const state = next[key === "incidents" || key === "alertAssets" ? "alerts" : key].state;
      const links = state === "ok" ? next.navigation : isDenied(state) ? null : previous.navigation;
      return [key, links?.[key] ?? {}];
    })),
    alertsCapped: next.alerts.state === "ok" ? next.alertsCapped : !isDenied(next.alerts.state) && previous.alertsCapped,
    collector: mergeSource(previous.collector ?? source<CollectorData>("offline", null, previous.at),
      next.collector ?? source<CollectorData>("offline", null, next.at)),
    scope: next.scope ?? previous.scope,
    overview: mergeSource(previous.overview, next.overview),
    alerts,
    system: mergeSource(previous.system, next.system),
    summary: mergeSource(previous.summary, next.summary),
    events: mergeSource(previous.events, next.events),
  };
}

export const failedSources = (snapshot: Snapshot): SourceKey[] => SOURCE_KEYS.filter((key) => snapshot[key].state !== "ok");
/** Some source answered 401. That alone does not mean the session ended: the feed route confirms it separately
 * and, if the session is alive, only the refused source loses its data. */
export const needsSignIn = (snapshot: Snapshot): boolean => snapshot.collector?.state === "unauthorized" || SOURCE_KEYS.some((key) => snapshot[key].state === "unauthorized");

/** The three ways a source can have failed, which the page words differently: data kept from an earlier round
 * (`stale`), access refused (`denied`, nothing is kept), and no data at all (`failed`, e.g. the first load). */
export function failureGroups(snapshot: Snapshot): { stale: SourceKey[]; denied: SourceKey[]; failed: SourceKey[] } {
  const bad = failedSources(snapshot);
  return {
    stale: bad.filter((key) => snapshot[key].stale),
    denied: bad.filter((key) => isDenied(snapshot[key].state)),
    failed: bad.filter((key) => !snapshot[key].stale && !isDenied(snapshot[key].state)),
  };
}

/** Nothing of any session: what the page holds between noticing a session change and the first answer of the
 * new session. The scope is the new one, so nothing of the earlier session can be merged into it. */
export function blankCenter(scope: string | null, at: number): CenterState {
  return { snapshot: { ...offlineSnapshot(at), scope }, seen: emptySeen, goodAt: null };
}

// ---------------------------------------------------------------------------------------------------------
// Indicators

export type AlertStats = { loaded: number; open: number; unacknowledged: number; acknowledgedOpen: number; resolved: number; capped: boolean };

/** Counts inside the loaded page of alerts. `capped` means the API returned its maximum, so older ones may exist. */
export function alertStats(alerts: AlertItem[] | null, limit = ALERT_LIMIT): AlertStats | null {
  if (!alerts) return null;
  const open = alerts.filter((alert) => !alert.resolvedAt);
  const unacknowledged = open.filter((alert) => !alert.acknowledgedAt).length;
  return {
    loaded: alerts.length, open: open.length, unacknowledged, acknowledgedOpen: open.length - unacknowledged,
    resolved: alerts.length - open.length, capped: alerts.length >= limit,
  };
}

export type Level = "critical" | "warning" | "normal" | "unknown";
export type Reason = "down" | "severe" | "stale" | "unchecked" | "channels" | "openAlerts";
export type Status = { level: Level; partial: boolean; outdated: boolean; reasons: Reason[] };

/**
 * The headline. Red and yellow rest on the figures at hand. Green is a confirmation and needs all of it: every
 * source answered in the latest round (`outdated` false), every device was checked and answers, and every data
 * channel is alive. Anything short of that without a known problem is "unknown", never green.
 */
export function overallStatus(
  system: SystemData | null, counts: SeverityCounts | null, alerts: AlertStats | null, outdated = false, complete = true,
): Status {
  const reasons: Reason[] = [];
  if (system && system.totals.down > 0) reasons.push("down");
  if (counts && counts.severe > 0) reasons.push("severe");
  if (system && system.totals.stale > 0) reasons.push("stale");
  if (system && system.totals.unknown > 0) reasons.push("unchecked");
  if (system && system.totals.channelsAlive < system.totals.channels) reasons.push("channels");
  if (alerts && alerts.open > 0) reasons.push("openAlerts");
  const partial = !system || !counts || !alerts || !complete;
  // Totals that do not add up (some device is in none of the known states) cannot confirm anything.
  const confirmed = system !== null && counts !== null && alerts !== null && !outdated && complete
    && system.totals.up === system.totals.devices;
  const level: Level = reasons.includes("down") || reasons.includes("severe") ? "critical"
    : reasons.length ? "warning" : confirmed ? "normal" : "unknown";
  return { level, partial, outdated, reasons };
}

export type CenterStatus = { status: Status; missing: SourceKey[]; stale: SourceKey[] };

/**
 * The verdict of the whole page. Green needs ALL five sources: each answered successfully in the latest round,
 * none shows data kept from an earlier round, and the SIEM summary carries both of its halves. A failing signal
 * feed or a failing `/monitoring` therefore never leaves "All clear" on screen. `missing` lists the sources
 * with nothing (or only a part) to show; `stale` lists the sources whose data is kept from an earlier round.
 */
export function centerStatus(snapshot: Snapshot): CenterStatus {
  const summary = snapshot.summary.data;
  const missing = SOURCE_KEYS.filter((key) =>
    snapshot[key].data === null || (key === "summary" && (!summary?.counts || !summary.timeline)));
  const stale = SOURCE_KEYS.filter((key) => snapshot[key].stale);
  const complete = missing.length === 0 && SOURCE_KEYS.every((key) => snapshot[key].state === "ok");
  const status = overallStatus(
    snapshot.system.data, summary?.counts ?? null, alertStats(snapshot.alerts.data), stale.length > 0, complete,
  );
  // A scheduled sample can arrive before the live inventory catches up.
  if (scheduledDown(snapshot) > 0 && !status.reasons.includes("down")) {
    status.reasons.push("down");
    status.level = "critical";
  }
  // A fresh critical event can arrive before the summary catches up.
  if ((summary?.conflictingRisk || summary?.timeline?.some((row) => row.severe > 0) || snapshot.events.data?.events.some((event) => event.severity === "critical" || event.severity === "high"))
      && !status.reasons.includes("severe")) {
    status.reasons.push("severe");
    status.level = "critical";
  }
  return { status, missing, stale };
}

// ---------------------------------------------------------------------------------------------------------
// Signals

export type SignalStatus = "open" | "acknowledged" | "resolved";
export type Signal = {
  /** `source:id`, so the same identifier from two sources never collides. */
  key: string; source: "siem" | "alert"; id: string; at: number | null;
  title: string | null; device: string | null;
  /** Monitoring alerts carry no level and none is made up for them. */
  severity: Severity | null; status: SignalStatus | null;
  event: SignalEvent | null; alert: AlertItem | null;
};

export const signalKey = (source: Signal["source"], id: string) => `${source}:${id}`;
export const alertStatus = (alert: AlertItem): SignalStatus =>
  alert.resolvedAt ? "resolved" : alert.acknowledgedAt ? "acknowledged" : "open";

/** What the open panel of an alert was last confirmed with: its state in the loaded list, or "absent" when the
 * list answered without it. A changed mark means the audit trail on screen may be behind and is loaded again. */
export function alertMark(alerts: AlertItem[], id: string): string {
  const alert = alerts.find((item) => item.id === id);
  return alert ? `${alert.acknowledgedAt ?? ""}|${alert.resolvedAt ?? ""}` : "absent";
}

/** One stream from SIEM attack-family events and monitoring alerts; a repeated row is kept once. */
export function buildSignals(events: SignalEvent[] | null, alerts: AlertItem[] | null): Signal[] {
  const byKey = new Map<string, Signal>();
  for (const event of events ?? []) {
    const key = signalKey("siem", event.id);
    if (byKey.has(key)) continue;
    byKey.set(key, {
      key, source: "siem", id: event.id, at: toUtcMs(event.occurredAt), title: event.name ?? event.category,
      device: event.device, severity: event.severity, status: null, event, alert: null,
    });
  }
  for (const alert of alerts ?? []) {
    const key = signalKey("alert", alert.id);
    if (byKey.has(key)) continue;
    byKey.set(key, {
      key, source: "alert", id: alert.id, at: toUtcMs(alert.openedAt), title: null, device: alert.deviceName,
      severity: null, status: alertStatus(alert), event: null, alert,
    });
  }
  return [...byKey.values()];
}

/** Newest first; rows without a readable time last; equal times in a stable key order. */
function newestFirst(a: Signal, b: Signal): number {
  if (a.at !== b.at) {
    if (a.at === null) return 1;
    if (b.at === null) return -1;
    return b.at - a.at;
  }
  // PostgreSQL timestamps retain up to six fractional digits. Date retains only three.
  const micros = (signal: Signal) => {
    const raw = signal.event?.occurredAt ?? signal.alert?.openedAt;
    const fraction = raw?.match(/\.(\d{1,6})/)?.[1] ?? "";
    return Number(fraction.padEnd(6, "0").slice(3));
  };
  const delta = a.at === null ? 0 : micros(b) - micros(a);
  return delta || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
}

function importance(signal: Signal): number | null {
  if (signal.source === "siem") return signal.severity === "critical" ? 0 : signal.severity === "high" ? 1 : null;
  // Only an alert that is still open and that nobody has acknowledged. Closed alerts are never an active problem.
  return signal.status === "open" ? 2 : null;
}

/** Critical, then high, then open unacknowledged monitoring alerts; newest first inside each group. */
export function importantSignals(signals: Signal[]): Signal[] {
  return signals.filter((signal) => importance(signal) !== null)
    .sort((a, b) => (importance(a) as number) - (importance(b) as number) || newestFirst(a, b));
}

export function latestSignals(signals: Signal[]): Signal[] {
  return [...signals].sort(newestFirst);
}

export const SIGNAL_FILTERS = ["all", "security", "device", "high"] as const;
export type SignalFilter = (typeof SIGNAL_FILTERS)[number];

/** Local filter and search over the rows already loaded; it never changes the indicators. */
export function filterSignals(signals: Signal[], filter: SignalFilter, query: string): Signal[] {
  const needle = query.trim().toLowerCase();
  return signals.filter((signal) => {
    if (filter === "security" && signal.source !== "siem") return false;
    if (filter === "device" && signal.source !== "alert") return false;
    if (filter === "high" && signal.severity !== "critical" && signal.severity !== "high") return false;
    if (!needle) return true;
    return [signal.title, signal.device].some((value) => value !== null && value.toLowerCase().includes(needle));
  });
}

// ---------------------------------------------------------------------------------------------------------
// "N new signals"

/** Keys already seen per source (null until that source answers for the first time) and the unseen new ones. */
export type Seen = { siem: string[] | null; alert: string[] | null; fresh: string[] };
export const emptySeen: Seen = { siem: null, alert: null, fresh: [] };

// Every key seen while the page is open is remembered: forgetting old ones would announce a returning signal as
// new a second time. The list lives in memory only and starts again when the page or the session changes.
function seenSource(known: string[] | null, keys: string[] | null): { known: string[] | null; added: string[] } {
  if (keys === null) return { known, added: [] };
  if (known === null) return { known: [...new Set(keys)], added: [] };
  const set = new Set(known);
  const added: string[] = [];
  for (const key of keys) if (!set.has(key)) { set.add(key); added.push(key); }
  return { known: added.length ? [...known, ...added] : known, added };
}

/** Pass the keys of a source only when that source answered successfully in this round (null otherwise). The
 * first successful answer of each source is its baseline; a key is announced as new at most once. */
export function trackNew(seen: Seen, siemKeys: string[] | null, alertKeys: string[] | null): Seen {
  const siem = seenSource(seen.siem, siemKeys);
  const alert = seenSource(seen.alert, alertKeys);
  const added = [...siem.added, ...alert.added];
  return { siem: siem.known, alert: alert.known, fresh: added.length ? [...seen.fresh, ...added] : seen.fresh };
}
export const markSeen = (seen: Seen): Seen => (seen.fresh.length ? { ...seen, fresh: [] } : seen);

const okKeys = <T,>(item: Source<T>, keys: (data: T) => string[]): string[] | null =>
  item.state === "ok" && item.data !== null ? keys(item.data) : null;

export type CenterState = { snapshot: Snapshot; seen: Seen; goodAt: number | null };

export function startCenter(snapshot: Snapshot): CenterState {
  return fold({ snapshot: offlineSnapshot(snapshot.at), seen: emptySeen, goodAt: null }, snapshot);
}

/** Folds one refresh result (fresh from the server, not yet merged) into the page state. A result that belongs
 * to another session starts from nothing: no data, no "seen" keys and no time of the earlier session survive. */
export function advanceCenter(state: CenterState, next: Snapshot): CenterState {
  return scopeChanged(state.snapshot, next) ? startCenter(next) : fold(state, next);
}

function fold(state: CenterState, next: Snapshot): CenterState {
  const seen = trackNew(
    state.seen,
    okKeys(next.events, (data) => data.events.map((event) => signalKey("siem", event.id))),
    okKeys(next.alerts, (data) => data.map((alert) => signalKey("alert", alert.id))),
  );
  const snapshot = mergeSnapshot(state.snapshot, next);
  // Count only rows that can be revealed. Keep historical IDs to prevent duplicate notifications.
  const visible = new Set([
    ...(snapshot.events.data?.events ?? []).map((row) => signalKey("siem", row.id)),
    ...(snapshot.alerts.data ?? []).map((row) => signalKey("alert", row.id)),
  ]);
  seen.fresh = seen.fresh.filter((key) => visible.has(key));
  const collectorUnavailable = next.collector && (next.collector.state !== "ok" || !next.collector.data?.complete);
  return { snapshot, seen, goodAt: collectorUnavailable || failedSources(next).length || centerStatus(next).missing.length ? state.goodAt : next.at };
}

// ---------------------------------------------------------------------------------------------------------
// Chart

/** The SQL window starts when the query runs. If it crossed an hour, preserve the oldest
 * returned bucket when the response contains no rows in the new hour. */
export function chartEnd(rows: TimelineRow[], started: number, received: number): number {
  const first = Math.floor(started / HOUR);
  const last = Math.floor(received / HOUR);
  if (last === first + 1 && rows.some((row) => Math.floor(row.at / HOUR) === first - 24)
      && !rows.some((row) => Math.floor(row.at / HOUR) >= last)) return started;
  return received;
}

// parseSummary already verified the totals across all rows. A nonempty row outside
// the displayed columns would make the visible sums disagree with those totals.
export function visibleSummary(summary: SummaryData, end: number): SummaryData {
  const last = Math.floor(end / HOUR);
  const outside = summary.timeline?.some((row) => {
    const hour = Math.floor(row.at / HOUR);
    return (hour > last || hour <= last - CHART_COLUMNS) && (row.attacks > 0 || row.problems > 0);
  });
  if (!outside) return summary;
  if (summary.counts) return { counts: summary.counts, timeline: null };
  return { counts: null, timeline: null, conflictingRisk: !!summary.timeline?.some((row) => row.severe > 0) };
}

export type ActivityBucket = { at: string; values: { severe: number; other: number; problems: number } };

/** The rolling 24 hours touch 25 clock hours: the first and the last column are partial hours. Hours with no
 * row are real zeros; rows outside the window are dropped. */
export function activityBuckets(timeline: TimelineRow[], now: number, columns = CHART_COLUMNS): ActivityBucket[] {
  const end = Math.floor(now / HOUR) * HOUR;
  const byHour = new Map<number, ActivityBucket["values"]>();
  for (const row of timeline) {
    const at = Math.floor(row.at / HOUR) * HOUR;
    const values = byHour.get(at) ?? { severe: 0, other: 0, problems: 0 };
    if (row.severe > row.attacks) throw new RangeError("Invalid severe count");
    const severe = row.severe;
    byHour.set(at, { severe: values.severe + severe, other: values.other + (row.attacks - severe), problems: values.problems + row.problems });
  }
  return Array.from({ length: columns }, (_, index) => {
    const at = end - (columns - 1 - index) * HOUR;
    return { at: new Date(at).toISOString(), values: { ...(byHour.get(at) ?? { severe: 0, other: 0, problems: 0 }) } };
  });
}

// ---------------------------------------------------------------------------------------------------------
// Affected device of a signal

/** Synthetic schedule samples use the same freshness bound as live_maps.device_state. */
export function assetState(asset: OverviewAsset, at: number): DeviceState {
  const observed = toUtcMs(asset.observedAt);
  if (observed === null || observed > at || asset.reachable === null) return "unknown";
  if (at - observed > 15 * 60_000) return "stale";
  return asset.reachable ? "up" : "down";
}

export function scheduledDown(snapshot: Snapshot): number {
  const devices = new Map(snapshot.system.data?.devices.map((device) => [device.id, device]));
  return snapshot.overview.data?.assets.filter((asset) => {
    if (assetState(asset, snapshot.receivedAt ?? snapshot.at) !== "down") return false;
    const live = devices.get(asset.id);
    return live?.state !== "down" && (toUtcMs(live?.observedAt) ?? -1) <= toUtcMs(asset.observedAt)!;
  }).length ?? 0;
}

export type AlertOrigin = "simulated" | "liveDevice" | "unknownOrigin" | "mixedOrigins";

export function alertOrigin(snapshot: Snapshot, alert?: AlertItem | null): AlertOrigin {
  const id = alert?.assetId;
  if (!id) return "unknownOrigin";
  const live = snapshot.system.data?.devices.find((device) => device.id === id);
  if (live?.simulated === false) return "liveDevice";
  if (live?.simulated || (snapshot.overview.data?.synthetic && snapshot.overview.data.assets.some((a) => a.id === id))) return "simulated";
  return "unknownOrigin";
}

export function alertOrigins(snapshot: Snapshot, openOnly = false): AlertOrigin | null {
  const origins = new Set(snapshot.alerts.data?.filter((a) => !openOnly || !a.resolvedAt).map((a) => alertOrigin(snapshot, a)));
  return origins.size > 1 ? "mixedOrigins" : origins.values().next().value ?? null;
}

/** A fresh matching audit can confirm a state transition before the next poll. Never
 * roll back an acknowledgement or closure already present in the list. */
export function auditedAlert(alert: AlertItem, audit: AuditState | null): AlertItem {
  if (audit?.state !== "ok" || audit.id !== alert.id) return alert;
  const closed = audit.events.find((e) => (e.kind === "retired" || e.kind === "recovered") && toUtcMs(e.occurredAt) !== null);
  const ack = audit.events.find((e) => e.kind === "acknowledged" && toUtcMs(e.occurredAt) !== null);
  const resolvedAt = alert.resolvedAt ?? closed?.occurredAt ?? null;
  const acknowledgedAt = alert.acknowledgedAt ?? ack?.occurredAt ?? null;
  return resolvedAt === alert.resolvedAt && acknowledgedAt === alert.acknowledgedAt
    ? alert : { ...alert, resolvedAt, acknowledgedAt };
}

export function reconcileAudit(snapshot: Snapshot, audit: AuditState | null): Snapshot {
  if (audit?.state !== "ok" || !snapshot.alerts.data) return snapshot;
  const alert = snapshot.alerts.data.find((row) => row.id === audit.id);
  if (!alert) return snapshot;
  const updated = auditedAlert(alert, audit);
  if (updated === alert) return snapshot;
  const data = snapshot.alerts.data.map((row) => row === alert ? updated : row);
  return { ...snapshot, alerts: { ...snapshot.alerts, data } };
}

export type AffectedDevice = { id: string | null; name: string; address: string | null; state: DeviceState | null; latencyMs: number | null };

/** The device a signal points at, matched by identifier (alerts) or exact name (SIEM). No match, no link. */
export function affectedDevice(signal: Signal, system: SystemData | null, overview: OverviewData | null, at = 0, liveStale = false, overviewStale = false): AffectedDevice | null {
  const name = signal.source === "siem" ? signal.event?.device ?? null : signal.device;
  const assetId = signal.alert?.assetId ?? null;
  if (signal.source === "alert" && !assetId) {
    return name ? { id: null, name, address: null, state: null, latencyMs: null } : null;
  }
  const lower = name?.toLowerCase() ?? null;
  if (!assetId && lower) {
    // A partial live inventory cannot rule out a second device with the same name.
    if (!system || system.truncated || liveStale || overviewStale) {
      return { id: null, name: name!, address: null, state: null, latencyMs: null };
    }
    const matches = [...(system?.devices ?? []), ...(overview?.assets ?? [])].filter((row) => row.name.toLowerCase() === lower);
    if (new Set(matches.map((row) => row.id)).size !== 1) return { id: null, name: name!, address: null, state: null, latencyMs: null };
  }
  const live = system?.devices.find((device) => (assetId ? device.id === assetId : lower !== null && device.name.toLowerCase() === lower));
  const asset = overview?.assets.find((item) => (assetId ? item.id === assetId : lower !== null && item.name.toLowerCase() === lower));
  const liveTime = toUtcMs(live?.observedAt);
  const scheduledTime = toUtcMs(asset?.observedAt);
  if (asset && !overviewStale && scheduledTime !== null && scheduledTime <= at && asset.reachable !== null
      && (!live || liveTime === null || liveTime > at || scheduledTime > liveTime || (liveStale && scheduledTime === liveTime))) {
    return { id: asset.id, name: asset.name, address: asset.address, state: assetState(asset, at), latencyMs: asset.latencyMs };
  }
  if (live) {
    const state = liveStale || (at && liveTime !== null && at - liveTime > 15 * 60_000) ? "stale" : live.state;
    return { id: live.id, name: live.name, address: live.ip, state, latencyMs: live.latencyMs };
  }
  if (asset) return { id: asset.id, name: asset.name, address: asset.address, state: overviewStale ? "stale" : assetState(asset, at), latencyMs: asset.latencyMs };
  if (assetId && name) return { id: assetId, name, address: null, state: null, latencyMs: null };
  return name ? { id: null, name, address: null, state: null, latencyMs: null } : null;
}
