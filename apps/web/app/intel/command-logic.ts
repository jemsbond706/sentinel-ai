/**
 * Pure rules of the AI Agent Command Center pages: what a state looks like, how the lists are filtered and how a
 * filter is written into the address. No React and no imports, so the unit tests read this file as it is.
 */
export type Tone = "good" | "warn" | "bad" | "info" | "";

export const GROUPS = ["blue", "system", "red", "ai", "command", "grc"] as const;
export const HEALTH = ["READY", "DEGRADED", "OFFLINE", "NOT_CONFIGURED", "DISABLED"] as const;
export const IMPLEMENTATION = ["PLANNED", "IMPLEMENTED", "CONTRACT_TESTED", "LIVE_VERIFIED"] as const;
export const TASK_STATES = ["QUEUED", "RUNNING", "WAITING_INPUT", "WAITING_APPROVAL", "RETRYING", "SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELED", "SKIPPED", "BLOCKED"] as const;
export const TRIGGERS = ["manual", "scheduled", "event"] as const;
export const CONNECTOR_STATES = ["NOT_CONFIGURED", "CONNECTED", "DEGRADED", "OFFLINE", "AUTH_FAILED", "UNSUPPORTED"] as const;
export const PRIORITIES = ["P0", "P1", "P2"] as const;
export const VERIFICATION = ["none", "contract_tested", "live_verified"] as const;
export const PLAN_STATES = ["WAITING_APPROVAL", "APPROVED", "REJECTED", "EXPIRED", "DENIED"] as const;
export const MODES = ["observer", "advisor", "supervised"] as const;
export const SEVERITIES = ["critical", "high", "medium", "low", "information"] as const;
export const SECTIONS = ["overall", "confirmed", "hypotheses", "actions", "open", "blind", "approvals", "sources"] as const;
export const PERIODS = [24, 168, 720] as const;
export const AGENT_TABS = ["general", "tasks", "results", "evidence", "connectors", "journal", "performance", "settings", "tests"] as const;
export const RUN_HOURS = [1, 6, 24, 72, 168, 720] as const;

const pick = (map: Record<string, Tone>) => (value: string | null | undefined): Tone => (value && Object.hasOwn(map, value) ? map[value] : "");
/** Green works, amber works badly, red does not work; switched off, not set up and planned stay grey. Colour is never the only sign. */
export const healthTone = pick({ READY: "good", DEGRADED: "warn", OFFLINE: "bad" });
export const implementationTone = pick({ LIVE_VERIFIED: "good", CONTRACT_TESTED: "info", IMPLEMENTED: "info" });
export const taskTone = pick({ SUCCEEDED: "good", FAILED: "bad", TIMED_OUT: "bad", BLOCKED: "bad", RUNNING: "info", QUEUED: "info", WAITING_INPUT: "warn", WAITING_APPROVAL: "warn", RETRYING: "warn" });
export const connectorTone = pick({ CONNECTED: "good", DEGRADED: "warn", OFFLINE: "bad", AUTH_FAILED: "bad" });
export const planTone = pick({ WAITING_APPROVAL: "warn", APPROVED: "good", REJECTED: "bad", DENIED: "bad" });
export const severityTone = pick({ critical: "bad", high: "bad", medium: "warn", low: "info", information: "info" });
export const levelTone = pick({ ok: "good", warn: "warn", bad: "bad", info: "info" });
export const verificationTone = pick({ live_verified: "good", contract_tested: "info" });

/** A task that has not ended yet: it can still be cancelled and its page keeps asking for news. */
export const isActive = (state: string) => ["QUEUED", "RUNNING", "WAITING_INPUT", "WAITING_APPROVAL", "RETRYING"].includes(state);

type Asked = { get(name: string): string | null };
const among = <T extends string>(list: readonly T[], value: string | null): T | "" => (list as readonly string[]).includes(value ?? "") ? (value as T) : "";
const text = (value: string | null, most: number) => (value ?? "").trim().slice(0, most);
const write = (pairs: [string, string][]) => new URLSearchParams(pairs.filter(([, v]) => v)).toString();

export type AgentLike = { id: string; slug: string; name: string; group: string; kind: string; purpose: string; implementation: string; health: string; reason: string; connectors: { key: string; name: string }[] };
export type AgentFilter = { q: string; group: string; health: string; implementation: string; connector: string; view: "cards" | "table"; dense: boolean };
/** The filter an address asks for. Anything that is not a known value is ignored, never passed on. */
export function readAgentFilter(asked: Asked): AgentFilter {
  return { q: text(asked.get("q"), 80), group: among(GROUPS, asked.get("group")), health: among(HEALTH, asked.get("health")), implementation: among(IMPLEMENTATION, asked.get("implementation")),
    connector: /^[\w.:-]{1,60}$/.test(asked.get("connector") ?? "") ? asked.get("connector")! : "", view: asked.get("view") === "table" ? "table" : "cards", dense: asked.get("dense") === "1" };
}
/** The same filter as an address: only what differs from the plain list, always in one order, so a link can be shared. */
export const writeAgentFilter = (f: AgentFilter) => write([["q", f.q.trim()], ["group", f.group], ["health", f.health], ["implementation", f.implementation], ["connector", f.connector], ["view", f.view === "table" ? "table" : ""], ["dense", f.dense ? "1" : ""]]);

const fold = (value: string) => value.toLowerCase().replaceAll("ʻ", "'").replaceAll("‘", "'").replaceAll("’", "'").replaceAll("`", "'");
const words = (q: string) => fold(q).split(/\s+/).filter(Boolean);
const has = (hay: string, terms: string[]) => terms.every((term) => hay.includes(term));
/** Every word of the search must be somewhere in the agent: its number, name, purpose, kind, state reason or a connector. */
export function filterAgents<T extends AgentLike>(rows: T[], f: AgentFilter): T[] {
  const terms = words(f.q);
  return rows.filter((a) => (!f.group || a.group === f.group) && (!f.health || a.health === f.health) && (!f.implementation || a.implementation === f.implementation)
    && (!f.connector || a.connectors.some((c) => c.key === f.connector))
    && has(fold([a.id, a.slug, a.name, a.kind, a.purpose, a.reason, ...a.connectors.flatMap((c) => [c.key, c.name])].join(" \n ")), terms));
}
/** Connectors the listed agents use, by name, each once. */
export function connectorChoices(rows: AgentLike[]): [string, string][] {
  const seen = new Map<string, string>();
  for (const a of rows) for (const c of a.connectors) if (!seen.has(c.key)) seen.set(c.key, c.name);
  return [...seen].sort((a, b) => a[1].localeCompare(b[1]));
}
export function countBy<T>(rows: T[], key: (row: T) => string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const row of rows) out[key(row)] = (out[key(row)] ?? 0) + 1;
  return out;
}

export type ConnectorLike = { key: string; name: string; category: string; priority: string; status: string; reason: string };
export type ConnectorFilter = { q: string; category: string; status: string; priority: string };
export const readConnectorFilter = (asked: Asked): ConnectorFilter => ({ q: text(asked.get("q"), 80), category: /^[\w -]{1,60}$/.test(asked.get("category") ?? "") ? asked.get("category")! : "",
  status: among(CONNECTOR_STATES, asked.get("status")), priority: among(PRIORITIES, asked.get("priority")) });
export const writeConnectorFilter = (f: ConnectorFilter) => write([["q", f.q.trim()], ["category", f.category], ["status", f.status], ["priority", f.priority]]);
export function filterConnectors<T extends ConnectorLike>(rows: T[], f: ConnectorFilter): T[] {
  const terms = words(f.q);
  return rows.filter((c) => (!f.category || c.category === f.category) && (!f.status || c.status === f.status) && (!f.priority || c.priority === f.priority)
    && has(fold([c.key, c.name, c.category, c.reason].join(" \n ")), terms));
}

export type TaskFilter = { agent: string; state: string };
export const readTaskFilter = (asked: Asked): TaskFilter => ({ agent: /^[BSRAGC]\d{2}$/.test(asked.get("agent") ?? "") ? asked.get("agent")! : "", state: among(TASK_STATES, asked.get("state")) });
export const writeTaskFilter = (f: TaskFilter) => write([["agent", f.agent], ["state", f.state]]);

/** 24 hours, 7 days or 30 days; anything else is 24 hours. */
export const periodOf = (value: string | null | undefined): (typeof PERIODS)[number] => PERIODS.find((p) => String(p) === value) ?? 24;
export const tabOf = (value: string | null | undefined): (typeof AGENT_TABS)[number] => AGENT_TABS.find((t) => t === value) ?? "general";

/** A link the API sent is followed only inside Nazar: a path, never another site or a script. */
export const safePath = (href: string | null | undefined): string | null => typeof href === "string" && /^\/(?![/\\])[^\s]*$/.test(href) && !href.includes("://") ? href : null;

/** 0..1 as whole percent; a number outside that range is not a confidence and is shown as unknown. */
export const confidencePercent = (value: number | null | undefined): number | null => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1 ? Math.round(value * 100) : null;

/** Milliseconds for a person: 350 ms, 4.2 s, 3 min 5 s. Unknown stays unknown. */
export function duration(ms: number | null | undefined): string | null {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return null;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const seconds = Math.round(ms / 1000);
  return `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
}
/** Seconds since the newest record, in the largest whole unit: [amount, "minutes" | "hours" | "days"]. */
export function age(seconds: number | null | undefined): [number, "minutes" | "hours" | "days"] | null {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return null;
  if (seconds < 3600) return [Math.floor(seconds / 60), "minutes"];
  if (seconds < 86_400) return [Math.floor(seconds / 3600), "hours"];
  return [Math.floor(seconds / 86_400), "days"];
}
/** A list item of unknown shape (the catalogue describes inputs, tools and tests in its own words) as one line of text. */
export function plain(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (value && typeof value === "object") {
    const o = value as Record<string, unknown>;
    for (const key of ["text", "title", "name", "label", "key", "id"]) if (typeof o[key] === "string" && o[key]) return o[key] as string;
    return JSON.stringify(value);
  }
  return "";
}
/** What the person must type before stop, propose or decide can be sent: trimmed length inside the API's limits. */
export const within = (value: string, least: number, most: number) => { const n = value.trim().length; return n >= least && n <= most; };
