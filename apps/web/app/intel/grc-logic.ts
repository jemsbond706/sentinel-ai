/**
 * Pure rules of the control assessment pages (attached SOCs, compliance, policies, remediation): how a verdict looks,
 * how a share is written next to its counts, which moves a state allows. No React and no imports, so the unit tests
 * read this file as it is. The lists mirror apps/api/sentinel_api/grc_policy.py; the API decides, these only draw.
 */
export type Tone = "good" | "warn" | "bad" | "info" | "";

/** Worst first: the order of the legend, of the counts and of what a heatmap cell shows when it holds several. */
export const VERDICTS = ["FAIL", "ERROR", "UNKNOWN", "STALE", "MANUAL_REVIEW_REQUIRED", "PARTIAL", "NOT_ASSESSED", "PASS", "NOT_APPLICABLE"] as const;
export type Verdict = (typeof VERDICTS)[number];
export const METHODS = ["AUTOMATED", "MANUAL", "HYBRID"] as const;
export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export const DISPOSITIONS = ["NONE", "ACCEPTED_UNTIL", "COMPENSATING_CONTROL", "CLOSED_VERIFIED"] as const;
export const FINDING_KINDS = ["deviation", "evidence"] as const;
export const FINDING_STATES = ["OPEN", "IN_PROGRESS", "READY_FOR_RETEST", "CLOSED_VERIFIED"] as const;
/** What a person may set by hand. CLOSED_VERIFIED is on no list: only a fresh PASS of the same control closes. */
export const FINDING_MOVES: Record<string, readonly string[]> = { OPEN: ["IN_PROGRESS", "READY_FOR_RETEST"], IN_PROGRESS: ["OPEN", "READY_FOR_RETEST"], READY_FOR_RETEST: ["OPEN", "IN_PROGRESS"] };
export const UNIT_KINDS = ["soc", "site", "zone"] as const;
export const UNIT_PARENT: Record<string, string | null> = { soc: null, site: "soc", zone: "site" };
export const UNIT_STATES = ["onboarding", "active", "suspended", "offboarded"] as const;
export const UNIT_MOVES: Record<string, readonly string[]> = { onboarding: ["active", "offboarded"], active: ["suspended", "offboarded"], suspended: ["active", "offboarded"], offboarded: [] };
export const UNIT_MODES = ["local", "remote"] as const;
export const CRITICALITY = ["low", "medium", "high", "critical"] as const;
export const CLASSIFICATION = ["public", "internal", "confidential", "restricted"] as const;
export const LINKS = ["CONNECTED", "STALE", "NOT_CONNECTED", "OFFBOARDED"] as const;
export const GAPS = ["owner_missing", "authorization_missing", "lead_missing", "no_profile_assigned", "exchange_key_missing"] as const;
export const PROFILE_STATES = ["draft", "reviewed", "approved", "active", "suspended", "retired"] as const;
export const PROFILE_MOVES: Record<string, readonly string[]> = { draft: ["reviewed", "retired"], reviewed: ["approved", "draft", "retired"], approved: ["active", "retired"], active: ["suspended", "retired"], suspended: ["active", "retired"], retired: [] };
export const ASSIGNABLE = ["approved", "active"] as const;
export const REQUEST_STATES = ["submitted", "verified", "requested", "approved", "rejected", "withdrawn", "revoked"] as const;
export const RUN_TRIGGERS = ["manual", "scheduled", "import"] as const;
export const REPORT_SECTIONS = ["scope", "verified", "deviations", "treatment", "limits"] as const;
export const DOMAINS = 26;

const pick = (map: Record<string, Tone>) => (value: string | null | undefined): Tone => (value && Object.hasOwn(map, value) ? map[value] : "");
/** Only a fresh PASS is green. What is not known is amber or grey, never green; a broken check is red like a failure. */
export const verdictTone = pick({ PASS: "good", FAIL: "bad", ERROR: "bad", UNKNOWN: "warn", STALE: "warn", MANUAL_REVIEW_REQUIRED: "info", PARTIAL: "warn" });
/** A unit is green only while its verdicts keep arriving. Silent is amber, never reported and offboarded are grey. */
export const linkTone = pick({ CONNECTED: "good", STALE: "warn" });
export const unitStateTone = pick({ active: "good", onboarding: "info", suspended: "warn" });
export const profileStateTone = pick({ active: "good", approved: "info", reviewed: "info", suspended: "warn" });
export const findingStateTone = pick({ OPEN: "bad", IN_PROGRESS: "warn", READY_FOR_RETEST: "info", CLOSED_VERIFIED: "good" });
/** An accepted risk is amber: the control behind it still fails. Nothing but a verified closure is green. */
export const dispositionTone = pick({ ACCEPTED_UNTIL: "warn", COMPENSATING_CONTROL: "warn", CLOSED_VERIFIED: "good" });
export const requestTone = pick({ submitted: "warn", requested: "warn", verified: "good", approved: "good", rejected: "bad", revoked: "bad" });
export const severityTone = pick({ critical: "bad", high: "bad", medium: "warn", low: "info" });
/** True when the standing of a link must be said aloud: the unit fell silent or never reported. */
export const linkIsOld = (link: string | null | undefined) => link === "STALE" || link === "NOT_CONNECTED";

type Counts = Partial<Record<string, number>> | null | undefined;
const count = (counts: Counts, verdict: string) => { const n = counts?.[verdict]; return typeof n === "number" && Number.isFinite(n) && n > 0 ? n : 0; };
/** Every verdict that occurs, worst first, with how many. */
export const verdictCounts = (counts: Counts): [Verdict, number][] => VERDICTS.flatMap((v): [Verdict, number][] => (count(counts, v) ? [[v, count(counts, v)]] : []));
/** What one heatmap cell says: its worst verdict, how many controls carry it and how many there are. Null: nothing assigned there. */
export function heatCell(counts: Counts): { verdict: Verdict; n: number; total: number } | null {
  const found = verdictCounts(counts);
  return found.length ? { verdict: found[0][0], n: found[0][1], total: found.reduce((sum, [, n]) => sum + n, 0) } : null;
}

/** A percentage as the API counted it, or "N/A" when it sent none. Never 0% or 100% in place of "nothing to divide by". */
export const share = (value: number | null | undefined): string => (typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100 ? `${value}%` : "N/A");
/** The counts a percentage stands on, written beside it: "12 / 40". An unknown count is a dash, not a zero. */
export const fraction = (part: number | null | undefined, whole: number | null | undefined): string => `${typeof part === "number" && Number.isFinite(part) ? part : "—"} / ${typeof whole === "number" && Number.isFinite(whole) ? whole : "—"}`;
/** Percentage and counts together, the only way a share is shown: "30% (12 / 40)" or "N/A (0 / 0)". */
export const shareOf = (value: number | null | undefined, part: number | null | undefined, whole: number | null | undefined): string => `${share(value)} (${fraction(part, whole)})`;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, CONTROL = /^[A-Z0-9][A-Z0-9.-]{1,23}$/, CODE = /^[A-Z0-9][A-Z0-9-]{1,31}$/;
const decoded = (value: string) => { try { return decodeURIComponent(value); } catch { return value; } };
/**
 * A control instance is named "assignment/control". The address carries it as two segments or as one with an encoded
 * slash; both are read here, and anything else is no reference at all.
 */
export function splitRef(value: string | readonly string[] | null | undefined): { assignment: string; control: string } | null {
  if (value === null || value === undefined) return null;
  const whole = (typeof value === "string" ? [value] : [...value]).map(decoded).join("/"), cut = whole.indexOf("/");
  if (cut < 0) return null;
  const assignment = whole.slice(0, cut), control = whole.slice(cut + 1);
  return UUID.test(assignment) && CONTROL.test(control) ? { assignment: assignment.toLowerCase(), control } : null;
}
/** The page of one control instance, written the way the API's own links are. */
export const controlPath = (assignment: string, control: string) => `/command/compliance/${encodeURIComponent(assignment)}/${encodeURIComponent(control)}`;

type Asked = { get(name: string): string | null };
const write = (pairs: [string, string][]) => new URLSearchParams(pairs.filter(([, v]) => v)).toString();
export type ControlFilter = { unit: string; domain: string; verdict: string };
/** The filter an address asks for. Anything that is not a known value is ignored, never passed on to the API. */
export function readControlFilter(asked: Asked): ControlFilter {
  const unit = asked.get("unit") ?? "", asked_domain = asked.get("domain") ?? "", domain = /^\d{1,2}$/.test(asked_domain) ? Number(asked_domain) : 0, verdict = asked.get("verdict") ?? "";
  return { unit: CODE.test(unit) ? unit : "", domain: Number.isInteger(domain) && domain >= 1 && domain <= DOMAINS ? String(domain) : "", verdict: (VERDICTS as readonly string[]).includes(verdict) ? verdict : "" };
}
export const writeControlFilter = (f: ControlFilter) => write([["unit", f.unit], ["domain", f.domain], ["verdict", f.verdict]]);
export const findingTabOf = (value: string | null | undefined): "open" | "closed" | "" => (value === "open" || value === "closed" ? value : "");

export type UnitLike = { id: string; parent_id: string | null; kind: string; code: string };
/** The registry as a tree, top down: every SOC, its sites, their zones. A unit whose parent is not visible keeps its own depth. */
export function unitTree<T extends UnitLike>(units: readonly T[]): { unit: T; depth: number }[] {
  const ids = new Set(units.map((u) => u.id)), byCode = (a: T, b: T) => a.code.localeCompare(b.code), out: { unit: T; depth: number }[] = [], seen = new Set<string>();
  const depthOf = (kind: string) => Math.max(UNIT_KINDS.indexOf(kind as (typeof UNIT_KINDS)[number]), 0);
  const walk = (unit: T, depth: number) => {
    if (seen.has(unit.id)) return;
    seen.add(unit.id); out.push({ unit, depth });
    for (const child of units.filter((u) => u.parent_id === unit.id).sort(byCode)) walk(child, depth + 1);
  };
  for (const root of units.filter((u) => !u.parent_id || !ids.has(u.parent_id)).sort((a, b) => depthOf(a.kind) - depthOf(b.kind) || byCode(a, b))) walk(root, depthOf(root.kind));
  for (const rest of units) walk(rest, depthOf(rest.kind));
  return out;
}

/** Which request moves a profile to a state: reviewing and approving are decisions with a note, the rest is management. */
export const profileStep = (to: string): "review" | "approve" | "state" => (to === "reviewed" ? "review" : to === "approved" ? "approve" : "state");
/** The moves offered for a finding. Closing is never among them. */
export const findingMoves = (state: string): readonly string[] => (Object.hasOwn(FINDING_MOVES, state) ? FINDING_MOVES[state] : []).filter((s) => s !== "CLOSED_VERIFIED");
/** An accepted risk is still a failed control: true while a valid exception stands on an open deviation. */
export const acceptedStillFailing = (disposition: string | null | undefined) => disposition === "ACCEPTED_UNTIL" || disposition === "COMPENSATING_CONTROL";

/** A day picked in a form as the moment the API wants: the end of that day here, with its offset. Null: not a day. */
export function endOfDay(day: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return null;
  const at = new Date(`${day}T23:59:59`);
  return Number.isNaN(at.getTime()) ? null : at.toISOString();
}
/** Pasted JSON as an object, or null when it is not one. Nothing is guessed or repaired. */
export function pastedObject(text: string): Record<string, unknown> | null {
  try {
    const found: unknown = JSON.parse(text);
    return found && typeof found === "object" && !Array.isArray(found) ? (found as Record<string, unknown>) : null;
  } catch { return null; }
}
/** The controls of a pasted profile: the list itself, or the `controls` of a profile document. Null: neither. */
export function pastedControls(text: string): unknown[] | null {
  try {
    const found: unknown = JSON.parse(text), list = Array.isArray(found) ? found : found && typeof found === "object" ? (found as Record<string, unknown>).controls : null;
    return Array.isArray(list) && list.length > 0 && list.every((x) => x && typeof x === "object" && !Array.isArray(x)) ? list : null;
  } catch { return null; }
}
/** A stored value of unknown shape (expected, observed, parameters) as "name: value" lines. Empty stays empty. */
export function facts(value: unknown): [string, string][] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  return Object.entries(value as Record<string, unknown>).map(([k, v]): [string, string] => [k, v === null || v === undefined ? "—" : typeof v === "object" ? JSON.stringify(v) : String(v)]);
}
export type RightsLike = { execute: boolean; approve: boolean; configure: boolean; export: boolean; scoped: boolean };
/** A right the role gives is used only by those who answer for the whole organization: the API refuses the rest. */
export const may = (rights: RightsLike | null | undefined, need: "execute" | "approve" | "configure" | "export") => Boolean(rights) && rights![need] === true && rights!.scoped === false;
/** Whether the reader is the person who asked: such a request waits for somebody else. An unknown name is nobody's. */
export const isOwn = (who: string | null | undefined, reader: string | null | undefined) => Boolean(who) && Boolean(reader) && who === reader;
