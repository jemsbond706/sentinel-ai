/**
 * The operator consoles of the Red Team and Blue Team zones: a terminal that answers from Nazar's own data.
 *
 * Pure module (no React, no server): parsing, the command catalogue and the formatters that turn API answers
 * into lines. The server action in ops-console-actions.ts runs the requests; ops-console-view.tsx draws.
 *
 * Nothing here starts a test, a scan or a block. Red Team commands read the approved scope, the radar, findings
 * and knowledge bases; actions that change something stay on their pages, behind their own checks.
 */
import type { Locale } from "./messages";

export type ConsoleZone = "red" | "blue";
export type Tone = "ok" | "warn" | "bad" | "dim" | "accent" | "head";
export type Line = { text: string; tone?: Tone };
export type ConsoleAnswer = { lines: Line[]; navigate?: string; clear?: boolean };

export type CommandName =
  | "help" | "whoami" | "clear"
  | "scope" | "check" | "targets" | "recon" | "findings" | "engagements"
  | "status" | "incidents" | "attackers" | "hunt" | "intel" | "geo"
  | "ttp" | "cve" | "goto";

type ArgKind = "none" | "target" | "query" | "ip" | "technique" | "cve" | "section" | "optionalCount";
type Spec = { zones: ConsoleZone[]; arg: ArgKind };

export const COMMANDS: Record<CommandName, Spec> = {
  help: { zones: ["red", "blue"], arg: "none" },
  whoami: { zones: ["red", "blue"], arg: "none" },
  clear: { zones: ["red", "blue"], arg: "none" },
  scope: { zones: ["red"], arg: "none" },
  check: { zones: ["red"], arg: "target" },
  targets: { zones: ["red"], arg: "optionalCount" },
  recon: { zones: ["red"], arg: "target" },
  findings: { zones: ["red"], arg: "optionalCount" },
  engagements: { zones: ["red"], arg: "none" },
  status: { zones: ["red", "blue"], arg: "none" },
  incidents: { zones: ["blue"], arg: "optionalCount" },
  attackers: { zones: ["blue"], arg: "none" },
  hunt: { zones: ["blue"], arg: "query" },
  intel: { zones: ["blue"], arg: "ip" },
  geo: { zones: ["blue"], arg: "none" },
  ttp: { zones: ["red", "blue"], arg: "technique" },
  cve: { zones: ["red", "blue"], arg: "cve" },
  goto: { zones: ["red", "blue"], arg: "section" },
};

/** One-click actions under the console: the same commands, for people who do not want to type. */
export const ASK: Record<ConsoleZone, ("check" | "recon" | "hunt" | "intel" | "cve")[]> = {
  red: ["check", "recon", "cve"],
  blue: ["hunt", "intel", "cve"],
};
export const QUICK: Record<ConsoleZone, string[]> = {
  red: ["status", "scope", "targets", "findings", "engagements", "help"],
  blue: ["status", "incidents", "attackers", "geo", "help"],
};

/** goto targets: a console never builds a URL from free text. */
export const SECTIONS: Record<ConsoleZone, Record<string, string>> = {
  red: { assessment: "/assessment", controlAudit: "/control-audit", redteamAi: "/redteam-ai", scope: "/scope", pentest: "/pentest", webscan: "/webscan", vulns: "/vulnerabilities", radar: "/red", lab: "/lab", kb: "/kb" },
  blue: { defense: "/defense", siem: "/siem", incidents: "/incidents", hunting: "/hunting", map: "/threat-map", playbooks: "/playbooks", soar: "/automation", malware: "/malware", mitre: "/mitre", intel: "/integrations", kb: "/kb" },
};

export const commandsFor = (zone: ConsoleZone) =>
  (Object.keys(COMMANDS) as CommandName[]).filter((name) => COMMANDS[name].zones.includes(zone));

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^[0-9a-f:]{2,39}$/i;
const HOST = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$/i;
const CIDR = /^[0-9a-f.:]+\/\d{1,3}$/i;
const TECHNIQUE = /^T\d{4}(\.\d{3})?$/i;
const CVE = /^CVE-\d{4}-\d{4,7}$/i;

export const isIp = (value: string) => IPV4.test(value) || (value.includes(":") && IPV6.test(value));

export type Parsed =
  | { ok: true; name: CommandName; arg: string; hours: number; count: number }
  | { ok: false; error: "empty" | "unknown" | "zone" | "missing" | "invalid"; name?: string };

/** One line of input → a known command with a validated argument, or why not. */
export function parseCommand(zone: ConsoleZone, input: string): Parsed {
  const words = input.trim().slice(0, 300).split(/\s+/).filter(Boolean);
  if (!words.length) return { ok: false, error: "empty" };
  const name = words[0].toLowerCase() as CommandName;
  const spec = COMMANDS[name];
  if (!spec || !Object.hasOwn(COMMANDS, name)) return { ok: false, error: "unknown", name: words[0].slice(0, 40) };
  if (!spec.zones.includes(zone)) return { ok: false, error: "zone", name };
  let rest = words.slice(1);
  // "hunt <text> [--hours N]" and "<list> [N]"
  let hours = 24;
  const flag = rest.findIndex((w) => w === "--hours" || w === "-h");
  if (flag >= 0) {
    const value = Number(rest[flag + 1]);
    if (!Number.isInteger(value) || value < 1 || value > 720) return { ok: false, error: "invalid", name };
    hours = value;
    rest = rest.filter((_, i) => i !== flag && i !== flag + 1);
  }
  const arg = rest.join(" ");
  const ok = (value = "", count = 10) => ({ ok: true as const, name, arg: value, hours, count });
  switch (spec.arg) {
    case "none":
      return name === "help" ? ok(arg.toLowerCase().slice(0, 20)) : ok();
    case "optionalCount": {
      if (!arg) return ok();
      const n = Number(arg);
      return Number.isInteger(n) && n >= 1 && n <= 50 ? ok("", n) : { ok: false, error: "invalid", name };
    }
    case "target":
      if (!arg) return { ok: false, error: "missing", name };
      return rest.length === 1 && (isIp(arg) || HOST.test(arg) || CIDR.test(arg)) ? ok(arg) : { ok: false, error: "invalid", name };
    case "ip":
      if (!arg) return { ok: false, error: "missing", name };
      return isIp(arg) ? ok(arg) : { ok: false, error: "invalid", name };
    case "query":
      if (arg.length < 2) return { ok: false, error: arg ? "invalid" : "missing", name };
      return ok(arg.slice(0, 100));
    case "technique":
      if (!arg) return { ok: false, error: "missing", name };
      return TECHNIQUE.test(arg) ? ok(arg.toUpperCase()) : { ok: false, error: "invalid", name };
    case "cve":
      if (!arg) return { ok: false, error: "missing", name };
      return CVE.test(arg) ? ok(arg.toUpperCase()) : { ok: false, error: "invalid", name };
    case "section": {
      const key = arg.toLowerCase();
      return Object.hasOwn(SECTIONS[zone], key) ? ok(key) : { ok: false, error: arg ? "invalid" : "missing", name };
    }
  }
}

/** Tab completion: the commands of this zone, or goto's sections. */
export function complete(zone: ConsoleZone, input: string): string[] {
  const words = input.trimStart().split(/\s+/);
  if (words.length <= 1) return commandsFor(zone).filter((c) => c.startsWith(words[0].toLowerCase()));
  if (words[0].toLowerCase() === "goto" && words.length === 2)
    return Object.keys(SECTIONS[zone]).filter((s) => s.startsWith(words[1].toLowerCase())).map((s) => `goto ${s}`);
  return [];
}

// ---------------------------------------------------------------------------------------------------------
// Threat level (Blue Team): one number from real counts, 1 = worst, 5 = calm.

export type ThreatInputs = { critical: number; high: number; open: number; attacks: number; criticalAttacks: number };
export function threatLevel(i: ThreatInputs): 1 | 2 | 3 | 4 | 5 {
  if (i.critical > 0) return 1;
  if (i.high > 0 || i.criticalAttacks > 0) return 2;
  if (i.open > 0) return 3;
  if (i.attacks > 0) return 4;
  return 5;
}

// ---------------------------------------------------------------------------------------------------------
// Formatters: API JSON → lines. Every value is printed as text; nothing is interpreted as markup.

type Sev = "critical" | "high" | "medium" | "low" | "info";
const SEV_TONE: Record<string, Tone> = { critical: "bad", high: "bad", medium: "warn", low: "dim", info: "dim", information: "dim" };
const pad = (value: unknown, width: number) => String(value ?? "").slice(0, width).padEnd(width);
const tag = (value: string) => `[${value.toUpperCase()}]`;
const date = (value: string | null | undefined) => (value ? value.slice(0, 16).replace("T", " ") : "—");

export type Copy = (typeof consoleCopy)[Locale];
/** The plain-language "what now" line under an answer. */
const next = (text: string): Line => ({ text: `→ ${text}`, tone: "accent" });

export const format = {
  scope(t: Copy, data: { authorizations: { title: string; status: string; include: string[]; exclude: string[]; valid_to: string }[] }): Line[] {
    const list = data.authorizations.filter((a) => a.status === "active" || a.status === "scheduled");
    if (!list.length) return [{ text: t.out.noScope, tone: "warn" }, next(t.next.noScope)];
    return [...list.flatMap((a) => [
      { text: `${tag(a.status)} ${a.title}  ${t.out.until} ${date(a.valid_to)}`, tone: a.status === "active" ? "ok" : "dim" } as Line,
      { text: `    + ${a.include.join(", ") || "—"}` },
      ...(a.exclude.length ? [{ text: `    - ${a.exclude.join(", ")}`, tone: "warn" as Tone }] : []),
    ]), next(t.next.scope)];
  },

  check(t: Copy, data: { target: string; allowed: boolean; reason: string }): Line[] {
    return [
      { text: `${data.allowed ? "[+] " + t.out.allowed : "[-] " + t.out.denied}: ${data.target}`, tone: data.allowed ? "ok" : "bad" },
      { text: `    ${t.out.reason}: ${data.reason}`, tone: "dim" },
      next(data.allowed ? t.next.checkAllowed : t.next.checkDenied),
    ];
  },

  targets(t: Copy, data: { targets: RadarTarget[] }, count: number): Line[] {
    const ranked = data.targets.filter((x) => x.in_scope).sort(priority);
    if (!ranked.length) return [{ text: t.out.noTargets, tone: "warn" }, next(t.next.noScope)];
    return [
      { text: `${pad("TARGET", 22)} ${pad("ADDRESS", 16)} ${pad("LAST TEST", 12)} WORST`, tone: "head" },
      ...ranked.slice(0, count).map((x) => ({
        text: `${pad(x.name, 22)} ${pad(x.ip, 16)} ${pad(x.days_since_test === null ? t.out.never : `${x.days_since_test}d`, 12)} ${x.worst ?? "—"}`,
        tone: (x.worst ? SEV_TONE[x.worst] : x.days_since_test === null ? "warn" : undefined) as Tone | undefined,
      })),
      next(fillText(t.next.targets, { name: ranked[0].name, ip: ranked[0].ip })),
    ];
  },

  recon(t: Copy, target: RadarTarget | undefined, check: { allowed: boolean; reason: string } | null, query: string): Line[] {
    if (!target) {
      return [
        { text: `[?] ${t.out.unknownAsset}: ${query}`, tone: "warn" },
        ...(check ? format.check(t, { target: query, ...check }) : []),
      ];
    }
    const f = target.findings;
    return [
      { text: `[*] ${target.name} (${target.ip})`, tone: "accent" },
      { text: `    ${t.out.kind}: ${target.kind}${target.vendor ? ` · ${target.vendor}` : ""} · ${t.out.device}: ${target.device}` },
      { text: `    ${t.out.scope}: ${target.in_scope ? t.out.inScope : t.out.outScope}`, tone: target.in_scope ? "ok" : "bad" },
      { text: `    ${t.out.lastTest}: ${target.last_tested ? date(target.last_tested) : t.out.never}${target.active ? ` · ${t.out.testRunning}` : ""}`,
        tone: target.last_tested ? undefined : "warn" },
      { text: `    ${t.out.findings}: C${f.critical} H${f.high} M${f.medium} L${f.low}`, tone: f.critical || f.high ? "bad" : "dim" },
      next(!target.in_scope ? t.out.outScopeHint : f.critical || f.high ? t.next.reconFix
        : target.last_tested === null || (target.days_since_test ?? 0) > 90 ? t.next.reconTest : t.next.reconOk),
    ];
  },

  findings(t: Copy, data: { vulnerabilities: { ref: string; severity: Sev; title: string; asset_name: string | null; overdue: boolean; cve: string[] }[] }, count: number): Line[] {
    if (!data.vulnerabilities.length) return [{ text: t.out.noFindings, tone: "ok" }];
    return [...data.vulnerabilities.slice(0, count).map((v) => ({
      text: `${pad(v.ref, 10)} ${pad(tag(v.severity), 11)} ${v.title}${v.asset_name ? ` @ ${v.asset_name}` : ""}${v.cve.length ? ` (${v.cve.slice(0, 2).join(", ")})` : ""}${v.overdue ? ` ${t.out.overdue}` : ""}`,
      tone: SEV_TONE[v.severity],
    })), next(t.next.findings)];
  },

  engagements(t: Copy, data: { engagements: { ref: string; title: string; state: string; ends_at: string; findings: Partial<Record<Sev, number>> }[] }): Line[] {
    if (!data.engagements.length) return [{ text: t.out.noEngagements, tone: "dim" }, next(t.next.engagements)];
    return data.engagements.slice(0, 15).map((e) => {
      const n = Object.values(e.findings).reduce((a, b) => a + (b ?? 0), 0);
      return { text: `${pad(e.ref, 9)} ${pad(tag(e.state), 12)} ${e.title} · ${t.out.until} ${date(e.ends_at)} · ${n} ${t.out.findingsShort}`,
        tone: e.state === "active" ? "ok" : "dim" };
    });
  },

  status(t: Copy, level: number, i: ThreatInputs): Line[] {
    const tone: Tone = level <= 2 ? "bad" : level === 3 ? "warn" : "ok";
    return [
      { text: `THREATCON ${level} — ${t.levels[level as 1 | 2 | 3 | 4 | 5]}`, tone },
      { text: `    ${t.out.incCritical}: ${i.critical} · ${t.out.incHigh}: ${i.high} · ${t.out.incOpen}: ${i.open}` },
      { text: `    ${t.out.attacks24}: ${i.attacks} (${t.out.criticalShort}: ${i.criticalAttacks})`, tone: i.criticalAttacks ? "bad" : undefined },
      next(t.next.level[level as 1 | 2 | 3 | 4 | 5]),
    ];
  },

  /** Red Team summary: how much of the surface is authorized and tested, and what to do first. */
  surface(t: Copy, data: { targets: RadarTarget[]; totals: { assets: number; in_scope: number; tested_90d: number; never_tested: number;
    active_engagements: number; scopes: number; findings: Record<Sev, number> } }): Line[] {
    const x = data.totals;
    const share = x.in_scope ? Math.round((100 * x.tested_90d) / x.in_scope) : 0;
    const serious = x.findings.critical + x.findings.high;
    const verdict: Line = !x.scopes ? { text: t.out.surfaceNoScope, tone: "warn" }
      : serious ? { text: fillText(t.out.surfaceSerious, { n: serious }), tone: "bad" }
      : x.never_tested ? { text: fillText(t.out.surfaceUntested, { n: x.never_tested }), tone: "warn" }
      : { text: t.out.surfaceOk, tone: "ok" };
    const first = data.targets.filter((y) => y.in_scope).sort(priority)[0];
    return [
      verdict,
      { text: `    ${t.out.surfaceScopes}: ${x.scopes} · ${t.out.surfaceAssets}: ${x.assets} · ${t.out.inScope}: ${x.in_scope}` },
      { text: `    ${t.out.surfaceTested}: ${x.tested_90d}/${x.in_scope} (${share}%) · ${t.out.never}: ${x.never_tested} · ${t.out.testRunning}: ${x.active_engagements}`,
        tone: share < 50 && x.in_scope ? "warn" : undefined },
      { text: `    ${t.out.findings}: C${x.findings.critical} H${x.findings.high} M${x.findings.medium} L${x.findings.low}`, tone: serious ? "bad" : "dim" },
      next(!x.scopes ? t.next.noScope : first ? fillText(t.next.targets, { name: first.name, ip: first.ip }) : t.next.reconOk),
    ];
  },

  incidents(t: Copy, data: { incidents: { ref: string; severity: Sev; status: string; title: string; asset_name: string | null; created_at: string }[] }, count: number): Line[] {
    if (!data.incidents.length) return [{ text: t.out.noIncidents, tone: "ok" }];
    return [...data.incidents.slice(0, count).map((x) => ({
      text: `${pad(x.ref, 9)} ${pad(tag(x.severity), 11)} ${pad(x.status, 12)} ${x.title}${x.asset_name ? ` @ ${x.asset_name}` : ""} · ${date(x.created_at)}`,
      tone: SEV_TONE[x.severity],
    })), next(t.next.incidents)];
  },

  attackers(t: Copy, data: { attackers: { ip: string; events: number; country: string | null; attacks: string[]; last_seen: string;
    intel: { verdict: string } | null }[] }): Line[] {
    if (!data.attackers.length) return [{ text: t.out.noAttackers, tone: "ok" }];
    return [
      { text: `${pad("SOURCE", 17)} ${pad("CC", 14)} ${pad("EVENTS", 7)} ${pad("REPUTATION", 13)} LAST ATTACKS`, tone: "head" },
      ...data.attackers.map((a) => ({
        text: `${pad(a.ip, 17)} ${pad(a.country ?? "—", 14)} ${pad(a.events, 7)} ${pad(a.intel ? tag(a.intel.verdict) : "—", 13)} ${(a.attacks ?? []).filter(Boolean).join(" | ")}`,
        tone: (a.intel?.verdict === "malicious" ? "bad" : a.intel?.verdict === "suspicious" ? "warn" : undefined) as Tone | undefined,
      })),
      next(fillText(t.next.attackers, { ip: data.attackers[0].ip })),
    ];
  },

  hunt(t: Copy, data: { lines: { received_at: string; sender: string; message: string; source: string | null }[]; truncated: boolean }, query: string, hours: number): Line[] {
    if (!data.lines.length) return [{ text: `${t.out.noHits} "${query}" (${hours}h)`, tone: "dim" }, next(t.next.huntNone)];
    return [
      { text: `${data.lines.length}${data.truncated ? "+" : ""} ${t.out.hits} "${query}" (${hours}h)`, tone: "accent" },
      ...data.lines.slice(0, 25).map((l) => ({ text: `${date(l.received_at)} ${pad(l.sender, 15)} ${l.message.slice(0, 160)}` })),
      next(t.next.hunt),
    ];
  },

  intel(t: Copy, data: { ip: string; verdict: string; feeds: { label: string; strong: boolean }[]; profile: Record<string, unknown> | null; fetched_at: string | null }): Line[] {
    const tone: Tone = data.verdict === "malicious" ? "bad" : data.verdict === "suspicious" ? "warn" : data.verdict === "benign" ? "ok" : "dim";
    const profile = data.profile ?? {};
    const facts = ["kind", "operator", "network", "country", "city"]
      .map((key) => (typeof profile[key] === "string" && profile[key] ? `${key}: ${profile[key]}` : ""))
      .filter(Boolean);
    return [
      { text: `${tag(data.verdict)} ${data.ip}`, tone },
      { text: `    ${t.out.feeds}: ${data.feeds.length ? data.feeds.map((f) => f.label + (f.strong ? "!" : "")).join(", ") : "—"}` },
      ...(facts.length ? [{ text: `    ${facts.join(" · ")}` }] : []),
      ...(data.fetched_at ? [] : [{ text: `    ${t.out.intelHint}`, tone: "dim" as Tone }]),
      next(data.verdict === "malicious" || data.verdict === "suspicious" ? fillText(t.next.intelBad, { ip: data.ip }) : t.next.intelOk),
    ];
  },

  geo(t: Copy, data: { totals: { total: number }; countries: { country: string; events: number; critical: number }[] }): Line[] {
    if (!data.totals.total) return [{ text: t.out.noAttackers, tone: "ok" }];
    const top = data.countries[0]?.events || 1;
    return [
      { text: `${data.totals.total} ${t.out.attacks24}`, tone: "accent" },
      ...data.countries.slice(0, 10).map((c) => ({
        text: `${pad(c.country, 14)} ${"█".repeat(Math.max(1, Math.round((c.events / top) * 24))).padEnd(24)} ${c.events}`,
        tone: (c.critical ? "bad" : undefined) as Tone | undefined,
      })),
    ];
  },

  ttp(t: Copy, data: { id: string; name?: string; tactics?: string[]; tactic_names?: Record<string, string>; url?: string; revoked?: boolean; replaced_by?: string }): Line[] {
    if (data.revoked) return [{ text: `${data.id}: ${t.out.revoked} ${data.replaced_by ?? ""}`, tone: "warn" }];
    const tactics = (data.tactics ?? []).map((x) => data.tactic_names?.[x] ?? x);
    return [
      { text: `${data.id} — ${data.name ?? "?"}`, tone: "accent" },
      { text: `    ${t.out.tactics}: ${tactics.join(", ") || "—"}` },
      ...(data.url ? [{ text: `    ${data.url}`, tone: "dim" as Tone }] : []),
    ];
  },

  cve(t: Copy, data: { id: string; nvd: { cvss?: number | null; severity?: string | null; description?: string } | null;
    kev: { name?: string; ransomware?: string | null } | null; epss: { score: number; percentile: number } | null }): Line[] {
    const sev = (data.nvd?.severity ?? "").toLowerCase();
    return [
      { text: `${data.id}${data.nvd?.cvss != null ? ` — CVSS ${data.nvd.cvss}` : ""}${sev ? ` ${tag(sev)}` : ""}`, tone: SEV_TONE[sev] ?? "accent" },
      { text: `    KEV: ${data.kev ? `${t.out.yes}${data.kev.name ? ` (${data.kev.name})` : ""}` : t.out.no}`, tone: data.kev ? "bad" : "dim" },
      { text: `    EPSS: ${data.epss ? `${(data.epss.score * 100).toFixed(1)}% (p${Math.round(data.epss.percentile * 100)})` : "—"}` },
      ...(data.nvd?.description ? [{ text: `    ${data.nvd.description.slice(0, 220)}`, tone: "dim" as Tone }] : []),
      ...(!data.nvd && !data.kev && !data.epss ? [{ text: `    ${t.out.cveUnknown}`, tone: "warn" as Tone }] : []),
      next(data.kev ? t.next.cveKev : t.next.cve),
    ];
  },
};

export type RadarTarget = {
  id: string; name: string; kind: string; ip: string; vendor: string | null; in_scope: boolean; last_tested: string | null;
  days_since_test: number | null; active: boolean; findings: Record<Sev, number>; worst: Sev | null; device: string;
};

const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
/** Worst finding first, then never or longest-ago tested. */
export function priority(a: RadarTarget, b: RadarTarget) {
  const sev = (SEV_RANK[b.worst ?? ""] ?? -1) - (SEV_RANK[a.worst ?? ""] ?? -1);
  if (sev) return sev;
  const days = (x: RadarTarget) => (x.days_since_test === null ? Number.MAX_SAFE_INTEGER : x.days_since_test);
  return days(b) - days(a);
}

/** An asset given by name or address. */
export function findTarget(targets: RadarTarget[], query: string): RadarTarget | undefined {
  const q = query.toLowerCase();
  return targets.find((x) => x.ip === query) ?? targets.find((x) => x.name.toLowerCase() === q);
}

// ---------------------------------------------------------------------------------------------------------

const en = {
  title: { red: "Operator console", blue: "SOC console" },
  intro: {
    red: "Recon on your own authorized surface. Read-only: tests start only from the Pentest Center, inside an approved scope.",
    blue: "Hunt, triage and enrich from your own logs and intelligence. Type help.",
  },
  prompt: { red: "operator@nazar:~/red#", blue: "analyst@nazar:~/soc$" },
  quick: { status: "Overview", scope: "My scopes", targets: "Targets", findings: "Findings", engagements: "Engagements", incidents: "Incidents", attackers: "Attackers", geo: "Attack sources", help: "All commands" },
  ask: { check: "Check an address", recon: "Look up an asset", hunt: "Search the logs", intel: "Check an IP", cve: "Look up a CVE" },
  askPlaceholder: { check: "IP, network or host", recon: "IP or name", hunt: "word, IP or user", intel: "public IP", cve: "CVE-2024-3400" },
  placeholder: "type a command, Tab completes, ↑ ↓ history",
  banner: {
    red: ["NAZAR // OFFENSIVE OPERATIONS", "authorized surface only · every check is logged"],
    blue: ["NAZAR // SECURITY OPERATIONS CENTER", "sensors online · type help"],
  },
  levels: { 1: "critical incident open", 2: "serious activity", 3: "incidents to triage", 4: "attacks blocked at the edge", 5: "calm" },
  help: {
    help: "list commands, or help <command>",
    whoami: "who is at the console",
    clear: "clear the screen (or Ctrl+L)",
    scope: "approved scopes that are valid now",
    check: "check <ip|cidr|host>: is this target inside an approved scope?",
    targets: "targets [n]: in-scope assets, worst finding and oldest test first",
    recon: "recon <ip|name>: what Nazar knows about one of your assets",
    findings: "findings [n]: open vulnerabilities, worst first",
    engagements: "pentest engagements and their state",
    status: "the picture in one look: verdict, figures and the next step",
    incidents: "incidents [n]: active incidents, most urgent first",
    attackers: "top attacking addresses (24 h)",
    hunt: "hunt <text> [--hours N]: search raw logs",
    intel: "intel <public ip>: blocklists and reputation",
    geo: "where attacks come from (24 h)",
    ttp: "ttp <T1059.001>: a MITRE ATT&CK technique",
    cve: "cve <CVE-2024-3400>: CVSS, KEV and EPSS",
    goto: "goto <section>: open a section",
  },
  errors: {
    unknown: "command not found: {name}. Type help.",
    zone: "{name} belongs to the other team's console.",
    missing: "{name} needs an argument. help {name}",
    invalid: "invalid argument for {name}. help {name}",
    denied: "access denied: your role cannot read this.",
    unavailable: "Nazar did not answer. Try again.",
    notFound: "nothing found.",
  },
  out: {
    surfaceNoScope: "No approved scope: nothing may be tested yet.", surfaceSerious: "{n} serious finding(s) are open on your surface.",
    surfaceUntested: "{n} in-scope asset(s) were never tested.", surfaceOk: "Your authorized surface is tested and has no serious findings.",
    surfaceScopes: "active scopes", surfaceAssets: "assets", surfaceTested: "tested ≤ 90 d",
    noScope: "No approved scope is valid now. Nothing may be tested. goto scope",
    until: "until", allowed: "IN SCOPE", denied: "OUT OF SCOPE", reason: "reason",
    noTargets: "No in-scope assets. Approve a scope first: goto scope",
    never: "never", unknownAsset: "not an asset of this organization",
    kind: "kind", device: "device", scope: "scope", inScope: "inside an approved scope", outScope: "outside every approved scope",
    outScopeHint: "Do not touch it. Add it to a scope and get approval first.",
    lastTest: "last pentest", testRunning: "test in progress", findings: "open findings", findingsShort: "findings",
    noFindings: "No open vulnerabilities.", overdue: "OVERDUE", noEngagements: "No engagements yet. goto pentest",
    incCritical: "critical", incHigh: "high", incOpen: "untriaged", attacks24: "attacks in 24 h", criticalShort: "critical",
    noIncidents: "No active incidents.", noAttackers: "No attacks recorded in 24 h.",
    attackersHint: "intel <ip> for reputation, hunt <ip> for the raw lines",
    noHits: "no lines match", hits: "lines match", feeds: "blocklists",
    intelHint: "External services were not asked for this address yet (goto intel).",
    revoked: "revoked, replaced by", tactics: "tactics", yes: "yes", no: "no",
    cveUnknown: "The local NVD, KEV and EPSS bases know nothing of it yet; they may not be loaded (goto kb).", whoami: "{user} · {zone} console · read-only", opening: "opening {path}",
  },
  next: {
    noScope: "Open the Scope Manager, describe what may be tested and have it approved: goto scope",
    scope: "Check one address against these scopes: check <ip>",
    checkAllowed: "You may plan a test on it in the Pentest Center: goto pentest",
    checkDenied: "Do not test it. Ask the owner to add it to a scope first.",
    targets: "Start with the first line: recon {ip} ({name})",
    reconFix: "Serious findings are open: fix them first (goto vulns), then test again.",
    reconTest: "Not tested for a long time: plan a test in the Pentest Center (goto pentest).",
    reconOk: "Tested recently and clean. Nothing urgent here.",
    findings: "Fix the [CRITICAL] and [HIGH] ones first; details in goto vulns",
    engagements: "Create an engagement inside an approved scope: goto pentest",
    incidents: "Open the first one and follow its playbook: goto incidents",
    attackers: "Check the busiest address: intel {ip}",
    huntNone: "Try a shorter word, an IP or a longer window: --hours 168",
    hunt: "Found something bad? Open an incident: goto incidents",
    intelBad: "Treat {ip} as hostile: hunt {ip} to see what it did, then block it on the firewall.",
    intelOk: "No known bad reputation. Still check what it did: hunt <ip>",
    cveKev: "Exploited in the wild (KEV): patch it now.",
    cve: "Patch by CVSS and EPSS: a high EPSS means attacks are likely soon.",
    level: {
      1: "Open the critical incident now: goto incidents",
      2: "See who is attacking: attackers",
      3: "Triage the new incidents: incidents",
      4: "The edge is holding. Look at the sources: geo",
      5: "All calm. A good time to hunt: hunt <text>",
    },
  },
  boot: {
    red: ["[*] establishing operator session", "[*] loading approved scope", "[+] {scopes} active scope(s) · {targets} target(s) in range", "[+] access granted"],
    blue: ["[*] connecting sensors", "[*] syncing detections", "[+] THREATCON {level} · {incidents} active incident(s)", "[+] SOC online"],
    skip: "press any key to skip",
  },
};

type ConsoleCopy = typeof en;

const uz: ConsoleCopy = {
  title: { red: "Operator konsoli", blue: "SOC konsoli" },
  intro: {
    red: "O‘z ruxsatli hujum yuzangizni razvedka qiling. Faqat o‘qish: sinovlar faqat Pentest markazidan, tasdiqlangan doira ichida boshlanadi.",
    blue: "O‘z loglaringiz va razvedka ma’lumotlari bo‘yicha ov qiling, saralang va boyiting. help deb yozing.",
  },
  prompt: en.prompt,
  quick: { status: "Umumiy holat", scope: "Doiralarim", targets: "Nishonlar", findings: "Topilmalar", engagements: "Pentest ishlari", incidents: "Insidentlar", attackers: "Hujumchilar", geo: "Hujum manbalari", help: "Barcha buyruqlar" },
  ask: { check: "Manzilni tekshirish", recon: "Aktivni ko‘rish", hunt: "Loglardan qidirish", intel: "IP ni tekshirish", cve: "CVE ni ko‘rish" },
  askPlaceholder: { check: "IP, tarmoq yoki host", recon: "IP yoki nom", hunt: "so‘z, IP yoki foydalanuvchi", intel: "ommaviy IP", cve: "CVE-2024-3400" },
  placeholder: "buyruq yozing, Tab to‘ldiradi, ↑ ↓ tarix",
  banner: {
    red: ["NAZAR // HUJUM OPERATSIYALARI", "faqat ruxsatli doira · har bir tekshiruv yoziladi"],
    blue: ["NAZAR // XAVFSIZLIK OPERATSIYALARI MARKAZI", "sensorlar ulangan · help deb yozing"],
  },
  levels: { 1: "kritik insident ochiq", 2: "jiddiy faollik", 3: "saralanadigan insidentlar bor", 4: "chegarada hujumlar to‘sildi", 5: "tinch" },
  help: {
    help: "buyruqlar ro‘yxati yoki help <buyruq>",
    whoami: "konsolda kim",
    clear: "ekranni tozalash (yoki Ctrl+L)",
    scope: "hozir amaldagi tasdiqlangan doiralar",
    check: "check <ip|cidr|host>: bu nishon tasdiqlangan doira ichidami?",
    targets: "targets [n]: doiradagi aktivlar, eng jiddiy topilma va eng eski sinov birinchi",
    recon: "recon <ip|nom>: Nazar aktivingiz haqida nimani biladi",
    findings: "findings [n]: ochiq zaifliklar, eng jiddiysi birinchi",
    engagements: "pentest ishlari va holati",
    status: "bir qarashda holat: xulosa, raqamlar va keyingi qadam",
    incidents: "incidents [n]: faol insidentlar, eng shoshilinchi birinchi",
    attackers: "eng faol hujumchi manzillar (24 soat)",
    hunt: "hunt <matn> [--hours N]: xom loglardan qidirish",
    intel: "intel <ommaviy ip>: qora ro‘yxatlar va obro‘",
    geo: "hujumlar qayerdan (24 soat)",
    ttp: "ttp <T1059.001>: MITRE ATT&CK texnikasi",
    cve: "cve <CVE-2024-3400>: CVSS, KEV va EPSS",
    goto: "goto <bo‘lim>: bo‘limni ochish",
  },
  errors: {
    unknown: "buyruq topilmadi: {name}. help deb yozing.",
    zone: "{name} boshqa jamoa konsoliga tegishli.",
    missing: "{name} uchun argument kerak. help {name}",
    invalid: "{name} uchun argument noto‘g‘ri. help {name}",
    denied: "ruxsat yo‘q: rolingiz buni o‘qiy olmaydi.",
    unavailable: "Nazar javob bermadi. Qayta urinib ko‘ring.",
    notFound: "hech narsa topilmadi.",
  },
  out: {
    surfaceNoScope: "Tasdiqlangan doira yo‘q: hozircha hech narsani sinab bo‘lmaydi.", surfaceSerious: "Hujum yuzangizda {n} ta jiddiy topilma ochiq.",
    surfaceUntested: "Doiradagi {n} ta aktiv hech qachon sinalmagan.", surfaceOk: "Ruxsatli yuzangiz sinalgan va jiddiy topilma yo‘q.",
    surfaceScopes: "faol doiralar", surfaceAssets: "aktivlar", surfaceTested: "≤ 90 kunda sinalgan",
    noScope: "Hozir amaldagi tasdiqlangan doira yo‘q. Hech narsani sinab bo‘lmaydi. goto scope",
    until: "gacha", allowed: "DOIRA ICHIDA", denied: "DOIRADAN TASHQARIDA", reason: "sabab",
    noTargets: "Doirada aktiv yo‘q. Avval doirani tasdiqlang: goto scope",
    never: "hech qachon", unknownAsset: "bu tashkilot aktivi emas",
    kind: "turi", device: "qurilma", scope: "doira", inScope: "tasdiqlangan doira ichida", outScope: "hech bir tasdiqlangan doirada emas",
    outScopeHint: "Unga tegmang. Avval doiraga qo‘shib, tasdiqlating.",
    lastTest: "oxirgi pentest", testRunning: "sinov ketmoqda", findings: "ochiq topilmalar", findingsShort: "topilma",
    noFindings: "Ochiq zaiflik yo‘q.", overdue: "MUDDATI O‘TGAN", noEngagements: "Pentest ishi hali yo‘q. goto pentest",
    incCritical: "kritik", incHigh: "yuqori", incOpen: "saralanmagan", attacks24: "24 soatdagi hujumlar", criticalShort: "kritik",
    noIncidents: "Faol insident yo‘q.", noAttackers: "24 soatda hujum qayd etilmagan.",
    attackersHint: "obro‘ uchun intel <ip>, xom qatorlar uchun hunt <ip>",
    noHits: "mos qator yo‘q", hits: "ta qator topildi", feeds: "qora ro‘yxatlar",
    intelHint: "Bu manzil haqida tashqi xizmatlar hali so‘ralmagan (goto intel).",
    revoked: "bekor qilingan, o‘rniga", tactics: "taktikalar", yes: "ha", no: "yo‘q",
    cveUnknown: "Mahalliy NVD, KEV va EPSS bazalarida u haqida hali ma’lumot yo‘q; ular yuklanmagan bo‘lishi mumkin (goto kb).", whoami: "{user} · {zone} konsoli · faqat o‘qish", opening: "{path} ochilmoqda",
  },
  next: {
    noScope: "Doiralar boshqaruvini oching, nimani sinash mumkinligini yozing va tasdiqlating: goto scope",
    scope: "Bitta manzilni shu doiralar bo‘yicha tekshiring: check <ip>",
    checkAllowed: "Uni Pentest markazida sinashni rejalashtirish mumkin: goto pentest",
    checkDenied: "Uni sinamang. Avval egasidan doiraga qo‘shishni so‘rang.",
    targets: "Birinchi qatordan boshlang: recon {ip} ({name})",
    reconFix: "Jiddiy topilmalar ochiq: avval ularni tuzating (goto vulns), keyin qayta sinang.",
    reconTest: "Uzoq vaqt sinalmagan: Pentest markazida sinov rejalashtiring (goto pentest).",
    reconOk: "Yaqinda sinalgan va toza. Bu yerda shoshilinch ish yo‘q.",
    findings: "Avval [CRITICAL] va [HIGH] larni tuzating; tafsilotlar: goto vulns",
    engagements: "Tasdiqlangan doira ichida pentest ishi yarating: goto pentest",
    incidents: "Birinchisini oching va uning ssenariysiga amal qiling: goto incidents",
    attackers: "Eng faol manzilni tekshiring: intel {ip}",
    huntNone: "Qisqaroq so‘z, IP yoki uzunroq oraliqni sinang: --hours 168",
    hunt: "Xavfli narsa topdingizmi? Insident oching: goto incidents",
    intelBad: "{ip} ni dushman deb hisoblang: nima qilganini ko‘rish uchun hunt {ip}, keyin firewallda to‘sing.",
    intelOk: "Yomon obro‘ ma’lum emas. Baribir nima qilganini tekshiring: hunt <ip>",
    cveKev: "Real hujumlarda ishlatilmoqda (KEV): darhol yangilang.",
    cve: "CVSS va EPSS bo‘yicha yangilang: EPSS yuqori bo‘lsa, hujum ehtimoli katta.",
    level: {
      1: "Kritik insidentni hozir oching: goto incidents",
      2: "Kim hujum qilayotganini ko‘ring: attackers",
      3: "Yangi insidentlarni saralang: incidents",
      4: "Chegara ushlab turibdi. Manbalarni ko‘ring: geo",
      5: "Hammasi tinch. Ov qilish uchun yaxshi vaqt: hunt <matn>",
    },
  },
  boot: {
    red: ["[*] operator sessiyasi o‘rnatilmoqda", "[*] tasdiqlangan doira yuklanmoqda", "[+] {scopes} ta faol doira · {targets} ta nishon", "[+] kirishga ruxsat berildi"],
    blue: ["[*] sensorlar ulanmoqda", "[*] aniqlashlar sinxronlanmoqda", "[+] THREATCON {level} · {incidents} ta faol insident", "[+] SOC ishga tushdi"],
    skip: "o‘tkazib yuborish uchun istalgan tugmani bosing",
  },
};

const ru: ConsoleCopy = {
  title: { red: "Консоль оператора", blue: "Консоль SOC" },
  intro: {
    red: "Разведка собственной разрешённой поверхности. Только чтение: тесты запускаются только из Pentest Center в рамках утверждённого скоупа.",
    blue: "Охота, триаж и обогащение по вашим логам и разведданным. Введите help.",
  },
  prompt: en.prompt,
  quick: { status: "Обзор", scope: "Мои скоупы", targets: "Цели", findings: "Находки", engagements: "Пентесты", incidents: "Инциденты", attackers: "Атакующие", geo: "Источники атак", help: "Все команды" },
  ask: { check: "Проверить адрес", recon: "Найти актив", hunt: "Поиск в логах", intel: "Проверить IP", cve: "Найти CVE" },
  askPlaceholder: { check: "IP, сеть или хост", recon: "IP или имя", hunt: "слово, IP или пользователь", intel: "публичный IP", cve: "CVE-2024-3400" },
  placeholder: "введите команду, Tab дополняет, ↑ ↓ история",
  banner: {
    red: ["NAZAR // НАСТУПАТЕЛЬНЫЕ ОПЕРАЦИИ", "только разрешённый скоуп · каждая проверка журналируется"],
    blue: ["NAZAR // ЦЕНТР ОПЕРАЦИЙ БЕЗОПАСНОСТИ", "сенсоры онлайн · введите help"],
  },
  levels: { 1: "открыт критический инцидент", 2: "серьёзная активность", 3: "есть инциденты для триажа", 4: "атаки заблокированы на периметре", 5: "спокойно" },
  help: {
    help: "список команд или help <команда>",
    whoami: "кто за консолью",
    clear: "очистить экран (или Ctrl+L)",
    scope: "утверждённые скоупы, действующие сейчас",
    check: "check <ip|cidr|host>: входит ли цель в утверждённый скоуп?",
    targets: "targets [n]: активы в скоупе, сначала худшие находки и давние тесты",
    recon: "recon <ip|имя>: что Nazar знает о вашем активе",
    findings: "findings [n]: открытые уязвимости, сначала худшие",
    engagements: "пентест-проекты и их состояние",
    status: "картина одним взглядом: вывод, цифры и следующий шаг",
    incidents: "incidents [n]: активные инциденты, сначала срочные",
    attackers: "самые активные атакующие адреса (24 ч)",
    hunt: "hunt <текст> [--hours N]: поиск по сырым логам",
    intel: "intel <публичный ip>: блоклисты и репутация",
    geo: "откуда идут атаки (24 ч)",
    ttp: "ttp <T1059.001>: техника MITRE ATT&CK",
    cve: "cve <CVE-2024-3400>: CVSS, KEV и EPSS",
    goto: "goto <раздел>: открыть раздел",
  },
  errors: {
    unknown: "команда не найдена: {name}. Введите help.",
    zone: "{name} относится к консоли другой команды.",
    missing: "{name} требует аргумент. help {name}",
    invalid: "неверный аргумент для {name}. help {name}",
    denied: "доступ запрещён: ваша роль не может это читать.",
    unavailable: "Nazar не ответил. Попробуйте ещё раз.",
    notFound: "ничего не найдено.",
  },
  out: {
    surfaceNoScope: "Нет утверждённого скоупа: тестировать пока нельзя.", surfaceSerious: "На вашей поверхности открыто серьёзных находок: {n}.",
    surfaceUntested: "Активов в скоупе, ни разу не тестированных: {n}.", surfaceOk: "Разрешённая поверхность протестирована, серьёзных находок нет.",
    surfaceScopes: "активных скоупов", surfaceAssets: "активов", surfaceTested: "тест ≤ 90 дн.",
    noScope: "Сейчас нет действующего утверждённого скоупа. Тестировать нельзя. goto scope",
    until: "до", allowed: "В СКОУПЕ", denied: "ВНЕ СКОУПА", reason: "причина",
    noTargets: "Нет активов в скоупе. Сначала утвердите скоуп: goto scope",
    never: "никогда", unknownAsset: "не актив этой организации",
    kind: "тип", device: "устройство", scope: "скоуп", inScope: "в утверждённом скоупе", outScope: "вне всех утверждённых скоупов",
    outScopeHint: "Не трогайте. Сначала добавьте в скоуп и получите утверждение.",
    lastTest: "последний пентест", testRunning: "идёт тест", findings: "открытые находки", findingsShort: "находок",
    noFindings: "Открытых уязвимостей нет.", overdue: "ПРОСРОЧЕНО", noEngagements: "Пентест-проектов пока нет. goto pentest",
    incCritical: "критических", incHigh: "высоких", incOpen: "без триажа", attacks24: "атак за 24 ч", criticalShort: "критических",
    noIncidents: "Активных инцидентов нет.", noAttackers: "За 24 ч атак не зафиксировано.",
    attackersHint: "intel <ip> — репутация, hunt <ip> — сырые строки",
    noHits: "нет строк с", hits: "строк с", feeds: "блоклисты",
    intelHint: "Внешние сервисы об этом адресе ещё не спрашивали (goto intel).",
    revoked: "отозвана, заменена на", tactics: "тактики", yes: "да", no: "нет",
    cveUnknown: "В локальных базах NVD, KEV и EPSS о ней пока ничего нет; возможно, они не загружены (goto kb).", whoami: "{user} · консоль {zone} · только чтение", opening: "открываю {path}",
  },
  next: {
    noScope: "Откройте менеджер скоупа, опишите, что можно тестировать, и утвердите: goto scope",
    scope: "Проверьте адрес по этим скоупам: check <ip>",
    checkAllowed: "Тест можно планировать в Pentest Center: goto pentest",
    checkDenied: "Не тестируйте. Сначала попросите владельца добавить его в скоуп.",
    targets: "Начните с первой строки: recon {ip} ({name})",
    reconFix: "Открыты серьёзные находки: сначала исправьте (goto vulns), затем тестируйте снова.",
    reconTest: "Давно не тестировался: запланируйте тест в Pentest Center (goto pentest).",
    reconOk: "Недавно протестирован и чист. Срочного ничего нет.",
    findings: "Сначала исправьте [CRITICAL] и [HIGH]; подробности: goto vulns",
    engagements: "Создайте проект в рамках утверждённого скоупа: goto pentest",
    incidents: "Откройте первый и следуйте его плейбуку: goto incidents",
    attackers: "Проверьте самый активный адрес: intel {ip}",
    huntNone: "Попробуйте короче слово, IP или окно больше: --hours 168",
    hunt: "Нашли опасное? Откройте инцидент: goto incidents",
    intelBad: "Считайте {ip} враждебным: hunt {ip}, чтобы увидеть действия, затем заблокируйте на межсетевом экране.",
    intelOk: "Плохая репутация неизвестна. Всё равно проверьте действия: hunt <ip>",
    cveKev: "Эксплуатируется в реальных атаках (KEV): обновите немедленно.",
    cve: "Обновляйте по CVSS и EPSS: высокий EPSS — атаки вероятны скоро.",
    level: {
      1: "Откройте критический инцидент сейчас: goto incidents",
      2: "Посмотрите, кто атакует: attackers",
      3: "Проведите триаж новых инцидентов: incidents",
      4: "Периметр держит. Посмотрите источники: geo",
      5: "Всё спокойно. Хорошее время для охоты: hunt <текст>",
    },
  },
  boot: {
    red: ["[*] установка сессии оператора", "[*] загрузка утверждённого скоупа", "[+] активных скоупов: {scopes} · целей: {targets}", "[+] доступ разрешён"],
    blue: ["[*] подключение сенсоров", "[*] синхронизация детектов", "[+] THREATCON {level} · активных инцидентов: {incidents}", "[+] SOC онлайн"],
    skip: "нажмите любую клавишу, чтобы пропустить",
  },
};

export const consoleCopy: Record<Locale, ConsoleCopy> = { en, uz, ru };

export const fillText = (template: string, values: Record<string, string | number>) =>
  template.replace(/\{(\w+)\}/g, (_, key: string) => String(values[key] ?? ""));

/** help and help <command>: answered without the server. */
export function helpLines(zone: ConsoleZone, t: ConsoleCopy, topic: string): Line[] {
  const names = commandsFor(zone);
  if (topic) {
    const name = topic as CommandName;
    if (!names.includes(name)) return [{ text: fillText(t.errors.unknown, { name: topic }), tone: "bad" }];
    const extra = name === "goto" ? [{ text: `    ${Object.keys(SECTIONS[zone]).join(" · ")}`, tone: "dim" as Tone }] : [];
    return [{ text: `${name} — ${t.help[name]}` }, ...extra];
  }
  return [
    ...names.map((name) => ({ text: `  ${name.padEnd(12)} ${t.help[name]}` })),
    { text: `  goto: ${Object.keys(SECTIONS[zone]).join(" · ")}`, tone: "dim" as Tone },
  ];
}
