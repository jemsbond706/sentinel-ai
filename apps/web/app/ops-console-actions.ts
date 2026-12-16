"use server";

import { isLocale, type Locale } from "./messages";
import {
  SECTIONS, consoleCopy, fillText, findTarget, format, helpLines, parseCommand, threatLevel,
  type ConsoleAnswer, type ConsoleZone, type Line, type RadarTarget,
} from "./ops-console";
import { scopeCopy } from "./scope-copy";
import { currentSession, inventoryRequest } from "./session";

type Fetched<T> = { ok: true; data: T } | { ok: false; lines: Line[] };

/** One console command, run with the caller's own session. The API applies roles and tenant scoping. */
export async function runConsoleCommand(zone: ConsoleZone, locale: string, input: string): Promise<ConsoleAnswer> {
  const lang: Locale = isLocale(locale) ? locale : "en";
  const t = consoleCopy[lang];
  if ((zone !== "red" && zone !== "blue") || typeof input !== "string") return { lines: [] };
  const parsed = parseCommand(zone, input);
  if (!parsed.ok) {
    if (parsed.error === "empty") return { lines: [] };
    return { lines: [{ text: fillText(t.errors[parsed.error], { name: parsed.name ?? "" }), tone: "bad" }] };
  }

  async function get<T>(path: string, init?: RequestInit): Promise<Fetched<T>> {
    const response = await inventoryRequest(path, init);
    if (!response) return { ok: false, lines: [{ text: t.errors.unavailable, tone: "bad" }] };
    if (response.status === 401 || response.status === 403) return { ok: false, lines: [{ text: t.errors.denied, tone: "bad" }] };
    if (response.status === 404 || response.status === 422) return { ok: false, lines: [{ text: t.errors.notFound, tone: "warn" }] };
    if (!response.ok) return { ok: false, lines: [{ text: t.errors.unavailable, tone: "bad" }] };
    try {
      return { ok: true, data: (await response.json()) as T };
    } catch {
      return { ok: false, lines: [{ text: t.errors.unavailable, tone: "bad" }] };
    }
  }
  const post = <T,>(path: string, body: unknown) =>
    get<T>(path, { method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json" } });
  const show = <T,>(got: Fetched<T>, render: (data: T) => Line[]): ConsoleAnswer =>
    ({ lines: got.ok ? render(got.data) : got.lines });

  const { name, arg, count, hours } = parsed;
  // Scope decisions come back as stable codes; people read them in their own language.
  const reasons: Record<string, string> = scopeCopy[lang].reasons;
  const said = <T extends { reason: string }>(d: T): T => ({ ...d, reason: reasons[d.reason] ?? d.reason });
  switch (name) {
    case "help":
      return { lines: helpLines(zone, t, arg) };
    case "clear":
      return { lines: [], clear: true };
    case "whoami": {
      const session = await currentSession();
      return { lines: [{ text: fillText(t.out.whoami, { user: session?.username ?? "?", zone: zone.toUpperCase() }), tone: "accent" }] };
    }
    case "goto": {
      const path = SECTIONS[zone][arg];
      return { lines: [{ text: fillText(t.out.opening, { path }), tone: "dim" }], navigate: `/${lang}${path}` };
    }
    case "scope":
      return show(await get<Parameters<typeof format.scope>[1]>("/scope/authorizations"), (d) => format.scope(t, d));
    case "check":
      return show(await post<Parameters<typeof format.check>[1]>("/scope/check", { target: arg }), (d) => format.check(t, said(d)));
    case "targets":
      return show(await get<{ targets: RadarTarget[] }>("/live/red?full=true"), (d) => format.targets(t, d, count));
    case "recon": {
      const radar = await get<{ targets: RadarTarget[] }>("/live/red?full=true");
      if (!radar.ok) return { lines: radar.lines };
      const target = findTarget(radar.data.targets, arg);
      // An address that is not an asset: say at least whether it is in scope.
      const check = target ? null : await post<{ allowed: boolean; reason: string }>("/scope/check", { target: arg });
      return { lines: format.recon(t, target, check?.ok ? said(check.data) : null, arg) };
    }
    case "findings":
      return show(await get<Parameters<typeof format.findings>[1]>(`/vulnerabilities?active=true&limit=${count}`), (d) => format.findings(t, d, count));
    case "engagements":
      return show(await get<Parameters<typeof format.engagements>[1]>("/pentest"), (d) => format.engagements(t, d));
    case "status": {
      if (zone === "red") return show(await get<Parameters<typeof format.surface>[1]>("/live/red?full=true"), (d) => format.surface(t, d));
      const [incidents, siem] = await Promise.all([
        get<{ stats: { critical: number; high: number; open: number } }>("/incidents?active=true&limit=1"),
        get<{ counts: { attack: Record<string, number> } }>("/siem/summary?hours=24"),
      ]);
      if (!incidents.ok) return { lines: incidents.lines };
      const attack = siem.ok ? siem.data.counts.attack : {};
      const inputs = {
        critical: incidents.data.stats.critical, high: incidents.data.stats.high, open: incidents.data.stats.open,
        attacks: Object.values(attack).reduce((a, b) => a + b, 0), criticalAttacks: attack.critical ?? 0,
      };
      return { lines: format.status(t, threatLevel(inputs), inputs) };
    }
    case "incidents":
      return show(await get<Parameters<typeof format.incidents>[1]>(`/incidents?active=true&limit=${count}`), (d) => format.incidents(t, d, count));
    case "attackers":
      return show(await get<Parameters<typeof format.attackers>[1]>("/siem/summary?hours=24"), (d) => format.attackers(t, d));
    case "hunt": {
      const query = new URLSearchParams({ q: arg, hours: String(hours), limit: "50" });
      return show(await get<Parameters<typeof format.hunt>[1]>(`/siem/search?${query}`), (d) => format.hunt(t, d, arg, hours));
    }
    case "intel":
      return show(await get<Parameters<typeof format.intel>[1]>(`/intel/ip/${encodeURIComponent(arg)}`), (d) => format.intel(t, d));
    case "geo":
      return show(await get<Parameters<typeof format.geo>[1]>("/siem/geo?hours=24"), (d) => format.geo(t, d));
    case "ttp":
      return show(await get<Parameters<typeof format.ttp>[1]>(`/kb/techniques/${encodeURIComponent(arg)}`), (d) => format.ttp(t, d));
    case "cve":
      return show(await get<Parameters<typeof format.cve>[1]>(`/kb/cve/${encodeURIComponent(arg)}`), (d) => format.cve(t, d));
  }
}
