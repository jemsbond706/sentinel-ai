import Link from "next/link";
import type { ReactNode } from "react";
import { cookies } from "next/headers";
import { homeCopy, type SectionId } from "./home-copy";
import { roadmapModules } from "./modules-copy";
import { modeCookie, parseMode } from "./preferences";
import { navLabels } from "./shell/labels";
import { navEntries, type NavId } from "./shell/nav";
import { visibleIn, zones, type ZoneId } from "./zones";
import { zonesCopy } from "./zones-copy";
import type { AiOverview } from "./ai-defense-copy";
import type { Locale } from "./messages";
import type { ScopeAuthorization } from "./scope-copy";
import type { Incident, IncidentStats, VulnStats } from "./secops-copy";
import { inventoryRequest } from "./session";
import { Icon } from "./shell/Icon";

type Got<T> = { state: "ok"; data: T } | { state: "forbidden" | "error" };
async function get<T>(path: string): Promise<Got<T>> {
  const response = await inventoryRequest(path);
  if (response?.ok) return { state: "ok", data: await response.json() };
  return { state: response?.status === 403 ? "forbidden" : "error" };
}

export const loadIncidents = () => get<{ stats: IncidentStats }>("/incidents?limit=1");
/** The most urgent open incidents first (the API orders by severity, then newest). */
export const loadActiveIncidents = (limit = 5) => get<{ stats: IncidentStats; incidents: Incident[] }>(`/incidents?active=true&limit=${limit}`);
export const loadVulns = () => get<{ stats: VulnStats }>("/vulnerabilities?limit=1");
export const loadScope = () => get<{ authorizations: ScopeAuthorization[] }>("/scope/authorizations");
export const loadSyslog = () => get<{ last_24h: number[] }>("/syslog/messages?limit=1");
export type SiemAttacker = { ip: string; events: number; last_seen: string; country: string | null; attacks: (string | null)[]; intel: { verdict: string } | null };
export type SiemHour = { hour: string; attacks: number; severe: number; problems: number };
export type SiemProblem = { id: number; occurred_at: string; severity: string; name: string; subject: string | null; device: string | null; source: string | null };
export const loadSiem = () => get<{ counts: { attack: Record<string, number> }; attackers: SiemAttacker[]; open_problems: SiemProblem[]; timeline: SiemHour[] }>("/siem/summary?hours=24");
export const loadSystems = () => get<{ systems: unknown[] }>("/systems");
export const loadAiOverview = () => get<AiOverview>("/ai-defense/overview");

/** The AI zone: provider state, use in the last day, knowledge base size and agent proposals. */
export type AiStatus = { provider: string; reachable: boolean; error: string | null; selected: { chat: string | null; embedding: string | null }; models: { name: string }[] };
export type AiUsage = { totals: { operation: string; requests: number; errors: number; avg_ms: number }[] };
export const loadAiStatus = () => get<AiStatus>("/ai/status");
export const loadAiUsage = () => get<AiUsage>("/ai/usage");
export const loadKnowledgeDocs = () => get<{ chunk_count: number; status: string }[]>("/knowledge/documents");
export const loadAgent = () => get<{ proposals: { state: string }[] }>("/agent");
/** Questions asked (chat requests) in the last day and their average answer time in seconds. */
export function aiQuestions(usage: AiUsage | null) {
  const chat = usage?.totals.filter((row) => row.operation === "chat") ?? [];
  const requests = chat.reduce((sum, row) => sum + row.requests, 0);
  const seconds = requests ? chat.reduce((sum, row) => sum + row.avg_ms * row.requests, 0) / requests / 1000 : null;
  return { requests, seconds };
}
export const aiHealth = (status: AiStatus | null): "ready" | "down" | "off" =>
  !status || status.provider === "disabled" ? "off" : status.reachable ? "ready" : "down";

/** A number, or an honest word when it is not available: never a made-up zero. */
export function Value({ locale, got, pick }: { locale: Locale; got: Got<unknown>; pick: () => ReactNode }) {
  const h = homeCopy[locale];
  if (got.state === "ok") return <>{pick()}</>;
  return <span className="muted small" title={got.state === "forbidden" ? h.forbidden : h.unavailable}>{h.noData}</span>;
}

const hubZone: Partial<Record<SectionId, ZoneId>> = { status: "system", blue: "blue", red: "red", ai: "ai" };
const segmentZone: Record<SectionId, ZoneId> = { status: "system", alerts: "system", operations: "system", security: "blue", blue: "blue", red: "red", ai: "ai" };

/**
 * Frame of a direction page. A zone's main page (status, blue, red) also lists every section of the zone as
 * cards, grouped as in the sidebar, so entering a zone shows at once what is inside.
 */
/** `head` turns a hub into a section page of its zone: own title and intro, no section cards. */
export async function Direction({ locale, id, children, after, head }: { locale: Locale; id: SectionId; children?: ReactNode; after?: ReactNode; head?: { title: string; intro: string } }) {
  const h = homeCopy[locale];
  const z = zonesCopy[locale];
  const section = h.sections[id];
  const s = head ?? section;
  const zone = head ? undefined : hubZone[id];
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const labels = navLabels(locale, mode);
  const title = zone ? z.zones[zone].title : s.title;
  const intro = zone ? z.zones[zone].intro : s.intro;
  return (
    <div className={`direction direction-${id} zone-${segmentZone[id]}`}>
      <header className="page-head zone-head">
        <div>
          {!zone && <p className="eyebrow">{z.zones[segmentZone[id]].title}</p>}
          <h1>{zone && <span className="zone-head-icon" aria-hidden="true"><Icon name={zones[zone].icon} size={22} /></span>}{title}</h1>
          <p className="muted">{intro}</p>
        </div>
      </header>
      {children}
      {zone && (
        <details className="zone-sections zone-sections-fold" open={mode === "easy"}>
          <summary id={`${id}-sections`}>{z.sections}</summary>
          {zones[zone].groups.map((group) => {
            const items = group.items.filter((nav) => nav !== zones[zone].hub && visibleIn(mode, nav, Boolean(navEntries[nav].planned)));
            if (!items.length) return null;
            return (
              <div key={group.id} className="zone-group">
                <h3>{z.groups[group.id]}</h3>
                <ul className={`section-cards${mode === "expert" ? " compact" : ""}`} role="list">
                  {items.map((nav) => {
                    const entry = navEntries[nav];
                    const linked = !entry.planned || (roadmapModules as readonly NavId[]).includes(nav);
                    const body = (
                      <>
                        <span className="section-card-icon" aria-hidden="true"><Icon name={entry.icon} /></span>
                        <span className="section-card-body">
                          <span className="section-card-title">{labels[nav]}
                            {entry.planned && <span className="chip kind-chip kind-planned">{z.planned}</span>}
                            {demoModules.includes(nav) && <span className="chip kind-chip kind-simulated">{z.demo}</span>}
                          </span>
                          <span className="section-card-text">{z.describe[nav]}</span>
                        </span>
                      </>
                    );
                    return (
                      <li key={nav}>
                        {linked ? <Link href={`/${locale}${entry.path}`} className={`section-card${entry.planned ? " is-planned" : ""}`}>{body}</Link>
                          : <span className={"section-card is-planned"} aria-disabled="true">{body}</span>}
                      </li>
                    );
                  })}
                </ul>
              </div>
            );
          })}
        </details>
      )}
      {after}
      {mode === "expert" && !head && section.planned.length > 0 && <details className="panel planned-panel">
        <summary>{h.planned} <span className="chip kind-chip kind-planned">{h.kinds.planned}</span></summary>
        <ul>{section.planned.map((line) => <li key={line}>{line}</li>)}</ul>
      </details>}
    </div>
  );
}

/** Sections whose data still comes from the simulated collector. */
const demoModules: NavId[] = ["monitoring", "topology"];
