import type { Mode } from "./preferences";
import type { IconName } from "./shell/Icon";
import type { NavId } from "./shell/nav";

/**
 * Nazar has four zones. The home page shows one tile per zone; inside a zone the sidebar shows only that
 * zone's sections, so a person always knows where they are and what belongs together.
 */
export const zoneIds = ["system", "blue", "red", "ai"] as const;
export type ZoneId = (typeof zoneIds)[number];

export type ZoneGroup = { id: string; items: NavId[] };
export type Zone = { hub: NavId; path: string; icon: IconName; groups: ZoneGroup[] };

export const zones: Record<ZoneId, Zone> = {
  system: {
    hub: "status", path: "/status", icon: "server",
    groups: [
      { id: "overview", items: ["status", "alerts", "monitoring"] },
      { id: "infra", items: ["assets", "systems", "topology", "collectors"] },
      { id: "manage", items: ["operations", "configs", "syslog", "logs"] },
    ],
  },
  blue: {
    hub: "blue", path: "/blue", icon: "shield",
    groups: [
      { id: "detect", items: ["blue", "socConsole", "defense", "siem", "threatMap", "malware", "hunting", "integrations"] },
      { id: "respond", items: ["soar", "incidents", "playbooks"] },
      { id: "learn", items: ["mitre", "kb", "learning"] },
    ],
  },
  red: {
    hub: "red", path: "/red", icon: "target",
    groups: [
      { id: "plan", items: ["red", "scope"] },
      { id: "test", items: ["assessment", "controlAudit", "redteamAi", "aiRedteam", "webscan", "pentest", "lab"] },
      { id: "findings", items: ["vulns"] },
    ],
  },
  ai: {
    hub: "ai", path: "/ai", icon: "bot",
    groups: [
      { id: "assistant", items: ["ai", "knowledge"] },
      { id: "aiDetect", items: ["aiDefense", "aiEvents"] },
      { id: "aiProtect", items: ["aiShield", "aiAssets"] },
      { id: "automation", items: ["agents"] },
      { id: "models", items: ["aiModels"] },
    ],
  },
};

/** Sections outside the zones: platform settings, shown at the bottom of the sidebar. */
export const settingsItems: NavId[] = ["connections", "access", "features", "platform"];
export const operatorOnlyItems: NavId[] = ["platform"];

/** Simple mode keeps the everyday sections; Expert also lists modules that are still planned. */
const hiddenIn: Record<Mode, NavId[]> = {
  easy: ["topology", "collectors", "configs", "syslog", "hunting", "mitre", "kb", "integrations"],
  professional: [],
  expert: [],
};
export const visibleIn = (mode: Mode, id: NavId, planned: boolean) =>
  !hiddenIn[mode].includes(id) && (!planned || mode === "expert");

/** URL segment → zone, for the sidebar and the breadcrumbs. Settings and account pages have no zone. */
const segmentZone: Record<string, ZoneId> = {
  status: "system", alerts: "system", monitoring: "system", assets: "system", systems: "system",
  topology: "system", collectors: "system", operations: "system", configs: "system", syslog: "system", logs: "system",
  blue: "blue", security: "blue", siem: "blue", soc: "blue", "threat-map": "blue", hunting: "blue", integrations: "blue", incidents: "blue",
  playbooks: "blue", automation: "blue", malware: "blue", mitre: "blue", kb: "blue", learning: "blue", defense: "blue",
  "ai-defense": "ai",
  red: "red", assessment: "red", "control-audit": "red", "redteam-ai": "red", "ai-redteam": "red", pentagi: "red", scope: "red", webscan: "red", pentest: "red", lab: "red", vulnerabilities: "red",
  ai: "ai", knowledge: "ai", "ai-models": "ai", agents: "ai", "ai-shield": "ai",
};
export const zoneOfPath = (pathname: string): ZoneId | null => {
  const segment = pathname.split("/")[2] ?? "";
  return Object.hasOwn(segmentZone, segment) ? segmentZone[segment] : null;
};
