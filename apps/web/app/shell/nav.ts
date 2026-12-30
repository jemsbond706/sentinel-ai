import type { IconName } from "./Icon";

export type NavId =
  | "overview" | "alerts" | "status" | "security" | "operations" | "blue" | "red" | "monitoring" | "assets" | "topology"
  | "siem" | "socConsole" | "defense" | "redteamAi" | "incidents" | "hunting" | "mitre" | "logs" | "vulns" | "playbooks"
  | "dashboards" | "syslog" | "configs"
  | "discover" | "connections" | "access"
  | "scope" | "webscan" | "systems" | "platform" | "collectors" | "features"
  | "ai" | "kb" | "knowledge" | "aiModels" | "pentest" | "aiShield" | "learning" | "lab" | "agents" | "integrations"
  | "aiDefense" | "aiEvents" | "aiAssets" | "threatMap" | "soar" | "malware" | "assessment" | "controlAudit" | "aiRedteam";

/** `planned` entries have a page that describes the module honestly but no implementation yet. */
export type NavEntry = { id: NavId; icon: IconName; path: string; planned?: boolean };

const entries = {
  overview: { id: "overview", icon: "home", path: "" },
  alerts: { id: "alerts", icon: "bell", path: "/alerts" },
  status: { id: "status", icon: "server", path: "/status" },
  security: { id: "security", icon: "shield", path: "/security" },
  operations: { id: "operations", icon: "terminal", path: "/operations" },
  blue: { id: "blue", icon: "shield", path: "/blue" },
  red: { id: "red", icon: "target", path: "/red" },
  monitoring: { id: "monitoring", icon: "activity", path: "/monitoring" },
  collectors: { id: "collectors", icon: "network", path: "/collectors" },
  logs: { id: "logs", icon: "terminal", path: "/logs" },
  assets: { id: "assets", icon: "server", path: "/assets" },
  topology: { id: "topology", icon: "network", path: "/topology" },
  scope: { id: "scope", icon: "target", path: "/scope" },
  webscan: { id: "webscan", icon: "search", path: "/webscan" },
  integrations: { id: "integrations", icon: "network", path: "/integrations" },
  systems: { id: "systems", icon: "layers", path: "/systems" },
  platform: { id: "platform", icon: "user", path: "/platform" },
  ai: { id: "ai", icon: "bot", path: "/ai" },
  kb: { id: "kb", icon: "book", path: "/kb" },
  knowledge: { id: "knowledge", icon: "book", path: "/knowledge" },
  aiModels: { id: "aiModels", icon: "bot", path: "/ai-models" },
  incidents: { id: "incidents", icon: "alert", path: "/incidents" },
  vulns: { id: "vulns", icon: "bug", path: "/vulnerabilities" },
  playbooks: { id: "playbooks", icon: "book", path: "/playbooks" },
  mitre: { id: "mitre", icon: "target", path: "/mitre" },
  dashboards: { id: "dashboards", icon: "grid", path: "/dashboards" },
  discover: { id: "discover", icon: "search", path: "/discover" },
  connections: { id: "connections", icon: "network", path: "/connections" },
  access: { id: "access", icon: "user", path: "/settings/access" },
  features: { id: "features", icon: "layers", path: "/features" },
  syslog: { id: "syslog", icon: "terminal", path: "/syslog" },
  configs: { id: "configs", icon: "file", path: "/configs" },
  siem: { id: "siem", icon: "shield", path: "/siem" },
  socConsole: { id: "socConsole", icon: "activity", path: "/soc" },
  defense: { id: "defense", icon: "layers", path: "/defense" },
  threatMap: { id: "threatMap", icon: "globe", path: "/threat-map" },
  hunting: { id: "hunting", icon: "search", path: "/hunting" },
  pentest: { id: "pentest", icon: "target", path: "/pentest" },
  aiShield: { id: "aiShield", icon: "shield", path: "/ai-shield" },
  aiDefense: { id: "aiDefense", icon: "bot", path: "/ai-defense" },
  aiEvents: { id: "aiEvents", icon: "alert", path: "/ai-defense/events" },
  aiAssets: { id: "aiAssets", icon: "layers", path: "/ai-defense/assets" },
  learning: { id: "learning", icon: "layers", path: "/learning", planned: true },
  lab: { id: "lab", icon: "grid", path: "/lab" },
  agents: { id: "agents", icon: "bot", path: "/agents" },
  soar: { id: "soar", icon: "terminal", path: "/automation" },
  malware: { id: "malware", icon: "alert", path: "/malware" },
  assessment: { id: "assessment", icon: "activity", path: "/assessment" },
  controlAudit: { id: "controlAudit", icon: "shield", path: "/control-audit" },
  redteamAi: { id: "redteamAi", icon: "bot", path: "/redteam-ai" },
  aiRedteam: { id: "aiRedteam", icon: "shield", path: "/ai-redteam" },
} satisfies Record<NavId, NavEntry>;

export const navEntries: Record<NavId, NavEntry> = entries;
