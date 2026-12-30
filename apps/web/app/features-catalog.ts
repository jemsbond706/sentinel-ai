import type { NavId } from "./shell/nav";

// Optional modules an administrator can switch off, grouped by zone. Keys are navigation ids, so
// the shell hides a disabled module directly. Core modules (overview, status, alerts, assets,
// incidents, SIEM) are deliberately absent. Keep in step with apps/api/sentinel_api/features.py.
export const FEATURE_KEYS = [
  "topology",
  "threatMap", "hunting", "malware", "defense", "mitre", "learning", "integrations",
  "redteamAi", "aiRedteam", "webscan", "pentest", "lab",
  "knowledge", "aiModels", "aiShield",
] as const satisfies readonly NavId[];

export type FeatureKey = (typeof FEATURE_KEYS)[number];
export type FeatureZone = "system" | "blue" | "red" | "ai";

export const FEATURE_ZONE: Record<FeatureKey, FeatureZone> = {
  topology: "system",
  threatMap: "blue", hunting: "blue", malware: "blue", defense: "blue", mitre: "blue", learning: "blue", integrations: "blue",
  redteamAi: "red", aiRedteam: "red", webscan: "red", pentest: "red", lab: "red",
  knowledge: "ai", aiModels: "ai", aiShield: "ai",
};

/** Zones in display order, each with the feature keys that belong to it. */
export const FEATURE_GROUPS: { zone: FeatureZone; keys: FeatureKey[] }[] = (["system", "blue", "red", "ai"] as const).map(
  (zone) => ({ zone, keys: FEATURE_KEYS.filter((key) => FEATURE_ZONE[key] === zone) }),
);
