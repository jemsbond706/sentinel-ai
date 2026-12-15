import type { Technique } from "../secops-copy";

type Severity = "critical" | "high" | "medium" | "low";
export type DeviceProblem = { device: string | null; subject: string | null; name: string; severity: Severity; since: string };
export type SecuritySummary = {
  generated_at: string;
  posture: { score: number; grade: "good" | "fair" | "poor"; factors: { key: string; count: number; penalty: number }[] };
  counts: Record<string, number>;
  events: { per_second: number; last_5_minutes: number; last_24_hours: number; by_hour: { hour: string; events: number }[]; sources: number };
  mttd: { seconds: number | null; incidents: number };
  services: Record<string, DeviceProblem[]>;
  resources: Record<string, DeviceProblem[]>;
  risk_matrix: { asset_id: string; name: string; address: string | null; critical: number; high: number; medium: number; low: number; kev: boolean }[];
  unassigned_vulns: number;
};
export type Mitre = { tactics: { id: string; name: string }[]; techniques: Technique[] };
export type StreamEvent = {
  id: number; occurred_at: string; family: "attack" | "system"; category: string; state: string | null; severity: Severity;
  name: string; subject: string | null; device: string | null; src_ip: string | null; source: string | null; repeats: number;
};
export type AgentOverview = {
  proposals: { id: string; kind: string; target: string; reason: string; state: string; created_at: string; incident_ref: string | null }[];
  incidents: { id: string; ref: string; title: string; severity: Severity; status: string; created_at: string }[];
  analyzer: { online: boolean; heartbeat_at: string | null; processed: number };
};
export type WebScans = {
  scans: { id: string; system_id: string; system_name: string; target_url: string; state: string; requested_at: string; finished_at: string | null; counts: Record<string, number> | null }[];
  systems: { id: string; name: string }[];
  scanner: { online: boolean; zap_version: string | null };
};
export type AiStatus = {
  provider: string; reachable: boolean; error: string | null; version: string | null;
  selected: { chat: string; embedding: string }; checks: { chat: string; embedding: string };
};

/** Hourly counts for the last 24 h, oldest first, from sparse hour buckets. */
export function hourly(rows: { hour: string; events: number }[], now: number): number[] {
  const end = Math.floor(now / 3600000);
  const out = new Array<number>(24).fill(0);
  for (const row of rows) {
    const index = 23 - (end - Math.floor(Date.parse(row.hour) / 3600000));
    if (index >= 0 && index < 24) out[index] += row.events;
  }
  return out;
}
