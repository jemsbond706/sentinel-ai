import type { AlertRow, Asset, Monitoring } from "./api";

// Pure derivations from backend rows. No value here is invented: when the inputs cannot
// support a number the function returns null so the UI can show an explicit empty state.

export function summarizeAssets(assets: Pick<Asset, "kind" | "reachable">[]) {
  let up = 0, down = 0, unknown = 0;
  const byKind: Record<string, number> = {};
  for (const asset of assets) {
    if (asset.reachable === true) up += 1;
    else if (asset.reachable === false) down += 1;
    else unknown += 1;
    byKind[asset.kind] = (byKind[asset.kind] ?? 0) + 1;
  }
  return { total: assets.length, up, down, unknown, byKind };
}

/** Share of devices that answered their latest check. Unchecked devices are excluded, not counted as healthy. */
export function healthScore({ up, down }: { up: number; down: number }): number | null {
  const checked = up + down;
  return checked === 0 ? null : Math.round((up / checked) * 100);
}

export type HealthBand = "healthy" | "attention" | "critical" | "unknown";
export function healthBand(score: number | null): HealthBand {
  if (score === null) return "unknown";
  return score >= 95 ? "healthy" : score >= 70 ? "attention" : "critical";
}

const mean = (values: number[]) =>
  values.length ? values.reduce((total, value) => total + value, 0) / values.length : null;

export function summarizeAlerts(alerts: AlertRow[], now: number, hours = 24) {
  const open = alerts.filter((alert) => !alert.resolved_at);
  const acknowledgedOpen = open.filter((alert) => alert.acknowledged_at).length;
  const ack = alerts.flatMap((alert) =>
    alert.acknowledged_at ? [Date.parse(alert.acknowledged_at) - Date.parse(alert.opened_at)] : []);
  const recover = alerts.flatMap((alert) =>
    alert.resolved_at ? [Date.parse(alert.resolved_at) - Date.parse(alert.opened_at)] : []);
  const buckets = Array.from({ length: hours }, () => 0);
  for (const alert of alerts) {
    const age = Math.floor((now - Date.parse(alert.opened_at)) / 3_600_000);
    if (age >= 0 && age < hours) buckets[hours - 1 - age] += 1;
  }
  return {
    total: alerts.length,
    open: open.length,
    unacknowledged: open.length - acknowledgedOpen,
    acknowledgedOpen,
    resolved: alerts.length - open.length,
    meanTimeToAcknowledgeMs: mean(ack.filter((value) => value >= 0)),
    meanTimeToRecoverMs: mean(recover.filter((value) => value >= 0)),
    byHour: buckets,
  };
}

export type Freshness = "disabled" | "waiting" | "fresh" | "stale";
export function scheduleFreshness(schedule: Monitoring["schedule"], now: number): Freshness {
  if (!schedule || !schedule.enabled) return "disabled";
  if (!schedule.last_run) return "waiting";
  const late = now - Date.parse(schedule.last_run);
  return late > schedule.interval_seconds * 3000 + 5000 ? "stale" : "fresh";
}

export function latencyStats(rows: { latency_ms: number | null }[]) {
  const values = rows.flatMap((row) => (row.latency_ms === null ? [] : [row.latency_ms]));
  if (!values.length) return null;
  return { count: values.length, mean: mean(values) as number, max: Math.max(...values) };
}

export function formatDuration(ms: number | null, units: { s: string; m: string; h: string; d: string }) {
  if (ms === null) return "—";
  const seconds = Math.max(0, Math.round(ms / 1000));
  if (seconds < 60) return `${seconds} ${units.s}`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} ${units.m}`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} ${units.h}`;
  return `${Math.round(seconds / 86400)} ${units.d}`;
}

/** Layered layout for small topology previews: roots (never a link target) on level 0, then BFS depth. */
export function layerGraph(nodeIds: string[], links: { source: string; target: string }[]) {
  const targets = new Set(links.map((link) => link.target));
  const depth = new Map<string, number>();
  const queue = nodeIds.filter((id) => !targets.has(id));
  for (const id of queue) depth.set(id, 0);
  for (let index = 0; index < queue.length; index += 1) {
    const current = queue[index];
    for (const link of links) {
      if (link.source === current && !depth.has(link.target)) {
        depth.set(link.target, (depth.get(current) ?? 0) + 1);
        queue.push(link.target);
      }
    }
  }
  for (const id of nodeIds) if (!depth.has(id)) depth.set(id, 0);
  const levels: string[][] = [];
  for (const id of nodeIds) (levels[depth.get(id) ?? 0] ??= []).push(id);
  return levels.map((level) => level ?? []);
}
