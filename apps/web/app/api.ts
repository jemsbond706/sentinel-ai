import { cache } from "react";
import { alertRows, type AlertRow } from "./alert-rows";
import { hasSessionCookie, inventoryRequest } from "./session";

/** Every widget renders from one of these. Nothing is ever substituted with invented values. */
export type Loaded<T> =
  | { state: "ok"; data: T; at: number }
  | { state: "unauthorized" | "forbidden" | "error" | "offline"; at: number };

export type Ok<T> = Extract<Loaded<T>, { state: "ok" }>;
export const isOk = <T,>(value: Loaded<T>): value is Ok<T> => value.state === "ok";

/** GET a backend JSON resource with the caller's own session. Deduplicated per request. */
export const load = cache(async <T,>(path: string): Promise<Loaded<T>> => {
  const at = Date.now();
  if (!(await hasSessionCookie())) return { state: "unauthorized", at };
  const response = await inventoryRequest(path);
  if (!response) return { state: "offline", at };
  if (response.status === 401) return { state: "unauthorized", at };
  if (response.status === 403) return { state: "forbidden", at };
  if (!response.ok) return { state: "error", at };
  try {
    return { state: "ok", data: (await response.json()) as T, at };
  } catch {
    return { state: "error", at };
  }
});

export type Health = { api: "up" | "degraded" | "down"; checks: Record<string, "up" | "down">; at: number };

/** Public readiness probe of the API (no credentials involved). */
export const platformHealth = cache(async (): Promise<Health> => {
  const at = Date.now();
  const base = process.env.SENTINEL_API_URL ?? "http://127.0.0.1:8000";
  try {
    const response = await fetch(base + "/health/ready", { cache: "no-store", signal: AbortSignal.timeout(2500) });
    const body = (await response.json()) as { checks?: Record<string, "up" | "down"> };
    return { api: response.ok ? "up" : "degraded", checks: body.checks ?? {}, at };
  } catch {
    return { api: "down", checks: {}, at };
  }
});

export type Asset = {
  id: string; name: string; address: string; kind: string; reachable: boolean | null; simulated: boolean;
};
export type MonitoringAsset = {
  id: string; name: string; address: string; reachable: boolean | null; latency_ms: number | null; observed_at: string | null;
};
export type Monitoring = {
  synthetic: boolean; role: "admin" | "viewer";
  schedule: { enabled: boolean; interval_seconds: number; last_run: string | null; next_run: string } | null;
  assets: MonitoringAsset[];
};
export type { AlertRow } from "./alert-rows";
export type Sample = { observed_at: string; reachable: boolean; latency_ms: number | null; scheduled: boolean };
export type CollectorStatus = {
  mode: "mock"; role: "admin" | "viewer"; enabled: boolean;
  targets: { address: string; protocol: "icmp" | "snmpv3" }[];
  devices: { name: string; address: string; protocol: "icmp" | "snmpv3" | null; observed_at: string | null; reachable: boolean | null; error: string | null }[];
};
export type Topology = { nodes: Asset[]; links: { source: string; target: string }[]; simulated: boolean };
export type Access = { role: "admin" | "viewer" };

export const loadAssets = () => load<Asset[]>("/assets?limit=100");
export const loadMonitoring = () => load<Monitoring>("/monitoring");
/** The alert list is read by the shell of every page, so its shape is checked here once: a 200 answer that is
 * not a list of alerts (not a list, or a list with a row that is not an alert) is an error of this source. It
 * is never turned into a shorter or an empty list. Same single request (`load` is deduplicated per path). */
export const loadAlerts = cache(async (): Promise<Loaded<AlertRow[]>> => {
  const loaded = await load<unknown>("/monitoring/alerts?limit=100");
  if (loaded.state !== "ok") return loaded;
  const rows = alertRows(loaded.data);
  return rows ? { state: "ok", data: rows, at: loaded.at } : { state: "error", at: loaded.at };
});
export const loadCollector = () => load<CollectorStatus>("/collector");
export const loadTopology = () => load<Topology>("/topology");
export const loadAccess = () => load<Access>("/inventory/access");
export const loadHistory = (id: string) => load<Sample[]>(`/assets/${id}/history`);
