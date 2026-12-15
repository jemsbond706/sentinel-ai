import type { LogEvent } from "../logs-copy";
import type { IncidentStats, VulnStats } from "../secops-copy";
import type { Receiver, SyslogSource } from "../syslog-copy";
import {
  isOk, load, loadAccess, loadAlerts, loadAssets, loadCollector, loadHistory, loadMonitoring, loadTopology,
  type Loaded, type Sample,
} from "../api";
import type { AgentOverview, AiStatus, Mitre, SecuritySummary, StreamEvent, WebScans } from "./security-types";
import type { Mode } from "../preferences";
import { healthBand, healthScore, latencyStats, scheduleFreshness, summarizeAlerts, summarizeAssets } from "../metrics";

const none = Promise.resolve(null);

export async function loadDashboard({ history = false, topology = false, mode = "easy" }: { history?: boolean; topology?: boolean; mode?: Mode } = {}) {
  // Security data every mode shows; the heavier lists only where a widget uses them.
  const securityLoads = Promise.all([
    load<SecuritySummary>("/dashboard/security"),
    mode === "expert" ? load<Mitre>("/mitre") : none,
    mode === "expert" ? load<{ events: StreamEvent[] }>("/siem/events?limit=8") : none,
    mode === "easy" ? none : load<AgentOverview>("/agent"),
    mode === "easy" ? load<WebScans>("/webscans?limit=30") : none,
    mode === "professional" ? load<AiStatus>("/ai/status") : none,
  ]);
  const [access, assets, monitoring, alerts, collector, graph, auth, syslog, incidents, vulns] = await Promise.all([
    loadAccess(), loadAssets(), loadMonitoring(), loadAlerts(), loadCollector(),
    topology ? loadTopology() : Promise.resolve(null),
    // Expert view: real sign-in events from the organization's activity log.
    topology ? load<{ events: LogEvent[] }>("/activity?category=auth&limit=8") : Promise.resolve(null),
    topology ? load<{ sources: SyslogSource[]; receiver: Receiver }>("/syslog/sources") : Promise.resolve(null),
    topology ? load<{ stats: IncidentStats }>("/incidents?limit=1") : Promise.resolve(null),
    topology ? load<{ stats: VulnStats }>("/vulnerabilities?limit=1") : Promise.resolve(null),
  ]);
  const [security, mitre, stream, agent, webscans, ai] = await securityLoads;
  const now = Date.now();
  const assetSummary = isOk(assets) ? summarizeAssets(assets.data) : null;
  const alertSummary = isOk(alerts) ? summarizeAlerts(alerts.data, now) : null;
  const score = assetSummary ? healthScore(assetSummary) : null;
  const monitored = isOk(monitoring) ? monitoring.data.assets : [];
  const histories: Record<string, Loaded<Sample[]>> = {};
  if (history && isOk(monitoring)) {
    // One bounded fan-out: the 8 most relevant monitored devices (down first) get a latency history.
    const pick = [...monitoring.data.assets].sort((a, b) => Number(a.reachable !== false) - Number(b.reachable !== false)).slice(0, 8);
    const loaded = await Promise.all(pick.map((asset) => loadHistory(asset.id)));
    pick.forEach((asset, index) => { histories[asset.id] = loaded[index]; });
  }
  return {
    now, access, assets, monitoring, alerts, collector, graph, auth, syslog, incidents, vulns, histories,
    security, mitre, stream, agent, webscans, ai,
    assetSummary, alertSummary, score, band: healthBand(score),
    freshness: isOk(monitoring) ? scheduleFreshness(monitoring.data.schedule, now) : null,
    latency: latencyStats(monitored),
    /** True when the backend itself marks the data as simulated: such data must be labelled synthetic. */
    synthetic: isOk(monitoring) ? monitoring.data.synthetic : isOk(assets) ? assets.data.some((a) => a.simulated) : true,
    partial: isOk(assets) && assets.data.length >= 100,
  };
}
export type Dashboard = Awaited<ReturnType<typeof loadDashboard>>;
