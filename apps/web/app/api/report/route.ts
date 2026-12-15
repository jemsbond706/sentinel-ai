import { NextResponse } from "next/server";
import { isOk, loadAlerts, loadAssets, loadMonitoring } from "../../api";
import { healthScore, summarizeAlerts, summarizeAssets } from "../../metrics";
import { isLocale } from "../../messages";
import { copy } from "../../ui-copy";

// One-click status report built only from the caller's own organization data.
export async function GET(request: Request) {
  const requested = new URL(request.url).searchParams.get("locale") ?? "";
  const locale = isLocale(requested) ? requested : "en";
  const r = copy[locale].report;
  const [assets, alerts, monitoring] = await Promise.all([loadAssets(), loadAlerts(), loadMonitoring()]);
  if (assets.state === "unauthorized") return new NextResponse(null, { status: 401, headers: { "Cache-Control": "no-store" } });
  if (!isOk(assets) || !isOk(alerts)) return new NextResponse(r.failed, { status: 502, headers: { "Cache-Control": "no-store" } });

  const now = Date.now();
  const summary = summarizeAssets(assets.data);
  const score = healthScore(summary);
  const alertSummary = summarizeAlerts(alerts.data, now);
  const synthetic = isOk(monitoring) ? monitoring.data.synthetic : assets.data.some((asset) => asset.simulated);
  const state = (reachable: boolean | null) => (reachable === null ? r.unknown : reachable ? r.up : r.down);
  const lines = [
    `# ${r.title}`, "",
    `${r.generated}: ${new Date(now).toISOString()}`,
    synthetic ? `> ${r.synthetic}` : "",
    "", `## ${r.summary}`, "",
    `- ${r.score}: ${score === null ? "—" : score + "%"} (${r.scoreNote})`,
    `- ${r.devices}: ${summary.total} (${r.up}: ${summary.up}, ${r.down}: ${summary.down}, ${r.unknown}: ${summary.unknown})`,
    `- ${r.openAlerts}: ${alertSummary.open}`,
    "", `## ${r.deviceList}`, "",
    ...assets.data.map((asset) => `- ${asset.name} (${asset.address}) — ${state(asset.reachable)}`),
    "", `## ${r.alertList}`, "",
    ...(alerts.data.length
      ? alerts.data.slice(0, 50).map((alert) => `- ${alert.device_name} — ${r.opened} ${alert.opened_at}${alert.resolved_at ? ` — ${r.resolved} ${alert.resolved_at}` : alert.acknowledged_at ? ` — ${r.acknowledged}` : ""}`)
      : [r.none]),
    "", `---`, r.footer, "",
  ];
  return new NextResponse(lines.join("\n"), {
    headers: {
      "Content-Type": "text/markdown; charset=utf-8",
      "Content-Disposition": `attachment; filename="sentinel-report-${new Date(now).toISOString().slice(0, 10)}.md"`,
      "Cache-Control": "no-store",
    },
  });
}
