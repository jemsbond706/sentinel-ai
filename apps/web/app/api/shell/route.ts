import { NextResponse } from "next/server";
import { openAlerts } from "../../alert-rows";
import { isOk, loadAlerts, platformHealth } from "../../api";
import { references } from "../../monitoring/navigation";
import { sessionScope } from "../../session";

// The shell stays mounted while a person moves between pages, so it asks for its own two live facts:
// is the platform healthy, and which alerts are open.
export async function GET(request: Request) {
  const headers = { "Cache-Control": "no-store" };
  const scope = await sessionScope() ?? "anonymous";
  if (request.headers.get("X-Session-Scope") !== scope) return NextResponse.json({ scope }, { status: 409, headers });
  const [health, alerts] = await Promise.all([platformHealth(), loadAlerts()]);
  const open = isOk(alerts) ? openAlerts(alerts.data) : null;
  const links = await references("monitoring", open?.slice(0, 8).map((row) => row.id) ?? []);
  return NextResponse.json({
    api: health.api, down: Object.entries(health.checks).filter(([, value]) => value === "down").map(([name]) => name),
    count: open?.length ?? 0, now: Date.now(),
    alerts: open?.slice(0, 8).map((row) => ({ id: row.id, reference: links[row.id], name: row.device_name, acknowledged: Boolean(row.acknowledged_at), opened_at: row.opened_at })) ?? null,
  }, { headers });
}
