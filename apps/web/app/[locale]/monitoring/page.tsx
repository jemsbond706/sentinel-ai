import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { CollectorPanel, type Collector } from "../../collector-panel";
import { InventoryShell } from "../../inventory-chrome";
import { inventoryCopy, status } from "../../inventory";
import { isLocale } from "../../messages";
import { acknowledgeAlert, scheduleMonitoring } from "../../monitoring-actions";
import { monitoringCopy } from "../../monitoring-copy";
import { MonitoringRefresh } from "../../monitoring-refresh";
import { inventoryRequest } from "../../session";
import { Submit } from "../../submit";

type Overview = {
  role: "admin" | "viewer";
  schedule: { enabled: boolean; interval_seconds: number; last_run: string | null; next_run: string } | null;
  assets: { id: string; name: string; address: string; reachable: boolean | null; latency_ms: number | null }[];
};
type Alert = {
  id: string; device_name: string; opened_at: string; acknowledged_at: string | null; resolved_at: string | null;
};
type AlertEvent = { kind: keyof (typeof monitoringCopy)["en"]["event"]; occurred_at: string };

export default async function Monitoring({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const query = await searchParams;
  const selected = typeof query.alert === "string" && /^[0-9a-f-]{36}$/i.test(query.alert) ? query.alert : null;
  const [overviewResponse, alertsResponse, eventResponse, collectorResponse] = await Promise.all([
    inventoryRequest("/monitoring"), inventoryRequest("/monitoring/alerts"),
    selected ? inventoryRequest(`/monitoring/alerts/${selected}/events`) : null,
    inventoryRequest("/collector"),
  ]);
  if (overviewResponse?.status === 401 || overviewResponse === null) {
    const session = await import("../../session").then(({ currentSession }) => currentSession());
    if (!session) redirect(`/${locale}/sign-in`);
  }
  const t = monitoringCopy[locale];
  const inventory = inventoryCopy[locale];
  const view: Overview | null = overviewResponse?.ok ? await overviewResponse.json() : null;
  const collector: Collector | null = collectorResponse?.ok ? await collectorResponse.json() : null;
  const alerts: Alert[] | null = alertsResponse?.ok ? await alertsResponse.json() : null;
  const events: AlertEvent[] | null = eventResponse?.ok ? await eventResponse.json() : null;
  const format = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "medium", timeZone: "UTC" });
  const time = (value: string | null | undefined) => value ? format.format(new Date(value)) + " UTC" : "—";

  return (
    <InventoryShell locale={locale} area="monitoring">
      <div className="inventory-pages"><MonitoringRefresh label={t.refresh} pending={t.loading} /></div>
      {(query.result === "error" || !view || !alerts || !collector || (selected && !events)) && <p className="error" role="alert">{t.error}</p>}
      {query.result === "saved" && <p className="panel" role="status">{t.saved}</p>}
      {query.result === "acknowledged" && <p className="panel" role="status">{t.acknowledged}</p>}
      <section className="panel inventory-panel monitoring-guide" aria-labelledby="monitoring-real">
        <h2 id="monitoring-real">{t.real.title}</h2>
        <p className="muted">{t.real.text}</p>
        <ol className="guide-steps" role="list">
          <li><Link href={`/${locale}/assets`}>{t.real.inventory}</Link><span>{t.real.steps[0]}</span></li>
          <li><Link href={`/${locale}/scope`}>{t.real.scope}</Link><span>{t.real.steps[1]}</span></li>
          <li><Link href={`/${locale}/collectors`}>{t.real.collectors}</Link><span>{t.real.steps[2]}</span></li>
        </ol>
      </section>
      {view && <>
        <section className="panel inventory-panel">
          <h2>{t.schedule}</h2>
          <p>{view.schedule?.enabled ? t.enabled : t.paused}</p>
          <p>{t.last} · {time(view.schedule?.last_run)}</p>
          {view.schedule?.enabled && <p>{t.next} · {time(view.schedule.next_run)}</p>}
          {view.role === "admin" && <form className="inventory-form" action={scheduleMonitoring.bind(null, locale)}>
            <label className="monitoring-toggle"><input type="checkbox" name="enabled" defaultChecked={view.schedule?.enabled} /> {t.enabled}</label>
            <label>{t.interval}<input type="number" name="interval" min={5} max={3600} required defaultValue={view.schedule?.interval_seconds ?? 60} /></label>
            <Submit label={t.save} pending={t.loading} />
          </form>}
        </section>
        <section className="panel inventory-panel">
          <h2>{t.devices}</h2>
          {!view.assets.length ? <p>{t.emptyDevices}</p> : <ul className="device-list" role="list">
            {view.assets.map(asset => <li key={asset.id}>
              <Link href={`/${locale}/assets?asset=${asset.id}`}>{asset.name}</Link>
              <code>{asset.address}</code>
              <span className={`device-status ${status(asset.reachable)}`}>{asset.reachable === null ? t.waiting : inventory[status(asset.reachable)]}</span>
              <span>{asset.latency_ms === null ? "—" : `${asset.latency_ms} ms`}</span>
            </li>)}
          </ul>}
        </section>
      </>}
      {collector && <CollectorPanel locale={locale} collector={collector} time={time} scheduled={Boolean(view?.schedule?.enabled)} />}
      {alerts && <section className="panel inventory-panel">
        <h2>{t.alerts}</h2>
        {!alerts.length ? <p>{t.emptyAlerts}</p> : <ul className="device-list" role="list">
          {alerts.map(alert => <li key={alert.id}>
            <strong>{alert.device_name}</strong>
            <time dateTime={alert.opened_at}>{time(alert.opened_at)}</time>
            <span>{alert.resolved_at ? t.resolved : alert.acknowledged_at ? t.acknowledged : t.open}</span>
            <div className="monitoring-actions">
              <Link href={`/${locale}/monitoring?alert=${alert.id}`}>{t.events}</Link>
              {view?.role === "admin" && <Link href={`/${locale}/incidents?alert=${alert.id}#new`}>{t.incident}</Link>}
              {view?.role === "admin" && !alert.acknowledged_at && !alert.resolved_at &&
                <form action={acknowledgeAlert.bind(null, locale, alert.id)}>
                  <Submit label={t.ack} pending={t.loading} />
                </form>}
            </div>
          </li>)}
        </ul>}
        {events && <><h3>{t.events}</h3><ul>
          {events.map((event, index) => <li key={index}>
            {t.event[event.kind]} · <time dateTime={event.occurred_at}>{time(event.occurred_at)}</time>
          </li>)}
        </ul></>}
      </section>}
    </InventoryShell>
  );
}
