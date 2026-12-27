import { AlertLink } from "../monitoring/AlertLink";
import Link from "next/link";
import { isOk } from "../api";
import { formatDuration } from "../metrics";
import type { Locale } from "../messages";
import { Bar, Donut, Sparkline, StatusGrid, TimeBars } from "../viz/Charts";
import { copy } from "../ui-copy";
import { inventoryCopy } from "../inventory";
import type { Dashboard } from "./data";
import { Frame } from "./Frame";
import { dashboardCopy } from "../dashboard-copy";
import { EventsWidget, FindingsWidget, ResourcesWidget, ServicesWidget } from "./SecurityWidgets";
import { Kpi, Widget, formatTime } from "./Widget";

export function ProDashboard({ locale, d }: { locale: Locale; d: Dashboard }) {
  const t = copy[locale];
  const p = t.pro;
  const inv = inventoryCopy[locale];
  const kind = d.synthetic ? "synthetic" : "live";
  const a = d.assetSummary;
  const al = d.alertSummary;
  const monitoring = isOk(d.monitoring) ? d.monitoring.data : null;
  const age = (iso: string) => t.dash.ago.replace("{age}", formatDuration(d.now - Date.parse(iso), t.units));
  const assetState = isOk(d.assets) ? (a && a.total === 0 ? "empty" : d.partial ? "partial" : "ok") : d.assets.state;
  const kinds = a ? Object.entries(a.byKind).sort((x, y) => y[1] - x[1]) : [];
  const topKind = kinds[0]?.[1] ?? 0;
  const openAlerts = isOk(d.alerts) ? d.alerts.data.filter((alert) => !alert.resolved_at) : [];
  const collector = isOk(d.collector) ? d.collector.data : null;
  const rows = isOk(d.assets) ? d.assets.data : [];
  const live = (id: string) => monitoring?.assets.find((asset) => asset.id === id);
  const series = (id: string) => {
    const history = d.histories[id];
    return history && isOk(history)
      ? history.data.filter((sample) => sample.scheduled).slice(0, 30).reverse().map((sample) => sample.latency_ms)
      : [];
  };
  const stateOf = (reachable: boolean | null) => (reachable === null ? "unknown" : reachable ? "up" : "down");

  return (
    <Frame locale={locale} mode="professional" title={p.title} intro={p.intro} synthetic={d.synthetic} help={p.help}>
      <dl className="kpis dense">
        <Kpi label={p.devices} value={a?.total ?? "—"} hint={d.partial ? p.firstHundred : undefined} kind={kind} />
        <Kpi label={t.dash.up} value={a?.up ?? "—"} tone="healthy" kind={kind} />
        <Kpi label={t.dash.down} value={a?.down ?? "—"} tone={a && a.down > 0 ? "critical" : "neutral"} kind={kind} />
        <Kpi label={t.dash.unknown} value={a?.unknown ?? "—"} tone="muted" kind={kind} />
        <Kpi label={p.openAlerts} value={al?.open ?? "—"} tone={al && al.open > 0 ? "high" : "healthy"} kind={kind} />
        <Kpi label={p.latencyMean} value={d.latency ? `${Math.round(d.latency.mean)} ms` : "—"}
          hint={d.latency ? `${p.max} ${d.latency.max} ms` : p.noLatency} kind={kind} />
        <Kpi label={p.schedule} value={d.freshness ? p.freshness[d.freshness] : "—"} kind={kind}
          tone={d.freshness === "stale" ? "high" : d.freshness === "fresh" ? "healthy" : "muted"}
          hint={monitoring?.schedule?.enabled ? `${monitoring.schedule.interval_seconds} s` : undefined} />
        <Kpi label={p.collector} value={collector ? (collector.enabled ? p.collectorOn : p.collectorOff) : "—"}
          hint={collector ? p.collectorMode : undefined} tone="muted" kind="synthetic" />
      </dl>

      <div className="grid">
        <Widget locale={locale} id="devices" title={p.deviceTable} kind={kind} source={t.dash.sourceInventory}
          at={isOk(d.assets) ? d.assets.at : undefined} span={8} state={assetState}
          actions={<Link className="btn small" href={`/${locale}/assets`}>{p.openInventory}</Link>}>
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>{inv.name}</th><th>{inv.address}</th><th>{inv.kind}</th><th>{inv.status}</th><th>{p.latency}</th><th>{p.trend}</th></tr></thead>
              <tbody>
                {rows.slice(0, 12).map((row) => {
                  const values = series(row.id);
                  const state = stateOf(row.reachable);
                  const latest = live(row.id)?.latency_ms;
                  return (
                    <tr key={row.id}>
                      <td><Link href={`/${locale}/assets?asset=${row.id}`}>{row.name}</Link></td>
                      <td><code>{row.address}</code></td>
                      <td>{inv.kinds[row.kind as keyof typeof inv.kinds] ?? row.kind}</td>
                      <td><span className={`device-status ${state}`}>{inv[state]}</span></td>
                      <td className="num">{latest == null ? "—" : `${latest} ms`}</td>
                      <td>{values.length > 1
                        ? <Sparkline values={values} label={`${row.name} ${p.latency}`} unit=" ms" />
                        : <span className="muted small">{p.noHistory}</span>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {rows.length > 12 && <p className="muted small">{p.showing.replace("{n}", "12").replace("{total}", String(rows.length))}</p>}
        </Widget>

        <Widget locale={locale} title={p.availability} kind={kind} source={t.dash.sourceInventory}
          at={isOk(d.assets) ? d.assets.at : undefined} span={4} state={assetState}>
          <StatusGrid label={p.availability} cells={rows.map((row) => ({
            key: row.id, label: `${row.name}: ${inv[stateOf(row.reachable)]}`, state: stateOf(row.reachable),
          }))} />
          <ul className="legend inline" role="list">
            <li><i className="s-up" aria-hidden="true" />{t.dash.up}<b>{a?.up ?? 0}</b></li>
            <li><i className="s-down" aria-hidden="true" />{t.dash.down}<b>{a?.down ?? 0}</b></li>
            <li><i className="s-unknown" aria-hidden="true" />{t.dash.unknown}<b>{a?.unknown ?? 0}</b></li>
          </ul>
        </Widget>

        <Widget locale={locale} id="alerts" title={p.alerts} kind={kind} source={t.dash.sourceAlerts}
          at={isOk(d.alerts) ? d.alerts.at : undefined} span={6}
          state={isOk(d.alerts) ? (d.alerts.data.length === 0 ? "empty" : "ok") : d.alerts.state}
          actions={<Link className="btn small" href={`/${locale}/monitoring`}>{p.openMonitoring}</Link>}>
          <TimeBars values={al?.byHour ?? []} label={p.alertsPerHour}
            first={t.dash.hoursAgo.replace("{n}", "24")} last={t.dash.now} empty={p.noRecentAlerts} />
          <ul className="alert-list" role="list">
            {openAlerts.slice(0, 5).map((alert) => (
              <li key={alert.id}>
                <span className={`pill ${alert.acknowledged_at ? "ack" : "open"}`}>{alert.acknowledged_at ? p.ack : p.open}</span>
                <AlertLink locale={locale} row={{ id: alert.id, asset_id: null }}>{alert.device_name}</AlertLink>
                <span className="muted small">{age(alert.opened_at)}</span>
              </li>
            ))}
          </ul>
        </Widget>

        <Widget locale={locale} title={p.byKind} kind={kind} source={t.dash.sourceInventory} span={3} state={assetState}>
          <ul className="bars" role="list">
            {kinds.map(([name, count]) => (
              <li key={name}>
                <span>{inv.kinds[name as keyof typeof inv.kinds] ?? name}</span>
                <Bar value={count} max={topKind} label={`${name}: ${count}`} />
                <b>{count}</b>
              </li>
            ))}
          </ul>
        </Widget>

        <Widget locale={locale} title={p.alertStates} kind={kind} span={3}
          state={isOk(d.alerts) ? (d.alerts.data.length ? "ok" : "empty") : d.alerts.state}>
          <Donut label={p.alertStates} slices={[
            { key: "open", label: p.open, value: al?.unacknowledged ?? 0, tone: "high" },
            { key: "ack", label: p.ack, value: al?.acknowledgedOpen ?? 0, tone: "medium" },
            { key: "res", label: p.resolved, value: al?.resolved ?? 0, tone: "healthy" },
          ]} />
          <p className="muted small">{p.noSeverity}</p>
        </Widget>

        <Widget locale={locale} title={p.collectorTitle} kind="synthetic" source={t.dash.sourceCollector}
          at={isOk(d.collector) ? d.collector.at : undefined} span={6}
          state={isOk(d.collector) ? (collector && collector.devices.length ? "ok" : "empty") : d.collector.state}
          note={p.collectorNote}>
          <ul className="alert-list" role="list">
            {collector?.devices.map((device) => (
              <li key={device.address}>
                <span className={`pill ${device.error ? "open" : "ack"}`}>{device.protocol ? device.protocol.toUpperCase() : "—"}</span>
                <span>{device.name}</span>
                <span className="muted small">{device.error ?? (device.observed_at ? formatTime(device.observed_at, locale) : p.noSample)}</span>
              </li>
            ))}
          </ul>
        </Widget>

        <ResourcesWidget locale={locale} d={d} span={6} />
        <EventsWidget locale={locale} d={d} span={4} />
        <ServicesWidget locale={locale} d={d} span={4} />
        <FindingsWidget locale={locale} d={d} span={4} title={dashboardCopy[locale].aiDiag} withAi />
      </div>
    </Frame>
  );
}
