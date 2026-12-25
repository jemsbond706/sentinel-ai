import { AlertLink } from "../monitoring/AlertLink";
import Link from "next/link";
import { isOk } from "../api";
import { formatDuration } from "../metrics";
import type { Locale } from "../messages";
import { Donut, StatusGrid, TimeBars } from "../viz/Charts";
import { copy } from "../ui-copy";
import { inventoryCopy } from "../inventory";
import type { Dashboard } from "./data";
import { Frame } from "./Frame";
import { MiniTopology } from "./MiniTopology";
import { dashboardCopy } from "../dashboard-copy";
import { EventsWidget, FindingsWidget, MitreWidget, RiskWidget, SecurityKpis, StreamWidget } from "./SecurityWidgets";
import { Kpi, Unavailable, Widget, formatTime } from "./Widget";

export function ExpertDashboard({ locale, d }: { locale: Locale; d: Dashboard }) {
  const t = copy[locale];
  const x = t.expert;
  const inv = inventoryCopy[locale];
  const kind = d.synthetic ? "synthetic" : "live";
  const a = d.assetSummary;
  const al = d.alertSummary;
  const na = t.dash.na;
  const units = t.units;
  const rows = isOk(d.assets) ? d.assets.data : [];
  const alerts = isOk(d.alerts) ? d.alerts.data : [];
  const queue = [...alerts].sort((l, r) => Number(Boolean(l.resolved_at)) - Number(Boolean(r.resolved_at)) || Date.parse(r.opened_at) - Date.parse(l.opened_at)).slice(0, 8);
  const collector = isOk(d.collector) ? d.collector.data : null;
  const graph = d.graph && isOk(d.graph) ? d.graph.data : null;
  const checked = a ? a.up + a.down : 0;
  const stateOf = (reachable: boolean | null) => (reachable === null ? "unknown" : reachable ? "up" : "down");
  const assetState = isOk(d.assets) ? (a && a.total === 0 ? "empty" : d.partial ? "partial" : "ok") : d.assets.state;
  const alertState = isOk(d.alerts) ? (alerts.length === 0 ? "empty" : "ok") : d.alerts.state;

  return (
    <Frame locale={locale} mode="expert" title={x.title} intro={x.intro} synthetic={d.synthetic} help={x.help}>
      <dl className="kpis dense expert-kpis">
        <SecurityKpis locale={locale} d={d} />
        <Kpi label={x.assets} value={a?.total ?? "—"} kind={kind} hint={d.partial ? t.pro.firstHundred : undefined} />
        <Kpi label={t.dash.up} value={a?.up ?? "—"} tone="healthy" kind={kind} />
        <Kpi label={t.dash.down} value={a?.down ?? "—"} tone={a && a.down > 0 ? "critical" : "neutral"} kind={kind} />
        <Kpi label={x.availability} value={checked ? `${Math.round((a!.up / checked) * 100)}%` : "—"} hint={x.availabilityHint} kind={kind} />
        <Kpi label={x.activeAlerts} value={al?.open ?? "—"} tone={al && al.open > 0 ? "high" : "healthy"} kind={kind} />
        <Kpi label={x.unacked} value={al?.unacknowledged ?? "—"} tone={al && al.unacknowledged > 0 ? "critical" : "neutral"} kind={kind} />
        <Kpi label={x.mtta} value={formatDuration(al?.meanTimeToAcknowledgeMs ?? null, units)} kind={kind} />
        <Kpi label={x.mttr} value={formatDuration(al?.meanTimeToRecoverMs ?? null, units)} kind={kind} />
        <Kpi label={x.collector} value={collector ? (collector.enabled ? t.pro.collectorOn : t.pro.collectorOff) : "—"} hint={t.pro.collectorMode} tone="muted" kind="synthetic" />
        {d.incidents && isOk(d.incidents)
          ? <Kpi label={x.incidents} value={<Link href={`/${locale}/incidents?severity=critical&active=1`}>{d.incidents.data.stats.critical}</Link>}
              hint={x.activeHint} tone={d.incidents.data.stats.critical ? "critical" : "healthy"} />
          : <Kpi label={x.incidents} value={na} tone="muted" />}
        {d.vulns && isOk(d.vulns)
          ? <Kpi label={x.vulns} value={<Link href={`/${locale}/vulnerabilities?active=1`}>{d.vulns.data.stats.active}</Link>}
              hint={d.vulns.data.stats.overdue ? `${d.vulns.data.stats.overdue} ${x.overdueHint}` : x.activeHint}
              tone={d.vulns.data.stats.critical || d.vulns.data.stats.overdue ? "critical" : d.vulns.data.stats.active ? "high" : "healthy"} />
          : <Kpi label={x.vulns} value={na} tone="muted" />}
      </dl>

      <div className="grid dense">
        <Widget locale={locale} title={x.topology} kind={kind} source={t.dash.sourceTopology} at={d.graph && isOk(d.graph) ? d.graph.at : undefined}
          span={4} state={d.graph ? (isOk(d.graph) ? (graph && graph.nodes.length ? "ok" : "empty") : d.graph.state) : "error"}
          actions={<Link className="btn small" href={`/${locale}/topology`}>{x.openTopology}</Link>}
          note={x.topologyNote}>
          {graph && <MiniTopology nodes={graph.nodes} links={graph.links} label={x.topology} />}
        </Widget>

        <Widget locale={locale} id="alerts" title={x.timeline} kind={kind} source={t.dash.sourceAlerts} at={isOk(d.alerts) ? d.alerts.at : undefined} span={5} state={alertState}>
          <TimeBars values={al?.byHour ?? []} label={t.pro.alertsPerHour} first={t.dash.hoursAgo.replace("{n}", "24")} last={t.dash.now} empty={t.pro.noRecentAlerts} />
        </Widget>

        <Widget locale={locale} title={x.distribution} kind={kind} span={3} state={alertState}>
          <Donut label={x.distribution} slices={[
            { key: "open", label: t.pro.open, value: al?.unacknowledged ?? 0, tone: "high" },
            { key: "ack", label: t.pro.ack, value: al?.acknowledgedOpen ?? 0, tone: "medium" },
            { key: "res", label: t.pro.resolved, value: al?.resolved ?? 0, tone: "healthy" },
          ]} />
          <p className="muted small">{x.noSeverity}</p>
        </Widget>

        <Widget locale={locale} title={x.queue} kind={kind} source={t.dash.sourceAlerts} at={isOk(d.alerts) ? d.alerts.at : undefined} span={6} state={alertState}
          actions={<Link className="btn small" href={`/${locale}/monitoring`}>{t.pro.openMonitoring}</Link>}>
          <div className="table-wrap">
            <table className="data compact">
              <thead><tr><th>{x.state}</th><th>{x.device}</th><th>{x.opened}</th><th>{x.audit}</th></tr></thead>
              <tbody>
                {queue.map((alert) => (
                  <tr key={alert.id}>
                    <td><span className={`pill ${alert.resolved_at ? "res" : alert.acknowledged_at ? "ack" : "open"}`}>
                      {alert.resolved_at ? t.pro.resolved : alert.acknowledged_at ? t.pro.ack : t.pro.open}</span></td>
                    <td>{alert.device_name}</td>
                    <td className="num">{formatTime(alert.opened_at, locale)}</td>
                    <td><AlertLink locale={locale} row={{ id: alert.id, asset_id: null }}>{x.events}</AlertLink></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Widget>

        <Widget locale={locale} title={x.statusGrid} kind={kind} source={t.dash.sourceInventory} at={isOk(d.assets) ? d.assets.at : undefined} span={3} state={assetState}>
          <StatusGrid label={x.statusGrid} cells={rows.map((row) => ({
            key: row.id, label: `${row.name}: ${inv[stateOf(row.reachable)]}`, state: stateOf(row.reachable),
          }))} />
        </Widget>

        <Widget locale={locale} title={x.ingestion} kind="synthetic" source={t.dash.sourceCollector} at={isOk(d.collector) ? d.collector.at : undefined} span={3}
          state={isOk(d.collector) ? "ok" : d.collector.state}>
          <ul className="kv" role="list">
            <li><span>{x.collectorMode}</span><b>{collector?.mode ?? "—"}</b></li>
            <li><span>{x.collectorTargets}</span><b>{collector?.targets.length ?? 0}</b></li>
            <li><span>{x.schedule}</span><b>{d.freshness ? t.pro.freshness[d.freshness] : "—"}</b></li>
            <li><span>{x.logIngestion}</span><b>{d.security && isOk(d.security) ? `${d.security.data.events.per_second.toFixed(2)} ${dashboardCopy[locale].epsUnit}` : na}</b></li>
            <li><span>{x.syslog}</span><b>{d.syslog && isOk(d.syslog)
              ? <Link href={`/${locale}/syslog`}>{`${d.syslog.data.receiver.online ? x.syslogOnline : x.syslogOffline} · ${d.syslog.data.sources.filter((s) => s.enabled).length}`}</Link>
              : na}</b></li>
          </ul>
        </Widget>

        <MitreWidget locale={locale} d={d} span={4} />
        <RiskWidget locale={locale} d={d} span={4} />
        {d.auth ? <Widget locale={locale} title={x.auth} kind="live" source={x.authSource} at={d.auth.at} span={4}
          state={isOk(d.auth) ? (d.auth.data.events.length ? "ok" : "empty") : d.auth.state}
          actions={<Link className="btn small" href={`/${locale}/logs`}>{x.openLog}</Link>}>
          <ul className="kv auth-events" role="list">
            {isOk(d.auth) && d.auth.data.events.map((event) => <li key={event.id}>
              <span><span className={`log-level level-${event.level}`}>{event.level === "security" ? x.authFailed : x.authOk}</span> {event.actor}</span>
              <b><time dateTime={event.ts}>{formatTime(event.ts, locale)}</time></b>
            </li>)}
          </ul>
        </Widget> : <Unavailable locale={locale} title={x.auth} why={x.authWhy} needs={t.needs.auth} span={4} />}
        <StreamWidget locale={locale} d={d} span={4} />
        <EventsWidget locale={locale} d={d} span={4} title={dashboardCopy[locale].throughput} />
        <FindingsWidget locale={locale} d={d} span={4} />
      </div>
    </Frame>
  );
}
