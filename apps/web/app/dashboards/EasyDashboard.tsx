import { AlertLink } from "../monitoring/AlertLink";
import Link from "next/link";
import { isOk } from "../api";
import { formatDuration } from "../metrics";
import type { Locale } from "../messages";
import { Donut, Gauge } from "../viz/Charts";
import { copy } from "../ui-copy";
import type { Dashboard } from "./data";
import { Frame } from "./Frame";
import { InternetWidget, PostureWidget, WebsiteWidget } from "./SecurityWidgets";
import { Kpi, Widget, formatTime } from "./Widget";

export function EasyDashboard({ locale, d }: { locale: Locale; d: Dashboard }) {
  const t = copy[locale];
  const e = t.easy;
  const kind = d.synthetic ? "synthetic" : "live";
  const a = d.assetSummary;
  const openAlerts = isOk(d.alerts) ? d.alerts.data.filter((alert) => !alert.resolved_at) : [];
  const canEdit = isOk(d.access) && d.access.data.role === "admin";
  const age = (iso: string) => t.dash.ago.replace("{age}", formatDuration(d.now - Date.parse(iso), t.units));
  const display = d.score === null ? "—" : `${d.score}%`;
  const steps = [
    { key: "devices", done: Boolean(a && a.total > 0), text: e.stepDevices, href: `/${locale}/assets`, action: e.stepDevicesAction },
    { key: "checks", done: d.freshness === "fresh" || d.freshness === "waiting", text: e.stepChecks, href: `/${locale}/monitoring`, action: e.stepChecksAction },
  ];
  return (
    <Frame locale={locale} mode="easy" title={e.title} intro={e.intro} synthetic={d.synthetic} help={e.help}>
      <div className="grid">
        <Widget locale={locale} id="health" title={e.healthTitle} kind={kind} source={t.dash.sourceInventory} at={isOk(d.assets) ? d.assets.at : undefined}
          span={6} state={isOk(d.assets) ? (a && a.total === 0 ? "empty" : d.partial ? "partial" : "ok") : d.assets.state}>
          {a && a.total > 0 && <div className="health-hero">
            <Gauge value={d.score} band={d.band} label={e.healthTitle} display={display} />
            <div>
              <p className={`health-verdict band-${d.band}`}>{e.verdict[d.band]}</p>
              <p className="muted">{e.scoreExplain}</p>
            </div>
          </div>}
        </Widget>
        <div className="span-6 kpis-wrap">
          <dl className="kpis">
            <Kpi label={e.online} value={a?.up ?? "—"} tone="healthy" kind={kind} />
            <Kpi label={e.offline} value={a?.down ?? "—"} tone={a && a.down > 0 ? "critical" : "neutral"} kind={kind} />
            <Kpi label={e.unchecked} value={a?.unknown ?? "—"} hint={e.uncheckedHint} tone="muted" kind={kind} />
            <Kpi label={e.problems} value={isOk(d.alerts) ? openAlerts.length : "—"} tone={openAlerts.length ? "high" : "healthy"} kind={kind} />
          </dl>
        </div>

        <Widget locale={locale} id="alerts" title={e.problemsTitle} kind={kind} source={t.dash.sourceAlerts} at={isOk(d.alerts) ? d.alerts.at : undefined}
          span={8} state={isOk(d.alerts) ? "ok" : d.alerts.state}>
          {isOk(d.alerts) && (openAlerts.length === 0 ? <p className="all-clear" role="status"><span aria-hidden="true">✓</span>{e.noProblems}</p> : (
            <ul className="problem-list" role="list">
              {openAlerts.slice(0, 6).map((alert) => (
                <li key={alert.id}>
                  <strong>{e.problemLine.replace("{name}", alert.device_name)}</strong>
                  <span className="muted small">{e.since.replace("{age}", age(alert.opened_at))}{alert.acknowledged_at ? ` · ${e.seen}` : ""}</span>
                  <details>
                    <summary>{e.whatToDo}</summary>
                    <ol>{e.steps.map((step) => <li key={step}>{step.replace("{name}", alert.device_name)}</li>)}</ol>
                    <p className="muted small">{e.ruleBased}</p>
                  </details>
                  <AlertLink locale={locale} row={{ id: alert.id, asset_id: null }}>{e.details}</AlertLink>
                </li>
              ))}
            </ul>
          ))}
        </Widget>

        <Widget locale={locale} title={e.recommendTitle} kind={kind} span={4}>
          <ul className="reco" role="list">
            {d.freshness === "stale" && <li>{e.recoStale}</li>}
            {d.freshness === "disabled" && a && a.total > 0 && <li>{e.recoNoChecks}</li>}
            {a && a.total === 0 && <li>{e.recoNoDevices}</li>}
            {openAlerts.length > 0 && <li>{e.recoProblems}</li>}
            {a && a.unknown > 0 && <li>{e.recoUnchecked}</li>}
            {openAlerts.length === 0 && d.freshness === "fresh" && a && a.total > 0 && <li>{e.recoAllGood}</li>}
          </ul>
          <p className="muted small">{e.ruleBased}</p>
        </Widget>

        <PostureWidget locale={locale} d={d} span={4} />
        <WebsiteWidget locale={locale} d={d} span={4} />
        <InternetWidget locale={locale} d={d} span={4} />

        <Widget locale={locale} title={e.startTitle} kind="live" span={6}>
          <ol className="steps" role="list">
            {steps.map((step) => (
              <li key={step.key} className={step.done ? "done" : ""}>
                <span aria-hidden="true">{step.done ? "✓" : "○"}</span>
                <span>{step.text}</span>
                {!step.done && <Link href={step.href}>{step.action}</Link>}
              </li>
            ))}
          </ol>
          {!canEdit && <p className="muted small">{e.viewerNote}</p>}
        </Widget>

        <Widget locale={locale} title={e.reportTitle} kind="live" span={6}>
          <p>{e.reportText}</p>
          <a className="btn primary" href={`/api/report?locale=${locale}`} download>{e.reportAction}</a>
          <p className="muted small">{e.reportNote.replace("{time}", formatTime(d.now, locale))}</p>
        </Widget>

        {a && a.total > 0 && (
          <Widget locale={locale} title={e.statusTitle} kind={kind} span={12}>
            <Donut label={e.statusTitle} slices={[
              { key: "up", label: e.online, value: a.up, tone: "healthy" },
              { key: "down", label: e.offline, value: a.down, tone: "critical" },
              { key: "unknown", label: e.unchecked, value: a.unknown, tone: "muted" },
            ]} />
          </Widget>
        )}
      </div>
    </Frame>
  );
}
