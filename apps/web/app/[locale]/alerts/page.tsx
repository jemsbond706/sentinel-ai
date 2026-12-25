import { AlertLink } from "../../monitoring/AlertLink";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { currentSession } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { openAlerts } from "../../alert-rows";
import { isOk, loadAlerts } from "../../api";
import { Direction } from "../../directions";
import { homeCopy } from "../../home-copy";
import { formatWhen } from "../../secops-ui";

/** Alerts: every open signal in one list, unreviewed first, then oldest first. */
export default async function Alerts({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const h = homeCopy[locale];
  const t = h.alertsTable;
  const alerts = await loadAlerts();
  const when = formatWhen(locale);
  const rows = isOk(alerts) ? openAlerts(alerts.data)
    .sort((a, b) => Number(Boolean(a.acknowledged_at)) - Number(Boolean(b.acknowledged_at)) || a.opened_at.localeCompare(b.opened_at)) : [];
  return (
    <AppShell locale={locale}>
      <Direction locale={locale} id="alerts">
        <section className="panel inventory-panel" aria-labelledby="alerts-list">
          <h2 id="alerts-list">{h.sections.alerts.title} <span className="count">{rows.length}</span></h2>
          {!isOk(alerts) ? <p className="error" role="alert">{alerts.state === "forbidden" ? h.forbidden : h.unavailable}</p>
            : !rows.length ? <p className="muted">{t.none}</p>
            : <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr>{[t.level, t.time, t.branch, t.asset, t.source, t.status, t.owner].map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
              <tbody>{rows.map((a) => <tr key={a.id} className={a.acknowledged_at ? "" : "sev-high-row"}>
                <td data-label={t.level}><span className="chip sev sev-high">{t.availability}</span></td>
                <td data-label={t.time}>{when(a.opened_at)}</td>
                <td data-label={t.branch}>—</td>
                <td data-label={t.asset}><AlertLink locale={locale} row={a}>{a.device_name}</AlertLink></td>
                <td data-label={t.source}>{t.monitoring} <span className="chip kind-chip kind-simulated">{h.kinds.simulated}</span></td>
                <td data-label={t.status}>{a.acknowledged_at ? <span className="chip">✓ {t.acknowledged}</span> : <span className="chip sev sev-medium">● {t.open}</span>}</td>
                <td data-label={t.owner}>—</td>
              </tr>)}</tbody>
            </table></div>}
          <p className="muted small">{t.note}</p>
        </section>
      </Direction>
    </AppShell>
  );
}
