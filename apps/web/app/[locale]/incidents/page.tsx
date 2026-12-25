import { resolveNavigation } from "../../monitoring/navigation";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import type { AlertRow, Asset } from "../../api";
import { isLocale } from "../../messages";
import { formatDuration } from "../../metrics";
import { createIncident } from "../../secops-actions";
import { incidentStatuses, resultOf, secopsCopy, severities, type Incident, type IncidentStats } from "../../secops-copy";
import { AutoFilter } from "../../page-tools";
import { CreatePanel, formatWhen, Kpis, Result, SeverityChip } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";
import { copy } from "../../ui-copy";

const pick = <T extends string>(value: unknown, options: readonly T[]): T | null =>
  typeof value === "string" && (options as readonly string[]).includes(value) ? (value as T) : null;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default async function Incidents({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = secopsCopy[locale];
  const search = await resolveNavigation(locale, "incidents", await searchParams);
  const status = pick(search.status, incidentStatuses);
  const severity = pick(search.severity, severities);
  const active = search.active === "1";
  const alertId = typeof search.alert === "string" && UUID.test(search.alert) ? search.alert : null;

  const query = new URLSearchParams();
  if (status) query.set("status", status);
  if (severity) query.set("severity", severity);
  if (active) query.set("active", "true");
  const [response, assetsResponse, alertsResponse] = await Promise.all([
    inventoryRequest(`/incidents?${query}`),
    inventoryRequest("/assets?limit=100"),
    alertId ? inventoryRequest("/monitoring/alerts?limit=100") : Promise.resolve(null),
  ]);
  const body: { incidents: Incident[]; stats: IncidentStats; role: "admin" | "viewer" } | null = response?.ok ? await response.json() : null;
  const assets: Asset[] = assetsResponse?.ok ? await assetsResponse.json() : [];
  const alerts: AlertRow[] = alertsResponse?.ok ? await alertsResponse.json() : [];
  const alert = alerts.find((a) => a.id === alertId) ?? null;
  const admin = body?.role === "admin";
  const when = formatWhen(locale);
  const units = copy[locale].units;

  return (
    <AppShell locale={locale}>
      <div className="inventory secops">
        <header className="page-head">
          <div><h1>{t.incidents.title}</h1><p className="muted">{t.incidents.intro}</p></div>
          <div className="page-actions">{admin ? <Link className="btn primary" href={`/${locale}/incidents?new=1#new`}>+ {t.incidents.create}</Link> : body && <p className="readonly-note">{t.common.viewer}</p>}</div>
        </header>
        <Result locale={locale} code={resultOf(search.result)} />
        {!body && <p className="error" role="alert">{t.results.error}</p>}
        {body && <Kpis items={[
          { label: t.incidents.kpi.active, value: body.stats.active, tone: body.stats.active ? "high" : "ok" },
          { label: t.incidents.kpi.critical, value: body.stats.critical, tone: body.stats.critical ? "critical" : "muted" },
          { label: t.incidents.kpi.high, value: body.stats.high, tone: body.stats.high ? "high" : "muted" },
          { label: t.incidents.kpi.open, value: body.stats.open, tone: body.stats.open ? "medium" : "muted" },
          { label: t.incidents.kpi.resolved, value: body.stats.resolved_30d, tone: "ok" },
          { label: t.incidents.kpi.mttr, value: body.stats.mttr_seconds === null ? t.common.none : formatDuration(body.stats.mttr_seconds * 1000, units) },
        ]} />}

        {admin && <CreatePanel title={alert ? t.incidents.createFromAlert : t.incidents.create}
          open={Boolean(alert) || search.new === "1" || (body !== null && !body.incidents.length) || (resultOf(search.result) ?? "saved") !== "saved"}>
            <form className="inventory-form scope-form" action={createIncident.bind(null, locale)}>
              {alert && <p className="banner" role="note"><strong>{t.incidents.alertLinked}</strong>{alert.device_name} · {when(alert.opened_at)}</p>}
              {alert && <input type="hidden" name="alert_id" value={alert.id} />}
              <label>{t.common.title}<input name="title" required minLength={3} maxLength={160}
                defaultValue={alert ? `${alert.device_name}: ${{ uz: "javob bermayapti", ru: "не отвечает", en: "not responding" }[locale]}` : ""} /></label>
              <label>{t.common.severity}<select name="severity" defaultValue={alert ? "high" : "medium"}>
                {severities.map((s) => <option key={s} value={s}>{t.severity[s]}</option>)}
              </select></label>
              <label>{t.common.asset}<select name="asset_id" defaultValue={alert?.asset_id ?? ""}>
                <option value="">{t.common.noAsset}</option>
                {assets.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.address})</option>)}
              </select></label>
              <label className="wide">{t.common.description}<textarea name="description" rows={3} maxLength={4000} /></label>
              <label className="wide">{t.common.techniques}<input name="techniques" maxLength={200} placeholder="T1566, T1078" />
                <small className="muted">{t.common.techniquesHint} · <Link href={`/${locale}/mitre`}>MITRE ATT&CK</Link></small></label>
              <Submit label={t.incidents.create} pending={t.common.saving} />
            </form>
        </CreatePanel>}

        <section className="panel inventory-panel" aria-labelledby="list-title">
          <h2 id="list-title">{t.incidents.title}</h2>
          <AutoFilter>
            <label>{t.common.status}<select name="status" defaultValue={status ?? ""}>
              <option value="">{t.common.all}</option>
              {incidentStatuses.map((s) => <option key={s} value={s}>{t.incidents.status[s]}</option>)}
            </select></label>
            <label>{t.common.severity}<select name="severity" defaultValue={severity ?? ""}>
              <option value="">{t.common.all}</option>
              {severities.map((s) => <option key={s} value={s}>{t.severity[s]}</option>)}
            </select></label>
            <label className="log-check inline"><input type="checkbox" name="active" value="1" defaultChecked={active} />{t.common.activeOnly}</label>
            <button className="btn filter-submit">{t.common.filter}</button>
          </AutoFilter>
          {body && !body.incidents.length && <p className="muted">{t.incidents.empty}</p>}
          {!!body?.incidents.length && <div className="table-wrap"><table className="sec-table stack-mobile">
            <thead><tr>
              <th scope="col">ID</th><th scope="col">{t.common.title}</th><th scope="col">{t.common.severity}</th>
              <th scope="col">{t.common.status}</th><th scope="col">{t.common.asset}</th><th scope="col">{t.incidents.assignee}</th>
              <th scope="col">{t.common.created}</th>
            </tr></thead>
            <tbody>{body.incidents.map((incident) => (
              <tr key={incident.id} className={`sev-row sev-${incident.severity} st-${incident.status}`}>
                <td data-label="ID"><Link href={`/${locale}/incidents/${incident.id}`}><code>{incident.ref}</code></Link></td>
                <td data-label={t.common.title}><Link href={`/${locale}/incidents/${incident.id}`}>{incident.title}</Link>{incident.origin === "agent" && <> <span className="chip kind-chip kind-live" title="Nazar AI agent">🤖 AI</span></>}
                  {!!incident.techniques.length && <span className="tech-list">{incident.techniques.map((tech) => <code key={tech}>{tech}</code>)}</span>}</td>
                <td data-label={t.common.severity}><SeverityChip locale={locale} severity={incident.severity} /></td>
                <td data-label={t.common.status}><span className={`chip status st-${incident.status}`}>{t.incidents.status[incident.status]}</span></td>
                <td data-label={t.common.asset}>{incident.asset_name ?? t.common.none}</td>
                <td data-label={t.incidents.assignee}>{incident.assignee ?? t.incidents.unassigned}</td>
                <td data-label={t.common.created}><time dateTime={incident.created_at}>{when(incident.created_at)}</time></td>
              </tr>
            ))}</tbody>
          </table></div>}
        </section>

      </div>
    </AppShell>
  );
}
