import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { load } from "../../api";
import { AppShell } from "../../app-shell";
import { live } from "../../live-copy";
import { isLocale } from "../../messages";
import { MonitoringRefresh } from "../../monitoring-refresh";

type Log = {
  id: number; received_at: string; source: string; asset_id: string | null; asset_name: string | null;
  transport: string; severity: number | null; hostname: string | null; app: string | null; vendor: string | null;
  event_type: string | null; message: string; fields: Record<string, string>;
};

const vendors = ["fortinet", "paloalto", "checkpoint", "cisco", "mikrotik", "linux", "microsoft"];
const vendorLabel: Record<string, string> = {
  fortinet: "Fortinet", paloalto: "Palo Alto", checkpoint: "Check Point", cisco: "Cisco",
  mikrotik: "MikroTik", linux: "Linux", microsoft: "Windows",
};

export default async function Logs({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = live[locale];
  const query = await searchParams;
  const filters = new URLSearchParams();
  const q = typeof query.q === "string" ? query.q.slice(0, 200) : "";
  const severity = typeof query.severity === "string" && /^[0-7]$/.test(query.severity) ? query.severity : "";
  const vendor = typeof query.vendor === "string" && vendors.includes(query.vendor) ? query.vendor : "";
  const asset = typeof query.asset === "string" && /^[\da-f-]{36}$/i.test(query.asset) ? query.asset : "";
  if (q) filters.set("q", q);
  if (severity) filters.set("severity", severity);
  if (vendor) filters.set("vendor", vendor);
  if (asset) filters.set("asset_id", asset);
  const before = typeof query.before === "string" && /^\d+$/.test(query.before) ? query.before : "";
  const page = new URLSearchParams(filters);
  if (before) page.set("before", before);
  page.set("limit", "100");
  const result = await load<Log[]>(`/logs?${page}`);
  if (result.status === 401 || result.status === null) redirect(`/${locale}/sign-in`);
  const logs = result.data ?? [];
  const format = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "medium" });
  const older = new URLSearchParams(filters);
  if (asset) { older.delete("asset_id"); older.set("asset", asset); }
  if (logs.length === 100) older.set("before", String(logs[logs.length - 1].id));

  return (
    <AppShell locale={locale} area="logs" title={t.logsTitle} intro={t.logsIntro}
      actions={<MonitoringRefresh label={t.refresh} pending="…" />}>
      {result.status === 403 && <p className="notice" role="status">{t.noMembership}</p>}
      <section className="panel">
        <form className="inventory-form">
          <label>{t.search}<input name="q" defaultValue={q} maxLength={200} /></label>
          <label>{t.severity}<select name="severity" defaultValue={severity}>
            <option value="">{t.allSeverities}</option>
            {t.severities.map((label, index) => <option key={label} value={index}>≤ {index} · {label}</option>)}
          </select></label>
          <label>{t.vendorFilter}<select name="vendor" defaultValue={vendor}>
            <option value="">{t.allSeverities}</option>
            {vendors.map((value) => <option key={value} value={value}>{vendorLabel[value]}</option>)}
          </select></label>
          {asset && <input type="hidden" name="asset" value={asset} />}
          <button className="button">{t.filter}</button>
        </form>
      </section>
      <section className="panel log-panel">
        {!logs.length ? <p className="empty">{t.noLogs} <Link href={`/${locale}/connect#syslog`}>→</Link></p> : (
          <div className="table-wrap"><table className="table logs">
            <thead><tr>
              <th scope="col">{t.time}</th><th scope="col">{t.severity}</th><th scope="col">{t.source}</th><th scope="col">{t.message}</th>
            </tr></thead>
            <tbody>
              {logs.map((log) => (
                <tr key={log.id}>
                  <td><time dateTime={log.received_at}>{format.format(new Date(log.received_at))}</time></td>
                  <td><span className={`sev sev-${log.severity ?? 6}`}>{log.severity === null ? "—" : t.severities[log.severity]}</span></td>
                  <td>
                    {log.asset_id ? <Link href={`/${locale}/assets?asset=${log.asset_id}`}>{log.asset_name}</Link> : log.hostname}
                    <br /><code className="muted">{log.source}</code>
                  </td>
                  <td>
                    <div className="log-meta">
                      {log.vendor && <span className="tag">{vendorLabel[log.vendor] ?? log.vendor}</span>}
                      {log.event_type && <span className="tag subtle">{log.event_type}</span>}
                      {log.app && log.app !== log.event_type && <span className="tag subtle">{log.app}</span>}
                    </div>
                    <span className="log-message">{log.message}</span>
                    {Object.keys(log.fields).length > 0 && <details className="fields">
                      <summary>{Object.keys(log.fields).length} fields</summary>
                      <dl>{Object.entries(log.fields).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>
                    </details>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
        {logs.length === 100 && <div className="inventory-pages"><Link href={`/${locale}/logs?${older}`}>{t.older} →</Link></div>}
      </section>
    </AppShell>
  );
}
