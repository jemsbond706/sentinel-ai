import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { auditConfig } from "../../control-audit-actions";
import { controlAuditCopy, isResult, kinds, type Verdict } from "../../control-audit-copy";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";

type Row = { id: string; seq: number; created_at: string; name: string; control_kind: string; format: string; rule_count: number; verdict: Verdict; score: number; created_by: string | null; asset_name: string | null };
type History = { audits: Row[]; stats: { total_30d: number; critical_30d: number }; max_bytes: number; formats: string[]; role: "admin" | "viewer" };
export const VERDICT_CHIP: Record<Verdict, string> = { solid: "ok", weak: "high", critical: "critical" };

export default async function ControlAudit({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = controlAuditCopy[locale];
  const result = (await searchParams).result;
  const response = await inventoryRequest("/control-audit?limit=50");
  const data: History | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  const admin = data?.role === "admin";
  return (
    <AppShell locale={locale}>
      <div className="inventory control-audit-page">
        <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
        {isResult(result) && <p className="error" role="status">{t.results[result]}</p>}
        {!data ? <p className="error" role="alert">{t.error}</p> : <>
          {admin && (
            <section className="panel inventory-panel" aria-labelledby="ca-upload">
              <h2 id="ca-upload">{t.upload}</h2>
              <p className="muted small">{t.safety}</p>
              <form action={auditConfig.bind(null, locale)} className="ca-form">
                <div className="ca-grid">
                  <label>{t.name}<input name="name" maxLength={160} placeholder="perimeter-fw" /></label>
                  <label>{t.kind}<select name="control_kind" defaultValue="firewall">{kinds.map((k) => <option key={k} value={k}>{t.kindName[k]}</option>)}</select></label>
                  <label>{t.format}<select name="format" defaultValue="">
                    <option value="">{t.formatAuto}</option>{data.formats.map((f) => <option key={f} value={f}>{t.formatName[f]}</option>)}</select></label>
                </div>
                <label>{t.config}<textarea name="config" rows={10} spellCheck={false} className="ca-config"
                  placeholder={"-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp --dport 23 -j ACCEPT\n-A INPUT -j DROP"} /></label>
                <p className="muted small">{t.configHint}</p>
                <label className="ca-file">{t.or} <input type="file" name="file" accept=".txt,.conf,.cfg,.rules,.csv,.acl,.log,text/plain" /></label>
                <Submit className="btn" label={t.analyse} pending={t.analysing} />
              </form>
            </section>
          )}
          <dl className="sec-kpis">
            <div className="sec-kpi tone-low"><dt>{t.kpi.total}</dt><dd>{data.stats.total_30d}</dd></div>
            <div className={`sec-kpi ${data.stats.critical_30d ? "tone-critical" : "tone-muted"}`}><dt>{t.kpi.critical}</dt><dd>{data.stats.critical_30d}</dd></div>
          </dl>
          <section className="panel inventory-panel" aria-labelledby="ca-history">
            <h2 id="ca-history">{t.history} <span className="count">{data.audits.length}</span></h2>
            {!data.audits.length ? <p className="muted">{t.none}</p> : (
              <div className="table-wrap"><table className="sec-table stack-mobile">
                <thead><tr><th scope="col">{t.cols.when}</th><th scope="col">{t.cols.name}</th><th scope="col">{t.cols.type}</th><th scope="col">{t.cols.rules}</th><th scope="col">{t.cols.verdict}</th><th scope="col">{t.cols.by}</th></tr></thead>
                <tbody>{data.audits.map((a) => (
                  <tr key={a.id}>
                    <td data-label={t.cols.when} className="small">{when(a.created_at)}</td>
                    <td data-label={t.cols.name}><Link href={`/${locale}/control-audit/${a.id}`}><b>{a.name}</b></Link>{a.asset_name && <> <span className="muted small">· {a.asset_name}</span></>}</td>
                    <td data-label={t.cols.type}>{t.kindName[a.control_kind]} <span className="muted small">({t.formatName[a.format] ?? a.format})</span></td>
                    <td data-label={t.cols.rules}>{a.rule_count}</td>
                    <td data-label={t.cols.verdict}><span className={`chip tone-${VERDICT_CHIP[a.verdict]}`}>{t.verdict[a.verdict]} · {a.score}</span></td>
                    <td data-label={t.cols.by} className="small">{a.created_by ?? "—"}</td>
                  </tr>
                ))}</tbody>
              </table></div>
            )}
          </section>
        </>}
      </div>
    </AppShell>
  );
}
