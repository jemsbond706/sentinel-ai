import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { queueWebscan } from "../../webscan-actions";
import { isWebscanResult, webscanCopy } from "../../webscan-copy";
import { InfoNote } from "../../info-note";

type Risk = "high" | "medium" | "low" | "informational";
type Scan = {
  id: string; system_id: string; system_name: string; target_url: string; state: "queued" | "running" | "done" | "failed" | "refused";
  reason: string | null; requested_by: string; requested_at: string; pages: number | null; counts: Partial<Record<Risk, number>>;
};
type Finding = { id: number; name: string; risk: Risk; confidence: string; instances: number; example_url: string; evidence: string; solution: string; reference: string; cwe: number | null };
type List = { scans: Scan[]; systems: { id: string; name: string; location: string; environment: string }[]; role: "admin" | "viewer"; scanner: { online: boolean; zap_version: string | null } };
const RISKS: Risk[] = ["high", "medium", "low", "informational"];
const sev: Record<Risk, string> = { high: "high", medium: "medium", low: "low", informational: "info" };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default async function Webscan({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = webscanCopy[locale];
  const search = await searchParams;
  const result = search.result;
  const scanId = typeof search.scan === "string" && UUID.test(search.scan) ? search.scan : null;
  const [listResponse, scanResponse] = await Promise.all([
    inventoryRequest("/webscans"), scanId ? inventoryRequest(`/webscans/${scanId}`) : Promise.resolve(null),
  ]);
  const list: List | null = listResponse?.ok ? await listResponse.json() : null;
  const detail: (Scan & { findings: Finding[] }) | null = scanResponse?.ok ? await scanResponse.json() : null;
  const when = formatWhen(locale);
  const admin = list?.role === "admin";
  const stateText = (s: Scan) => s.state === "done" ? `${t.states.done} · ${t.pages.replace("{n}", String(s.pages ?? 0))}`
    : s.reason && isWebscanResult(s.reason) ? `${t.states[s.state]} · ${t.results[s.reason]}` : t.states[s.state];

  return (
    <AppShell locale={locale}>
      <div className="inventory webscan-page">
        <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
        <InfoNote locale={locale}>{t.rule}</InfoNote>
        {isWebscanResult(result) && <p className={result === "queued" ? "banner" : "error"} role="status">{t.results[result]}</p>}
        {!list ? <p className="error" role="alert">{t.results.error}</p> : detail ? (
          <section className="panel inventory-panel" aria-labelledby="scan-detail">
            <p><Link href={`/${locale}/webscan`}>← {t.back}</Link></p>
            <h2 id="scan-detail">{detail.system_name} · {t.findings} <span className="count">{detail.findings.length}</span></h2>
            <p className="muted small">{detail.target_url} · {stateText(detail)} · {when(detail.requested_at)} · {detail.requested_by}</p>
            {!detail.findings.length ? <p className="muted">{t.noFindings}</p> : (
              <ul className="finding-list" role="list">
                {detail.findings.map((f) => (
                  <li key={f.id} className="panel finding">
                    <details>
                      <summary>
                        <span className={`chip sev sev-${sev[f.risk]}`}>{t.risks[f.risk]}</span> <strong>{f.name}</strong>
                        <span className="muted small"> · {t.instances.replace("{n}", String(f.instances))}{f.cwe ? ` · CWE-${f.cwe}` : ""}</span>
                      </summary>
                      <dl className="finding-body">
                        <dt>{t.example}</dt><dd><code>{f.example_url}</code></dd>
                        {f.evidence && <><dt>{t.evidence}</dt><dd><code>{f.evidence}</code></dd></>}
                        {f.solution && <><dt>{t.fix}</dt><dd>{f.solution}</dd></>}
                        {f.reference && <><dt>{t.reference}</dt><dd className="small refs">{f.reference.split(/\s+/).filter((r) => /^https?:\/\//.test(r)).map((r) => (
                          <a key={r} href={r} target="_blank" rel="noopener noreferrer">{r}</a>))}</dd></>}
                      </dl>
                    </details>
                  </li>
                ))}
              </ul>
            )}
          </section>
        ) : <>
          <section className="panel inventory-panel" aria-labelledby="ws-systems">
            <h2 id="ws-systems">{t.systems}{" "}
              {list.scanner.online ? <span className="chip kind-chip kind-live">● {t.scannerOn}{list.scanner.zap_version ? ` · ZAP ${list.scanner.zap_version}` : ""}</span>
                : <span className="chip kind-chip kind-planned">○ {t.scannerOff}</span>}
            </h2>
            {!list.scanner.online && <p className="muted small">{t.scannerHint}</p>}
            {!admin && <p className="muted small">{t.viewerNote}</p>}
            {!list.systems.length ? <p className="muted">{t.noSystems}</p> : (
              <ul className="module-links" role="list">
                {list.systems.map((s) => (
                  <li key={s.id} className="module-link">
                    <span><strong>{s.name}</strong><br /><span className="muted small">{s.location}</span></span>
                    {admin && <form action={queueWebscan.bind(null, locale, s.id)}><button type="submit" className="btn small">{t.check}</button></form>}
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className="panel inventory-panel" aria-labelledby="ws-history">
            <h2 id="ws-history">{t.history} <span className="count">{list.scans.length}</span></h2>
            {!list.scans.length ? <p className="muted">{t.noScans}</p> : (
              <div className="table-wrap"><table className="sec-table stack-mobile">
                <thead><tr>{Object.values(t.cols).map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
                <tbody>{list.scans.map((s) => (
                  <tr key={s.id}>
                    <td data-label={t.cols.system}><Link href={`/${locale}/webscan?scan=${s.id}`}>{s.system_name}</Link></td>
                    <td data-label={t.cols.target}><code className="small">{s.target_url}</code></td>
                    <td data-label={t.cols.state}>{stateText(s)}</td>
                    <td data-label={t.cols.when}>{when(s.requested_at)}</td>
                    <td data-label={t.cols.by}>{s.requested_by}</td>
                    <td data-label={t.cols.result}>{s.state === "done" ? RISKS.filter((r) => s.counts[r]).map((r) => (
                      <span key={r} className={`chip sev sev-${sev[r]}`}>{t.risks[r]}: {s.counts[r]}</span>)) : "—"}</td>
                  </tr>))}
                </tbody>
              </table></div>
            )}
          </section>
        </>}
      </div>
    </AppShell>
  );
}
