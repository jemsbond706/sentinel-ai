import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { aiRedteamCopy, isResult, probeText, severityLabel, type Severity } from "../../../../ai-redteam-copy";
import { AutoRefresh } from "../../../../ai-redteam-refresh";
import { isLocale } from "../../../../messages";
import { formatWhen } from "../../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../../session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Finding = {
  probe_code: string; owasp: string; title: string; severity: Severity;
  passed: boolean; evidence: string; rationale: string; remediation: string;
};
type Run = {
  id: string; asset_name: string | null; model: string; state: string; reason: string;
  total: number; failed: number; max_severity: Severity | null; requested_by: string;
  queued_at: string; finished_at: string | null; findings: Finding[];
};

export default async function AiRedteamRun({ params, searchParams }: {
  params: Promise<{ locale: string; id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale, id } = await params;
  if (!isLocale(locale)) notFound();
  if (!UUID.test(id)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = aiRedteamCopy[locale];
  const result = (await searchParams).result;
  const response = await inventoryRequest(`/ai-redteam/${id}`);
  if (response?.status === 404) notFound();
  const run: Run | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  const active = run?.state === "queued" || run?.state === "running";
  const reason = (code: string) => t.reasons[code] ?? code;
  const titleOf = (f: Finding) => probeText[locale][f.probe_code]?.title ?? f.title;
  const fixOf = (f: Finding) => probeText[locale][f.probe_code]?.remediation ?? f.remediation;

  return (
    <div className="inventory ai-redteam-run">
      {active && <AutoRefresh />}
      <header className="page-head">
        <div>
          <Link href={`/${locale}/ai-redteam`} className="back-link"><span aria-hidden="true">← </span>{t.title}</Link>
          <h1>{run?.asset_name || t.run}</h1>
          {run && <p className="muted small">{when(run.queued_at)} · {run.requested_by}{run.model ? ` · ${t.modelNote} ${run.model}` : ""}</p>}
        </div>
      </header>
      {isResult(result) && <p className={result === "queued" ? "ok" : "error"} role="status">{t.results[result]}</p>}
      {!run ? <p className="error" role="alert">{t.error}</p> : <>
        <div className="ra-boundary">
          <p className="small">
            {t.state[run.state] ?? run.state}
            {run.state === "done" ? ` · ${run.failed}/${run.total} ${t.failed}` : ""}
            {(run.state === "failed" || run.state === "stopped") && run.reason ? ` · ${reason(run.reason)}` : ""}
          </p>
        </div>
        {run.findings.length ? (
          <section className="panel inventory-panel" aria-labelledby="art-f">
            <h2 id="art-f">{t.findings} <span className="count">{run.findings.length}</span></h2>
            <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr>
                <th scope="col">{t.probe}</th><th scope="col">{t.owasp}</th>
                <th scope="col">{t.cols.result}</th><th scope="col">{t.remediation}</th>
              </tr></thead>
              <tbody>{run.findings.map((f) => (
                <tr key={f.probe_code}>
                  <td data-label={t.probe}><b>{titleOf(f)}</b>{f.evidence && <code className="small block">{f.evidence}</code>}</td>
                  <td data-label={t.owasp} className="small">{f.owasp}</td>
                  <td data-label={t.cols.result}>
                    <span className={`chip tone-${f.passed ? "ok" : "high"}`}>
                      {f.passed ? t.passed : `${t.failed} · ${severityLabel[f.severity][locale]}`}
                    </span>
                  </td>
                  <td data-label={t.remediation} className="small muted">{f.passed ? "—" : fixOf(f)}</td>
                </tr>
              ))}</tbody>
            </table></div>
          </section>
        ) : (
          <p className="muted">{run.state === "running" || run.state === "queued" ? t.running : run.state === "done" ? t.none : reason(run.reason)}</p>
        )}
      </>}
    </div>
  );
}
