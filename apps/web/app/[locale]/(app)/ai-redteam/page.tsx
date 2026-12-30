import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { startAssessment } from "../../../ai-redteam-actions";
import { aiRedteamCopy, isResult, severityLabel, type Severity } from "../../../ai-redteam-copy";
import { isLocale } from "../../../messages";
import { formatWhen } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { Submit } from "../../../submit";

type Run = {
  id: string; ai_asset_id: string; asset_name: string | null; model: string;
  state: string; reason: string; total: number; failed: number; max_severity: Severity | null;
  requested_by: string; queued_at: string;
};
type Probe = { code: string; owasp: string; title: string; severity: Severity; remediation: string };
type History = { runs: Run[]; probes: Probe[] };
type Asset = { id: string; name: string; kind: string; approved: boolean };

export default async function AiRedteam({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const session = await currentSession();
  if (!session?.username) redirect(`/${locale}/sign-in`);
  const t = aiRedteamCopy[locale];
  const result = (await searchParams).result;
  const [histRes, assetRes] = await Promise.all([
    inventoryRequest("/ai-redteam?limit=50"),
    inventoryRequest("/ai-defense/assets"),
  ]);
  const data: History | null = histRes?.ok ? await histRes.json() : null;
  const assetBody = assetRes?.ok ? await assetRes.json() : null;
  const approved: Asset[] = (assetBody?.assets ?? []).filter((a: Asset) => a.approved);
  const admin = assetBody?.role === "admin";
  const when = formatWhen(locale);
  const reason = (code: string) => t.reasons[code] ?? code;

  return (
    <div className="inventory ai-redteam-page">
      <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
      {isResult(result) && <p className={result === "queued" ? "ok" : "error"} role="status">{t.results[result]}</p>}
      <div className="ra-boundary"><p className="small">{t.safety}</p><p className="small muted">{t.boundary}</p></div>
      {!data ? <p className="error" role="alert">{t.error}</p> : <>
        {admin && (
          <section className="panel inventory-panel" aria-labelledby="art-start">
            <h2 id="art-start">{t.start}</h2>
            {!assetBody ? <p className="error" role="alert">{t.assetError}</p> : !approved.length ? <p className="muted">{t.assetNone}</p> : (
              <form action={startAssessment.bind(null, locale)} className="ra-form">
                <label>{t.asset}
                  <select name="ai_asset_id" required defaultValue="">
                    <option value="" disabled>{t.pickAsset}</option>
                    {approved.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                  </select>
                </label>
                <Submit className="btn" label={t.start} pending={t.starting} />
              </form>
            )}
          </section>
        )}
        <section className="panel inventory-panel" aria-labelledby="art-hist">
          <h2 id="art-hist">{t.history} <span className="count">{data.runs.length}</span></h2>
          {!data.runs.length ? <p className="muted">{t.none}</p> : (
            <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr>
                <th scope="col">{t.cols.when}</th><th scope="col">{t.cols.asset}</th>
                <th scope="col">{t.cols.model}</th><th scope="col">{t.cols.state}</th><th scope="col">{t.cols.result}</th>
              </tr></thead>
              <tbody>{data.runs.map((r) => (
                <tr key={r.id}>
                  <td data-label={t.cols.when} className="small">{when(r.queued_at)}</td>
                  <td data-label={t.cols.asset}><Link href={`/${locale}/ai-redteam/${r.id}`} aria-label={`${r.asset_name ?? t.run} · ${when(r.queued_at)}`}><b>{r.asset_name ?? "—"}</b></Link></td>
                  <td data-label={t.cols.model} className="small">{r.model || "—"}</td>
                  <td data-label={t.cols.state}>{t.state[r.state] ?? r.state}</td>
                  <td data-label={t.cols.result}>
                    {r.state === "done"
                      ? <span className={`chip tone-${r.failed ? "high" : "ok"}`}>{r.failed}/{r.total} {t.failed}{r.max_severity ? ` · ${severityLabel[r.max_severity][locale]}` : ""}</span>
                      : <span className="muted small">{r.reason ? reason(r.reason) : (t.state[r.state] ?? r.state)}</span>}
                  </td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </section>
      </>}
    </div>
  );
}
