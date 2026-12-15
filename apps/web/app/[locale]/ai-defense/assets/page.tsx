import { notFound, redirect } from "next/navigation";
import { createAsset, deleteAsset, setAssetApproval } from "../../../ai-defense-actions";
import { aiAssetKinds, aiCopy, aiDataAccess, aiResultOf, type AiAsset } from "../../../ai-defense-copy";
import { isLocale } from "../../../messages";
import { CreatePanel } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { AppShell } from "../../../shell/AppShell";
import { Submit } from "../../../submit";

/** AI asset inventory. Each row is a small security passport: approval, data reach and an explained risk. */
export default async function AiAssets({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = aiCopy[locale];
  const a = t.assets;
  const search = await searchParams;
  const result = aiResultOf(search.result);
  const response = await inventoryRequest("/ai-defense/assets");
  const body: { assets: AiAsset[]; role: "admin" | "viewer" } | null = response?.ok ? await response.json() : null;
  const admin = body?.role === "admin";
  const failed = result !== null && result !== "saved";

  return (
    <AppShell locale={locale}>
      <div className="inventory secops ai-defense">
        <header className="page-head">
          <div><h1>{a.title}</h1><p className="muted">{a.intro}</p></div>
          {body && !admin && <div className="page-actions"><p className="readonly-note">{t.common.viewer}</p></div>}
        </header>
        {result && <p className={failed ? "error" : "panel"} role={failed ? "alert" : "status"}>{t.results[result]}</p>}
        {!body && <p className="error" role="alert">{t.results.error}</p>}

        {admin && <CreatePanel title={a.create} open={search.new === "1" || failed || (body !== null && !body.assets.length)}>
          <form className="inventory-form scope-form" action={createAsset.bind(null, locale)}>
            <label>{a.name}<input name="name" required minLength={2} maxLength={120} /></label>
            <label>{a.kind}<select name="kind" required defaultValue="cloud_service">
              {aiAssetKinds.map((k) => <option key={k} value={k}>{a.kinds[k]}</option>)}
            </select></label>
            <label>{a.provider}<input name="provider" maxLength={80} /></label>
            <label>{a.owner}<input name="owner" maxLength={80} /></label>
            <label className="wide">{a.endpoint}<input name="endpoint" maxLength={300} placeholder="https://" /></label>
            <label>{a.dataAccess}<select name="data_access" defaultValue="none">
              {aiDataAccess.map((d) => <option key={d} value={d}>{a.access[d]}</option>)}
            </select></label>
            <label className="log-check inline"><input type="checkbox" name="approved" />{a.approved}</label>
            <label className="wide">{a.notes}<textarea name="notes" rows={2} maxLength={2000} /></label>
            <Submit label={a.create} pending={t.common.saving} />
          </form>
        </CreatePanel>}

        <section className="panel inventory-panel" aria-labelledby="ai-assets-title">
          <h2 id="ai-assets-title">{a.title}</h2>
          {body && !body.assets.length && <p className="muted">{a.empty}</p>}
          {body && !!body.assets.length && <div className="table-wrap"><table className="ai-assets">
            <thead><tr>
              <th scope="col">{a.name}</th><th scope="col">{a.kind}</th><th scope="col">{a.dataAccess}</th>
              <th scope="col">{a.risk}</th><th scope="col">{a.openEvents}</th>{admin && <th scope="col"><span className="sr-only">{t.common.action}</span></th>}
            </tr></thead>
            <tbody>
              {body.assets.map((item) => (
                <tr key={item.id}>
                  <td>
                    <b>{item.name}</b>{" "}
                    {item.approved ? <span className="chip">{a.approvedChip}</span> : <span className="chip sev sev-high">{a.shadow}</span>}
                    <br /><small className="muted">{[item.provider, item.owner, item.endpoint].filter(Boolean).join(" · ")}</small>
                  </td>
                  <td>{a.kinds[item.kind]}</td>
                  <td>{a.access[item.data_access]}</td>
                  <td><span className={`chip sev sev-${item.risk}`} title={a.riskWhy[item.risk]}>{t.severity[item.risk]}</span>
                    <br /><small className="muted">{a.riskWhy[item.risk]}</small></td>
                  <td>{item.open_events}</td>
                  {admin && <td className="row-actions">
                    <form action={setAssetApproval.bind(null, locale, item, !item.approved)}>
                      <Submit label={item.approved ? a.revoke : a.approve} pending={t.common.saving} className="btn small" />
                    </form>
                    <details className="confirm">
                      <summary>{a.remove}</summary>
                      <form action={deleteAsset.bind(null, locale, item.id)}>
                        <Submit label={a.removeConfirm} pending={t.common.saving} className="btn small danger" />
                      </form>
                    </details>
                  </td>}
                </tr>
              ))}
            </tbody>
          </table></div>}
        </section>
      </div>
    </AppShell>
  );
}
