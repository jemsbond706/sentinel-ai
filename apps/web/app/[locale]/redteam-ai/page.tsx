import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { generatePlan } from "../../redteam-ai-actions";
import { isResult, KINDS, redteamAiCopy } from "../../redteam-ai-copy";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";

type Plan = { id: string; seq: number; created_at: string; created_by: string | null; target_name: string; target_kind: string; within_scope: boolean; ai_used: boolean; phases: number };
type History = { plans: Plan[]; kinds: string[]; role: "admin" | "viewer" };
type Scope = { id: string; title: string; status: string };

export default async function RedteamAi({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = redteamAiCopy[locale];
  const result = (await searchParams).result;
  const [histRes, scopeRes] = await Promise.all([
    inventoryRequest("/redteam-ai?limit=50"),
    inventoryRequest("/scope/authorizations"),
  ]);
  const data: History | null = histRes?.ok ? await histRes.json() : null;
  const scopes: Scope[] = scopeRes?.ok ? ((await scopeRes.json()).authorizations ?? []).filter((a: Scope) => a.status === "approved") : [];
  const when = formatWhen(locale);
  const admin = data?.role === "admin";

  return (
    <AppShell locale={locale}>
      <div className="inventory redteam-ai-page">
        <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
        {isResult(result) && <p className="error" role="status">{t.results[result]}</p>}
        <div className="ra-boundary"><p className="small">{t.safety}</p><p className="small muted">{t.boundary}</p></div>
        {!data ? <p className="error" role="alert">{t.error}</p> : <>
          {admin && (
            <section className="panel inventory-panel" aria-labelledby="ra-gen">
              <h2 id="ra-gen">{t.generate}</h2>
              <form action={generatePlan.bind(null, locale)} className="ra-form">
                <div className="ra-grid">
                  <label>{t.name}<input name="target_name" maxLength={160} required placeholder="DMZ web, field phones…" /></label>
                  <label>{t.kind}<select name="target_kind" defaultValue="host">{KINDS.map((k) => <option key={k} value={k}>{t.kindName[k]}</option>)}</select></label>
                  <label>{t.scope}<select name="scope_ref" defaultValue="">
                    <option value="">{t.scopeNone}</option>
                    {scopes.map((s) => <option key={s.id} value={s.id}>{s.title}</option>)}</select></label>
                </div>
                <Submit className="btn" label={t.generate} pending={t.generating} />
              </form>
            </section>
          )}
          <section className="panel inventory-panel" aria-labelledby="ra-hist">
            <h2 id="ra-hist">{t.history} <span className="count">{data.plans.length}</span></h2>
            {!data.plans.length ? <p className="muted">{t.none}</p> : (
              <div className="table-wrap"><table className="sec-table stack-mobile">
                <thead><tr><th scope="col">{t.cols.when}</th><th scope="col">{t.cols.target}</th><th scope="col">{t.cols.type}</th><th scope="col">{t.cols.scope}</th><th scope="col">{t.cols.by}</th></tr></thead>
                <tbody>{data.plans.map((p) => (
                  <tr key={p.id}>
                    <td data-label={t.cols.when} className="small">{when(p.created_at)}</td>
                    <td data-label={t.cols.target}><Link href={`/${locale}/redteam-ai/${p.id}`}><b>{p.target_name}</b></Link></td>
                    <td data-label={t.cols.type}>{t.kindName[p.target_kind as keyof typeof t.kindName] ?? p.target_kind}</td>
                    <td data-label={t.cols.scope}><span className={`chip tone-${p.within_scope ? "ok" : "high"}`}>{p.within_scope ? t.withinScope : t.outOfScope}</span></td>
                    <td data-label={t.cols.by} className="small">{p.created_by ?? "—"}</td>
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
