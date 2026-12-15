import { notFound, redirect } from "next/navigation";
import Link from "next/link";
import { isLocale } from "../../messages";
import { createOrgSystem, deleteOrgSystem } from "../../platform-actions";
import { environments, isPlatformCode, platformCopy, systemKinds, type OrgSystem } from "../../platform-copy";
import { CreatePanel, formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";

export default async function Systems({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = platformCopy[locale];
  const search = await searchParams;
  const result = isPlatformCode(search.result) ? search.result : null;
  const response = await inventoryRequest("/systems");
  const body: { systems: OrgSystem[]; role: "admin" | "viewer" } | null = response?.ok ? await response.json() : null;
  const admin = body?.role === "admin";
  const failed = result !== null && result !== "saved";
  const when = formatWhen(locale);

  return (
    <AppShell locale={locale}>
      <div className="inventory secops systems">
        <header className="page-head">
          <div><h1>{t.systemsPage.title}</h1><p className="muted">{t.systemsPage.intro}</p></div>
          <div className="page-actions">{admin ? <Link className="btn primary" href={`/${locale}/systems?new=1#new`}>+ {t.system.create}</Link>
            : body && <p className="readonly-note">{t.systemsPage.viewer}</p>}</div>
        </header>
        {result && <p className={failed ? "error" : "panel"} role={failed ? "alert" : "status"}>{t.results[result]}</p>}
        {!body && <p className="error" role="alert">{t.results.error}</p>}
        {admin && <CreatePanel title={t.system.create} open={search.new === "1" || failed || !body?.systems.length}>
          <form className="inventory-form scope-form" action={createOrgSystem.bind(null, locale)}>
            <label>{t.system.name}<input name="name" required maxLength={120} /></label>
            <label>{t.system.kind}<select name="kind" defaultValue="web_app">
              {systemKinds.map((k) => <option key={k} value={k}>{t.kinds[k]}</option>)}</select></label>
            <label>{t.system.location}<input name="location" required maxLength={300} spellCheck={false} />
              <small className="muted">{t.system.locationHint}</small></label>
            <label>{t.system.environment}<select name="environment" defaultValue="production">
              {environments.map((e) => <option key={e} value={e}>{t.environments[e]}</option>)}</select></label>
            <label className="wide">{t.system.description}<textarea name="description" maxLength={2000} rows={2} /></label>
            <Submit label={t.system.create} pending="…" />
          </form>
        </CreatePanel>}
        {body && <section className="panel inventory-panel">
          <h2>{t.tabs.systems}</h2>
          {!body.systems.length ? <p className="muted">{t.system.empty}</p> : <div className="table-wrap"><table className="sec-table stack-mobile">
            <thead><tr><th scope="col">{t.system.name}</th><th scope="col">{t.system.kind}</th><th scope="col">{t.system.location}</th>
              <th scope="col">{t.system.environment}</th><th scope="col">{t.system.by}</th>{admin && <th scope="col"><span className="sr-only">{t.system.remove}</span></th>}</tr></thead>
            <tbody>{body.systems.map((s) => <tr key={s.id}>
              <td data-label={t.system.name}><strong>{s.name}</strong>{s.description && <><br /><small className="muted">{s.description}</small></>}</td>
              <td data-label={t.system.kind}>{t.kinds[s.kind]}</td><td data-label={t.system.location}><code>{s.location}</code></td>
              <td data-label={t.system.environment}>{t.environments[s.environment]}</td>
              <td data-label={t.system.by}>{s.created_by}<br /><small className="muted">{when(s.created_at)}</small></td>
              {admin && <td><form action={deleteOrgSystem.bind(null, locale, s.id)}><button className="btn small danger">{t.system.remove}</button></form></td>}
            </tr>)}</tbody>
          </table></div>}
        </section>}
      </div>
    </AppShell>
  );
}
