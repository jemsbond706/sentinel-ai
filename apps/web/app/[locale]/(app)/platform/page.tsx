import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../../messages";
import { createAccount, createOrg, createPlatformSystem, deletePlatformSystem, issueEnrollmentCode, renameOrg, resetPassword, setDisabled, updateAccount } from "../../../platform-actions";
import { environments, isPlatformCode, platformCopy, systemKinds, type Overview } from "../../../platform-copy";
import { CreateAccountForm, ResetPasswordButton } from "../../../platform-forms";
import { CreatePanel, Kpis, formatWhen } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { Submit } from "../../../submit";

const tabs = ["orgs", "accounts", "systems", "audit"] as const;

export default async function Platform({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const session = await currentSession();
  if (!session) redirect(`/${locale}/sign-in`);
  const t = platformCopy[locale];
  const search = await searchParams;
  const tab = tabs.find((value) => value === search.tab) ?? "accounts";
  const result = isPlatformCode(search.result) ? search.result : null;
  const response = await inventoryRequest("/platform/overview");
  const data: Overview | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  const failed = result !== null && result !== "saved";

  return (
    <>
      <div className="inventory secops platform">
        <header className="page-head">
          <div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div>
        </header>
        {!data && <p className="error" role="alert">{response?.status === 403 ? t.operatorNote : t.results.error}</p>}
        {result && <p className={failed ? "error" : "panel"} role={failed ? "alert" : "status"}>{t.results[result]}</p>}
        {data && <>
          <Kpis items={[
            { label: t.kpi.orgs, value: data.organizations.length, tone: "ok" },
            { label: t.kpi.accounts, value: data.accounts.length, tone: "low" },
            { label: t.kpi.disabled, value: data.accounts.filter((a) => a.disabled).length, tone: "muted" },
            { label: t.kpi.pending, value: data.accounts.filter((a) => a.must_change_password).length, tone: "medium" },
            { label: t.kpi.systems, value: data.systems.length, tone: "low" },
          ]} />
          <p className="muted"><small>{t.operatorNote}</small></p>
          <nav className="tabs" aria-label={t.title}>
            {tabs.map((id) => <Link key={id} href={`/${locale}/platform?tab=${id}`} aria-current={tab === id ? "page" : undefined}>
              {t.tabs[id]} {id !== "audit" && <span className="count">{id === "orgs" ? data.organizations.length : id === "accounts" ? data.accounts.length : data.systems.length}</span>}
            </Link>)}
          </nav>

          {tab === "orgs" && <>
            <CreatePanel title={t.org.create} open={!data.organizations.length || (failed && search.tab === "orgs")}>
              <form className="inventory-form scope-form" action={createOrg.bind(null, locale)}>
                <label>{t.org.name}<input name="display_name" required maxLength={120} /></label>
                <label>{t.org.slug}<input name="slug" required minLength={3} maxLength={40} pattern="[a-z0-9][a-z0-9\-]{1,38}[a-z0-9]" spellCheck={false} />
                  <small className="muted">{t.org.slugHint}</small></label>
                <Submit label={t.org.create} pending="…" />
              </form>
            </CreatePanel>
            <section className="panel inventory-panel">
              <h2>{t.tabs.orgs}</h2>
              {!data.organizations.length ? <p className="muted">{t.org.empty}</p> : <div className="table-wrap"><table className="sec-table stack-mobile">
                <thead><tr><th scope="col">{t.org.name}</th><th scope="col">{t.org.slug}</th><th scope="col">{t.org.members}</th>
                  <th scope="col">{t.org.assets}</th><th scope="col">{t.org.systems}</th><th scope="col">{t.org.created}</th><th scope="col">{t.org.rename}</th></tr></thead>
                <tbody>{data.organizations.map((o) => <tr key={o.id}>
                  <td data-label={t.org.name}>{o.display_name}</td><td data-label={t.org.slug}><code>{o.slug}</code></td>
                  <td data-label={t.org.members}>{o.members}</td><td data-label={t.org.assets}>{o.assets}</td><td data-label={t.org.systems}>{o.systems}</td>
                  <td data-label={t.org.created}>{when(o.created_at)}</td>
                  <td data-label={t.org.rename}><form className="inline-form" action={renameOrg.bind(null, locale, o.id)}>
                    <input name="display_name" required maxLength={120} defaultValue={o.display_name} aria-label={`${t.org.rename}: ${o.slug}`} />
                    <button className="btn small">{t.account.move}</button></form></td>
                </tr>)}</tbody>
              </table></div>}
            </section>
          </>}

          {tab === "accounts" && <>
            <CreatePanel title={t.account.create} open={search.new === "1"}>
              <CreateAccountForm locale={locale} orgs={data.organizations} action={createAccount.bind(null, locale)} />
            </CreatePanel>
            <section className="panel inventory-panel">
              <h2>{t.tabs.accounts}</h2>
              <p className="muted"><small>{t.account.disableHint}</small></p>
              {!data.accounts.length ? <p className="muted">{t.account.empty}</p> : <div className="table-wrap"><table className="sec-table stack-mobile">
                <thead><tr><th scope="col">{t.account.username}</th><th scope="col">{t.account.status}</th>
                  <th scope="col">{t.account.org} · {t.account.role} · {t.account.mode}</th><th scope="col"><span className="sr-only">{t.account.reset}</span></th></tr></thead>
                <tbody>{data.accounts.map((a) => {
                  const me = a.username === data.me;
                  return <tr key={a.id} className={a.disabled ? "is-disabled" : ""}>
                    <td data-label={t.account.username}><strong>{a.username}</strong>{me && <small className="muted"> ({t.account.you})</small>}
                      {a.platform_operator && <> <span className="chip">{t.account.operator}</span></>}</td>
                    <td data-label={t.account.status}>
                      <span className={`chip ${a.disabled ? "sev sev-medium" : ""}`}>{a.disabled ? t.account.disabled : t.account.active}</span>
                      {a.must_change_password && <> <span className="chip sev sev-low">{t.account.mustChange}</span></>}
                      {!me && <form className="inline-form" action={setDisabled.bind(null, locale, a.id, !a.disabled)}>
                        <button className={`btn small ${a.disabled ? "" : "danger"}`}>{a.disabled ? t.account.enable : t.account.disable}</button></form>}
                    </td>
                    <td data-label={`${t.account.org} · ${t.account.role} · ${t.account.mode}`}>
                      <form className="inline-form" action={updateAccount.bind(null, locale, a.id, Boolean(a.org_id))}>
                        <select name="org_id" defaultValue={a.org_id ?? ""} aria-label={t.account.org} disabled={me}>
                          <option value="">{t.account.none}</option>
                          {data.organizations.map((o) => <option key={o.id} value={o.id}>{o.display_name}</option>)}
                        </select>
                        <select name="role" defaultValue={a.role ?? "viewer"} aria-label={t.account.role}>
                          <option value="viewer">{t.roles.viewer}</option><option value="admin">{t.roles.admin}</option>
                        </select>
                        <select name="mode" defaultValue={a.mode} aria-label={t.account.mode}>
                          <option value="easy">{t.modes.easy}</option><option value="professional">{t.modes.professional}</option><option value="expert">{t.modes.expert}</option>
                        </select>
                        {me && a.org_id && <input type="hidden" name="org_id" value={a.org_id} />}
                        <button className="btn small">{t.account.move}</button>
                      </form>
                    </td>
                    <td>{!me && <><ResetPasswordButton locale={locale} action={resetPassword.bind(null, locale, a.id)} /><ResetPasswordButton locale={locale} label={t.account.mfaCode} action={issueEnrollmentCode.bind(null, locale, a.id)} /></>}</td>
                  </tr>;
                })}</tbody>
              </table></div>}
            </section>
          </>}

          {tab === "systems" && <>
            <CreatePanel title={t.system.create} open={!data.systems.length || (failed && search.tab === "systems")}>
              <form className="inventory-form scope-form" action={createPlatformSystem.bind(null, locale)}>
                <label>{t.system.org}<select name="org_id" required defaultValue={data.organizations[0]?.id ?? ""}>
                  {data.organizations.map((o) => <option key={o.id} value={o.id}>{o.display_name}</option>)}
                </select></label>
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
            </CreatePanel>
            <section className="panel inventory-panel">
              <h2>{t.tabs.systems}</h2>
              {!data.systems.length ? <p className="muted">{t.system.empty}</p> : <div className="table-wrap"><table className="sec-table stack-mobile">
                <thead><tr><th scope="col">{t.system.org}</th><th scope="col">{t.system.name}</th><th scope="col">{t.system.kind}</th>
                  <th scope="col">{t.system.location}</th><th scope="col">{t.system.environment}</th><th scope="col">{t.system.by}</th>
                  <th scope="col"><span className="sr-only">{t.system.remove}</span></th></tr></thead>
                <tbody>{data.systems.map((s) => <tr key={s.id}>
                  <td data-label={t.system.org}>{s.org_name}</td><td data-label={t.system.name}>{s.name}</td>
                  <td data-label={t.system.kind}>{t.kinds[s.kind]}</td><td data-label={t.system.location}><code>{s.location}</code></td>
                  <td data-label={t.system.environment}>{t.environments[s.environment]}</td><td data-label={t.system.by}>{s.created_by}</td>
                  <td><form action={deletePlatformSystem.bind(null, locale, s.org_id ?? "", s.id)}><button className="btn small danger">{t.system.remove}</button></form></td>
                </tr>)}</tbody>
              </table></div>}
            </section>
          </>}

          {tab === "audit" && <section className="panel inventory-panel">
            <h2>{t.tabs.audit}</h2>
            {!data.audit.length ? <p className="muted">{t.audit.empty}</p> : <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr><th scope="col">{t.audit.when}</th><th scope="col">{t.audit.who}</th><th scope="col">{t.audit.action}</th><th scope="col">{t.audit.target}</th></tr></thead>
              <tbody>{data.audit.map((e, i) => <tr key={i}>
                <td data-label={t.audit.when}>{when(e.at)}</td><td data-label={t.audit.who}>{e.actor}</td>
                <td data-label={t.audit.action}><code>{e.action}</code></td>
                <td data-label={t.audit.target}>{e.target}{Object.keys(e.details).length > 0 && <small className="muted"> · {Object.entries(e.details).map(([k, v]) => `${k}=${v ?? "—"}`).join(", ")}</small>}</td>
              </tr>)}</tbody>
            </table></div>}
          </section>}
        </>}
      </div>
    </>
  );
}
