import { notFound, redirect } from "next/navigation";
import { savePolicy } from "../../ai-defense-actions";
import { aiCopy, aiModes, aiResultOf, aiSeverities, type AiMode, type AiSeverity } from "../../ai-defense-copy";
import { AiFirewallConsole } from "../../ai-firewall-console";
import { isLocale } from "../../messages";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";

/** AI Firewall: the organization's policy and a console to check what it does with a text. */
export default async function AiFirewall({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = aiCopy[locale];
  const f = t.firewall;
  const result = aiResultOf((await searchParams).result);
  const response = await inventoryRequest("/ai-defense/policy");
  const policy: { mode: AiMode; min_severity: AiSeverity; role: "admin" | "viewer" } | null = response?.ok ? await response.json() : null;
  const admin = policy?.role === "admin";

  return (
    <AppShell locale={locale}>
      <div className="inventory secops ai-defense">
        <header className="page-head">
          <div><h1>{f.title}</h1><p className="muted">{f.intro}</p></div>
          {policy && !admin && <div className="page-actions"><p className="readonly-note">{t.common.viewer}</p></div>}
        </header>
        {result && <p className={result === "saved" ? "panel" : "error"} role={result === "saved" ? "status" : "alert"}>{t.results[result]}</p>}
        {!policy && <p className="error" role="alert">{t.results.error}</p>}
        {policy && <section className="panel inventory-panel" aria-labelledby="ai-policy-title">
          <h2 id="ai-policy-title">{f.policy}</h2>
          <p><b>{f.current}:</b> {t.modeShort[policy.mode]} · {f.minSeverity}: {t.severity[policy.min_severity]}</p>
          {admin ? <form className="inventory-form scope-form" action={savePolicy.bind(null, locale)}>
            <fieldset className="wide ai-modes">
              <legend>{f.mode}</legend>
              {aiModes.map((m) => <label key={m} className="log-check"><input type="radio" name="mode" value={m} defaultChecked={m === policy.mode} />{t.modes[m]}</label>)}
            </fieldset>
            <label>{f.minSeverity}<select name="min_severity" defaultValue={policy.min_severity}>
              {[...aiSeverities].reverse().map((s) => <option key={s} value={s}>{t.severity[s]}</option>)}
            </select></label>
            <Submit label={f.save} pending={t.common.saving} />
          </form> : <><ul>{aiModes.map((m) => <li key={m}>{t.modes[m]}</li>)}</ul><p className="muted">{f.viewer}</p></>}
        </section>}
        {admin && <AiFirewallConsole locale={locale} />}
      </div>
    </AppShell>
  );
}
