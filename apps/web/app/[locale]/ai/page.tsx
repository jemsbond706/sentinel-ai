import { notFound, redirect } from "next/navigation";
import { load } from "../../api";
import { AiAsk } from "../../ai-ask";
import { AppShell } from "../../app-shell";
import { isLocale } from "../../messages";
import { Notice } from "../../notice";
import { saveSecuritySettings } from "../../security-actions";
import { sec } from "../../security-copy";
import { Submit } from "../../submit";

type Status = {
  mode: string; role: "admin" | "viewer";
  ollama: { configured: boolean; model: string; reachable: boolean; model_ready: boolean; allowed: boolean };
  claude: { configured: boolean; consent_at: string | null; budget_usd: number; month_spend_usd: number;
    routing: { tier: string; model: string; effort: string; input_per_mtok: number | null; output_per_mtok: number | null }[] };
  usage: { provider: string; model: string; tier: string | null; requests: number; input_tokens: number; output_tokens: number; cache_read_tokens: number; cost_usd: number }[];
  recent: { occurred_at: string; provider: string; model: string | null; tier: string | null; task: string; effort: string | null; status: string; reason: string | null; cost_usd: number; latency_ms: number | null }[];
};
type Overview = { settings: { ai_mode: string; site_name: string; site_lat: number; site_lon: number } };
type Rule = { key: string; enabled: boolean; threshold: number; window_seconds: number; kind: string };

export default async function Ai({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = sec[locale];
  const query = await searchParams;
  const [status, overview, rules] = await Promise.all([
    load<Status>("/ai/status"), load<Overview>("/security/overview"), load<Rule[]>("/detection-rules"),
  ]);
  if (status.status === 401 || status.status === null) redirect(`/${locale}/sign-in`);
  const ai = status.data;
  const settings = overview.data?.settings;
  const check = (ok: boolean) => <span className={`dot ${ok ? "online" : "offline"}`} aria-hidden="true" />;
  return (
    <AppShell locale={locale} area="ai" title={t.ai} intro={t.aiIntro}>
      <Notice locale={locale} query={query} />
      <div className="ai-grid">
        <section className="panel">
          <h2>{t.mode}</h2>
          <p className="ai-mode">✦ {ai ? t.modes[ai.mode] : "—"}</p>
          {ai && <h3>{t.ollama}</h3>}
          {ai && <ul className="status-list" role="list">
            <li>{check(ai.ollama.configured)}{t.configured}: {ai.ollama.configured ? ai.ollama.model : "—"}</li>
            <li>{check(ai.ollama.reachable)}{t.reachable}</li>
            <li>{check(ai.ollama.model_ready)}{t.modelReady}</li>
            {ai.ollama.configured && !ai.ollama.allowed && <li>{check(false)}{t.notAllowed}</li>}
          </ul>}
          {ai?.role === "admin" && settings && <form className="inventory-form" action={saveSecuritySettings.bind(null, locale)}>
            <label>{t.mode}<select name="ai_mode" defaultValue={settings.ai_mode}>
              {Object.entries(t.modes).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
            </select></label>
            {ai.claude && <>
              <label className="monitoring-toggle"><input type="checkbox" name="claude_consent" defaultChecked={Boolean(ai.claude.consent_at)} /> {t.consent}</label>
              <label>{t.budget}<input name="claude_budget_usd" type="number" min={0} max={10000} step="0.5" defaultValue={ai.claude.budget_usd} /></label>
            </>}
            <h3>{t.site}</h3>
            <label>{t.siteName}<input name="site_name" defaultValue={settings.site_name} maxLength={80} required /></label>
            <label>{t.lat}<input name="site_lat" type="number" step="0.0001" min={-90} max={90} defaultValue={settings.site_lat} required /></label>
            <label>{t.lon}<input name="site_lon" type="number" step="0.0001" min={-180} max={180} defaultValue={settings.site_lon} required /></label>
            <Submit label={t.save} pending="…" />
          </form>}
        </section>
        <section className="panel">
          <h2>{t.ask}</h2>
          <AiAsk locale={locale} labels={{ ask: t.ask, placeholder: t.askPlaceholder, send: t.send, answer: t.answer,
            fallback: t.fallback, error: locale === "uz" ? "So‘rov bajarilmadi." : "The request failed." }} />
        </section>
      </div>
      {ai?.claude && <section className="panel section-gap claude-panel" aria-labelledby="claude-title">
        <div className="panel-head"><h2 id="claude-title">✦ {t.claude}</h2>
          <span className={`tag ${ai.claude.configured ? "done" : "subtle"}`}>{ai.claude.configured ? `${t.claudeKey} ✓` : t.claudeKeyMissing}</span></div>
        {ai.claude.consent_at && <p className="muted small">{t.consentAt}: {new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(new Date(ai.claude.consent_at))}</p>}
        <div className="budget">
          <div className="panel-head"><strong>{t.spent}</strong><span>${ai.claude.month_spend_usd.toFixed(2)} / ${ai.claude.budget_usd.toFixed(2)}</span></div>
          <span className="meter" aria-hidden="true"><span className={ai.claude.month_spend_usd >= ai.claude.budget_usd * 0.8 ? "hot" : ""}
            style={{ width: `${Math.min(100, ai.claude.budget_usd ? ai.claude.month_spend_usd / ai.claude.budget_usd * 100 : 100)}%` }} /></span>
          <p className="muted small">{t.budgetRule}</p>
        </div>
        <h3>{t.routing}</h3>
        <div className="table-wrap"><table className="table">
          <thead><tr><th scope="col">{t.tier}</th><th scope="col">{t.model}</th><th scope="col">{t.effort}</th><th scope="col">{t.price}</th></tr></thead>
          <tbody>{ai.claude.routing.map((row) => (
            <tr key={row.tier}><td><span className={`tier-pill ${row.tier}`}>{row.tier}</span><br /><span className="muted small">{t.tiers[row.tier]}</span></td>
              <td><code>{row.model}</code></td><td>{row.effort}</td>
              <td>{row.input_per_mtok === null ? "—" : `$${row.input_per_mtok} / $${row.output_per_mtok}`}</td></tr>
          ))}</tbody>
        </table></div>
        <h3>{t.usage}</h3>
        {!ai.usage.length ? <p className="empty">{t.usageEmpty}</p> : <div className="table-wrap"><table className="table">
          <thead><tr><th scope="col">{t.model}</th><th scope="col">{t.requests}</th><th scope="col">{t.tokens}</th><th scope="col">{t.cost}</th></tr></thead>
          <tbody>{ai.usage.map((row, index) => (
            <tr key={index}><td><code>{row.model}</code>{row.tier && <span className={`tier-pill ${row.tier}`}>{row.tier}</span>}</td><td>{row.requests}</td>
              <td>{(row.input_tokens ?? 0).toLocaleString(locale)} / {(row.output_tokens ?? 0).toLocaleString(locale)} / {(row.cache_read_tokens ?? 0).toLocaleString(locale)}</td>
              <td>${(row.cost_usd ?? 0).toFixed(4)}</td></tr>
          ))}</tbody>
        </table></div>}
        {ai.recent.length > 0 && <details className="guide"><summary>{t.recent} · {ai.recent.length}</summary>
          <ul className="rows" role="list">{ai.recent.map((row, index) => (
            <li key={index}><span>{row.task} · <code>{row.model ?? row.provider}</code>{row.effort ? ` · ${row.effort}` : ""}</span>
              <span className={`tag ${row.status === "ok" ? "done" : row.status === "error" ? "failed" : "queued"}`}>{row.status}</span>
              <span className="muted">${row.cost_usd.toFixed(4)}{row.latency_ms ? ` · ${row.latency_ms} ms` : ""}</span>
              <span className="muted small">{row.reason ?? ""}</span></li>
          ))}</ul>
        </details>}
      </section>}
      <section className="panel section-gap">
        <h2>{t.anomalies}</h2>
        <p className="muted">{t.anomaliesHelp}</p>
        <ul className="rows" role="list">
          {rules.data?.filter((rule) => rule.kind === "anomaly").map((rule) => (
            <li key={rule.key}><strong>{t.ruleNames[rule.key]}</strong><span className="muted">z ≥ {rule.threshold}</span>
              <span className="muted">{rule.window_seconds}s</span><span className={`tag ${rule.enabled ? "done" : "subtle"}`}>{rule.enabled ? "ON" : "OFF"}</span></li>
          ))}
        </ul>
      </section>
      <section className="panel section-gap">
        <h2>{t.ollamaSetup}</h2>
        <ol className="steps-list">{t.ollamaSteps.map((step) => <li key={step}><code>{step}</code></li>)}</ol>
      </section>
    </AppShell>
  );
}
