import { notFound, redirect } from "next/navigation";
import { load } from "../../api";
import { AiAsk } from "../../ai-ask";
import { AppShell } from "../../app-shell";
import { isLocale } from "../../messages";
import { Notice } from "../../notice";
import { saveSecuritySettings } from "../../security-actions";
import { sec } from "../../security-copy";
import { Submit } from "../../submit";

type Status = { mode: string; role: "admin" | "viewer"; ollama: { configured: boolean; model: string; reachable: boolean; model_ready: boolean; allowed: boolean } };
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
