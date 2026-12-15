import Link from "next/link";
import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { setDemo } from "../../ai-defense-actions";
import { aiCopy, aiResultOf, aiSeverities, fillN, type AiFigures, type AiOverview } from "../../ai-defense-copy";
import { Direction, loadAiOverview } from "../../directions";
import { isLocale, type Locale } from "../../messages";
import { modeCookie, parseMode } from "../../preferences";
import { currentSession } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";
import { SeverityDonut, ZoneHero, type Step } from "../../zone-hero";

/** Bars for a small count series; the numbers stay readable as text for screen readers. */
function Bars({ label, items }: { label: string; items: { key: string; name: string; value: number }[] }) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <ul className="ai-bars" role="list" aria-label={label}>
      {items.map((i) => (
        <li key={i.key}>
          <span className="ai-bar-name">{i.name}</span>
          <span className="ai-bar-track" aria-hidden="true"><i style={{ width: `${(i.value / max) * 100}%` }} /></span>
          <b>{i.value}</b>
        </li>
      ))}
    </ul>
  );
}

function Figures({ locale, f, days, demo }: { locale: Locale; f: AiFigures; days: number; demo?: boolean }) {
  const t = aiCopy[locale];
  const categories = Object.entries(f.by_category).map(([key, value]) => ({ key, name: t.categories[key as keyof typeof t.categories] ?? key, value: value ?? 0 }));
  const actions = Object.entries(f.by_action).map(([key, value]) => ({ key, name: t.actions[key as keyof typeof t.actions] ?? key, value: value ?? 0 }));
  const peak = Math.max(1, ...f.timeline.map((d) => d.count));
  return (
    <div className={`ai-figures${demo ? " is-demo" : ""}`}>
      <section className="panel" aria-labelledby={`cat-${demo ? "demo" : "real"}`}>
        <h2 id={`cat-${demo ? "demo" : "real"}`}>{fillN(t.byCategory, { d: days })}</h2>
        {categories.length ? <Bars label={fillN(t.byCategory, { d: days })} items={categories} /> : <p className="muted">{t.none}</p>}
      </section>
      <section className="panel" aria-labelledby={`act-${demo ? "demo" : "real"}`}>
        <h2 id={`act-${demo ? "demo" : "real"}`}>{fillN(t.byAction, { d: days })}</h2>
        {actions.length ? <Bars label={fillN(t.byAction, { d: days })} items={actions} /> : <p className="muted">{t.none}</p>}
      </section>
      <section className="panel ai-timeline-panel" aria-labelledby={`day-${demo ? "demo" : "real"}`}>
        <h2 id={`day-${demo ? "demo" : "real"}`}>{fillN(t.timeline, { d: days })}</h2>
        <ol className="ai-timeline" aria-label={f.timeline.map((d) => `${d.day}: ${d.count}`).join(", ")}>
          {f.timeline.map((d) => <li key={d.day} title={`${d.day}: ${d.count}`}><i style={{ height: `${(d.count / peak) * 100}%` }} /></li>)}
        </ol>
      </section>
    </div>
  );
}

/** AI Defense zone. Real figures only; demo figures appear in a separate, labelled panel while Demo Mode is on. */
export default async function AiDefense({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = aiCopy[locale];
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const result = aiResultOf((await searchParams).result);
  const got = await loadAiOverview();
  const o: AiOverview | null = got.state === "ok" ? got.data : null;
  const r = o?.real;
  const admin = o?.role === "admin";

  const steps: Step[] = [];
  if (r?.active_by_severity.critical) steps.push({ text: t.steps.critical, href: "/ai-defense/events?severity=critical&status=open" });
  if (o?.assets.unapproved) steps.push({ text: fillN(t.steps.shadow, { n: o.assets.unapproved }), href: "/ai-defense/assets" });
  if (o && !o.assets.total) steps.push({ text: t.steps.assets, href: "/ai-defense/assets?new=1#new" });
  if (r && !r.total) steps.push({ text: t.steps.firewall, href: "/ai-shield" });
  const verdict = !r ? "" : r.active_by_severity.critical ? fillN(t.verdict.critical, { n: r.active_by_severity.critical })
    : r.active ? fillN(t.verdict.active, { n: r.active }) : r.total ? t.verdict.calm : t.verdict.empty;

  return (
    <AppShell locale={locale}>
      <Direction locale={locale} id="ai" head={t.head}>
        {result && <p className={result === "saved" ? "panel" : "error"} role={result === "saved" ? "status" : "alert"}>{t.results[result]}</p>}
        {!o && <p className="error" role="alert">{t.results.error}</p>}
        {o && r && <>
          <ZoneHero locale={locale} mode={mode} steps={steps} verdict={verdict}
            tone={r.active_by_severity.critical ? "critical" : r.active || o.assets.unapproved ? "warn" : "calm"}
            visuals={[
              { title: t.bySeverity, hint: t.scoreHint, node: <SeverityDonut locale={locale} label={t.bySeverity} counts={r.active_by_severity} /> },
              { title: t.kpi.score, hint: t.scoreHint, node: <p className={`hero-number${o.risk_score.score < 70 ? " warn" : ""}`}>{o.risk_score.score}</p> },
            ]} />
          {!r.total && <p className="banner" role="note">{t.emptyHint}</p>}
          <dl className="sec-kpis">
            <div className={`sec-kpi tone-${r.active ? "high" : "ok"}`}><dt>{t.kpi.active}</dt><dd>{r.active}</dd></div>
            <div className={`sec-kpi tone-${r.active_by_severity.critical ? "critical" : "muted"}`}><dt>{t.kpi.critical}</dt><dd>{r.active_by_severity.critical}</dd></div>
            <div className={`sec-kpi tone-${o.assets.unapproved ? "high" : "ok"}`}><dt>{t.kpi.shadow}</dt><dd>{o.assets.unapproved}</dd></div>
            <div className={`sec-kpi tone-${o.risk_score.score < 70 ? "high" : "ok"}`}><dt>{t.kpi.score}</dt><dd>{o.risk_score.score}</dd></div>
            <div className="sec-kpi tone-muted"><dt>{t.kpi.mode}</dt><dd><Link href={`/${locale}/ai-shield`}>{t.modeShort[o.policy.mode]}</Link></dd></div>
            <div className="sec-kpi tone-muted"><dt>{t.kpi.total}</dt><dd>{r.total}</dd></div>
          </dl>
          {mode !== "easy" && !!Object.values(o.risk_score.penalties).some(Boolean) && (
            <details className="panel">
              <summary>{t.kpi.score}: {o.risk_score.score}</summary>
              <ul className="kv" role="list">
                {Object.entries(o.risk_score.penalties).filter(([, v]) => v > 0).map(([k, v]) => <li key={k}><span>{t.penalties[k] ?? k}</span><b>−{v}</b></li>)}
              </ul>
            </details>
          )}
          {mode !== "easy" && <Figures locale={locale} f={r} days={o.days} />}
          {r.active > 0 && <div className="sev-bar" role="img" aria-label={aiSeverities.map((s) => `${t.severity[s]}: ${r.active_by_severity[s]}`).join(", ")}>
            {aiSeverities.map((s) => r.active_by_severity[s] > 0 && <span key={s} className={`sev-${s}`} style={{ flexGrow: r.active_by_severity[s] }}>{r.active_by_severity[s]}</span>)}
          </div>}

          {o.demo && (
            <section className="panel ai-demo" aria-labelledby="ai-demo-title">
              <h2 id="ai-demo-title">{t.demo.title} <span className="chip kind-chip kind-simulated">{t.events.demoChip}</span></h2>
              <p className="banner synthetic" role="note">{t.demo.banner}</p>
              <p><Link href={`/${locale}/ai-defense/events?demo=1`}>{t.events.title} ({o.demo.total}) →</Link></p>
              <Figures locale={locale} f={o.demo} days={o.days} demo />
            </section>
          )}
          {admin && (
            <form className="inventory-form" action={setDemo.bind(null, locale, !o.policy.demo_enabled)}>
              {!o.policy.demo_enabled && <p className="muted small">{t.demo.hint}</p>}
              <Submit label={o.policy.demo_enabled ? t.demo.off : t.demo.on} pending={t.common.saving} className="btn" />
            </form>
          )}
        </>}
      </Direction>
    </AppShell>
  );
}
