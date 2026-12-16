import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { Direction, Value, loadScope, loadVulns } from "../../directions";
import { homeCopy } from "../../home-copy";
import { KnowledgeAsk } from "../../knowledge-ask";
import { isLocale } from "../../messages";
import { modeCookie, parseMode } from "../../preferences";
import { currentSession } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { SeverityDonut, ZoneHero, fill, type Step } from "../../zone-hero";
import { zonesCopy } from "../../zones-copy";
import { liveCopy } from "../../live-copy";
import { loadLive } from "../../live-data";
import { RedRadar, type RedFeed } from "../../red-radar";
import { OpsConsole, ZoneBoot } from "../../ops-console-view";

/** Red Team zone: verdict and pictures first, then the figures (not in Simple mode), the rule, the sections and the knowledge base. */
export default async function Red({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const k = homeCopy[locale].redKpi;
  const h = zonesCopy[locale].hero.red;
  const [scope, vulns, radar] = await Promise.all([loadScope(), loadVulns(), loadLive<RedFeed>("/live/red")]);
  const count = (status: string) => scope.state === "ok" ? scope.data.authorizations.filter((a) => a.status === status).length : null;
  const v = vulns.state === "ok" ? vulns.data.stats : null;
  const active = count("active");

  const steps: Step[] = [];
  if (v?.critical) steps.push({ text: h.stepCritical, href: "/vulnerabilities?severity=critical&active=1" });
  if (v?.overdue) steps.push({ text: fill(h.stepOverdue, { n: v.overdue }), href: "/vulnerabilities?active=1" });
  if (active === 0) steps.push({ text: h.stepScope, href: "/scope" });
  const visuals = v ? [
    { title: h.donut, hint: h.donutHint, node: <SeverityDonut locale={locale} label={h.donut} counts={{ critical: v.critical, high: v.high, medium: v.medium, low: v.low }} /> },
    { title: h.overdue, hint: h.overdueHint, node: <p className={`hero-number${v.overdue ? " warn" : ""}`}>{v.overdue}</p> },
  ] : [];
  const hero = v && (
    <ZoneHero locale={locale} mode={mode} steps={steps} visuals={visuals}
      tone={v.critical ? "critical" : v.active ? "warn" : "calm"}
      verdict={v.critical ? fill(h.verdictCritical, { n: v.critical }) : v.active ? fill(h.verdictOpen, { n: v.active }) : h.verdictCalm} />
  );
  return (
    <AppShell locale={locale}>
      <Direction locale={locale} id="red" after={<KnowledgeAsk locale={locale} category="penetration_testing" title={k.ask} />}>
        {hero}
        <ZoneBoot zone="red" locale={locale} values={{ scopes: radar?.totals.scopes ?? active ?? 0, targets: radar?.totals.in_scope ?? 0 }} />
        {radar && <RedRadar locale={locale} initial={radar} t={liveCopy[locale].red} common={liveCopy[locale].common} />}
        <OpsConsole zone="red" locale={locale} fullscreenLabels={{ on: liveCopy[locale].common.fullscreen, off: liveCopy[locale].common.exitFullscreen }} />
        {mode !== "easy" && <dl className="sec-kpis">
          <div className="sec-kpi tone-ok"><dt>{k.active}</dt><dd><Value locale={locale} got={scope} pick={() => count("active")} /></dd></div>
          <div className="sec-kpi tone-medium"><dt>{k.drafts}</dt><dd><Value locale={locale} got={scope} pick={() => count("draft")} /></dd></div>
          <div className="sec-kpi tone-high"><dt>{k.vulns}</dt><dd><Value locale={locale} got={vulns} pick={() => v?.active} /></dd></div>
        </dl>}
        <p className="banner" role="note">{k.rule}</p>
      </Direction>
    </AppShell>
  );
}
