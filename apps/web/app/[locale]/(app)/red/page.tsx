import { Hub, HubTabs } from "../../../boards/hub";
import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { Direction, Value, loadScope, loadVulns } from "../../../directions";
import { homeCopy } from "../../../home-copy";
import { KnowledgeAsk } from "../../../knowledge-ask";
import { isLocale } from "../../../messages";
import { modeCookie, parseMode } from "../../../preferences";
import { currentSession } from "../../../session";
import { SeverityDonut, ZoneHero, fill, type Step } from "../../../zone-hero";
import { zonesCopy } from "../../../zones-copy";
import { liveCopy } from "../../../live-copy";
import { loadLive } from "../../../live-data";
import { RedRadar, type RedFeed } from "../../../red-radar";
import { OpsConsole } from "../../../ops-console-view";
import { RecentEvents, RiskyTargets, SurfaceCoverage } from "../../../glance";
import { glanceCopy } from "../../../glance-copy";
import type { Vulnerability } from "../../../secops-copy";
import { inventoryRequest } from "../../../session";
import { InfoNote } from "../../../info-note";

/** Red Team zone: verdict and pictures first, then the figures (not in Simple mode), the rule, the sections and the knowledge base. */
export default async function Red({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ view?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  if ((await searchParams).view !== "details") {
    const hub = await Hub({ locale, path: "/red", board: "tpl:risk-findings", title: zonesCopy[locale].zones.red.title });
    if (hub) return hub;
  }
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const k = homeCopy[locale].redKpi;
  const h = zonesCopy[locale].hero.red;
  const [scope, vulns, radar, recent] = await Promise.all([loadScope(), loadVulns(), loadLive<RedFeed>("/live/red?full=true"),
    inventoryRequest("/vulnerabilities?active=true&limit=8").then(async (r) => (r?.ok ? ((await r.json()).vulnerabilities as Vulnerability[]) : [])).catch(() => [])]);
  const g = glanceCopy[locale];
  const sevTone = { critical: "critical", high: "high", medium: "medium", low: "info", info: "muted" } as const;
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
    <>
      <HubTabs locale={locale} path="/red" on="details" />
      <Direction locale={locale} id="red" after={<KnowledgeAsk locale={locale} category="penetration_testing" title={k.ask} />}>
        {hero}
        <dl className="sec-kpis">
          <div className="sec-kpi tone-ok"><dt>{k.active}</dt><dd><Value locale={locale} got={scope} pick={() => count("active")} /></dd></div>
          <div className="sec-kpi tone-medium"><dt>{k.drafts}</dt><dd><Value locale={locale} got={scope} pick={() => count("draft")} /></dd></div>
          <div className="sec-kpi tone-high"><dt>{k.vulns}</dt><dd><Value locale={locale} got={vulns} pick={() => v?.active} /></dd></div>
        </dl>
        {radar && (
          <div className="glance-grid">
            <div className="glance-stack">
              <SurfaceCoverage locale={locale} totals={radar.totals} />
              <RiskyTargets locale={locale} targets={radar.targets} />
            </div>
            <RecentEvents locale={locale} extra={recent.map((x) => ({
              at: x.first_seen, tone: sevTone[x.severity] ?? "muted", tag: g.tags.finding,
              text: fill(g.vulnText, { ref: x.ref, title: x.title, asset: x.asset_name ? ` · ${x.asset_name}` : "" }), href: `/${locale}/vulnerabilities?active=1`,
            }))} />
          </div>
        )}
        {radar && <RedRadar locale={locale} initial={{ ...radar, targets: radar.targets.slice(0, 120) }} t={liveCopy[locale].red} common={liveCopy[locale].common} />}
        <OpsConsole zone="red" locale={locale} fullscreenLabels={{ on: liveCopy[locale].common.fullscreen, off: liveCopy[locale].common.exitFullscreen }} />
        <InfoNote locale={locale}>{k.rule}</InfoNote>
      </Direction>
    </>
  );
}
