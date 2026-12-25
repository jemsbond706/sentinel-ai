import { Hub, HubTabs } from "../../../boards/hub";
import { cookies } from "next/headers";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { load } from "../../../api";
import type { SecuritySummary } from "../../../dashboards/security-types";
import { Direction, Value, loadActiveIncidents, loadSiem, loadSyslog } from "../../../directions";
import { homeCopy } from "../../../home-copy";
import { KnowledgeAsk } from "../../../knowledge-ask";
import { isLocale } from "../../../messages";
import { modeCookie, parseMode } from "../../../preferences";
import { currentSession } from "../../../session";
import { ScoreGauge, SeverityDonut, ZoneHero, fill, type Step } from "../../../zone-hero";
import { zonesCopy } from "../../../zones-copy";
import { liveCopy } from "../../../live-copy";
import { loadLive } from "../../../live-data";
import { ThreatMap, type GeoFeed } from "../../../threat-map";
import { threatMapCopy } from "../../../threat-map-copy";
import { threatLevel } from "../../../ops-console";
import { OpsConsole } from "../../../ops-console-view";
import { ActivityChart, RecentEvents } from "../../../glance";

const band = { good: "healthy", fair: "attention", poor: "critical" } as const;

/** Blue Team zone: verdict and pictures first, then the figures (not in Simple mode), the sections and the knowledge base. */
export default async function Blue({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ view?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  if ((await searchParams).view !== "details") {
    const hub = await Hub({ locale, path: "/blue", board: "tpl:soc-overview", title: zonesCopy[locale].zones.blue.title });
    if (hub) return hub;
  }
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const k = homeCopy[locale].blueKpi;
  const s = homeCopy[locale].securityKpi;
  const h = zonesCopy[locale].hero.blue;
  const [incidents, siem, syslog, security, geo] = await Promise.all([loadActiveIncidents(6), loadSiem(), loadSyslog(), load<SecuritySummary>("/dashboard/security"), loadLive<GeoFeed>("/siem/geo?hours=24")]);
  const tm = threatMapCopy[locale];
  const common = liveCopy[locale].common;
  const stats = incidents.state === "ok" ? incidents.data.stats : null;
  const stat = (key: "active" | "critical" | "open" | "resolved_30d") => () => stats?.[key];
  const attacks = () => siem.state === "ok" && Object.values(siem.data.counts.attack).reduce((a, b) => a + b, 0);
  const received = syslog.state === "ok" ? syslog.data.last_24h.reduce((a, b) => a + b, 0) : null;
  const posture = security.state === "ok" ? security.data.posture : null;
  const top = incidents.state === "ok" ? incidents.data.incidents[0] : undefined;
  const attackCounts = siem.state === "ok" ? siem.data.counts.attack : {};
  const level = stats ? threatLevel({
    critical: stats.critical, high: stats.high, open: stats.open,
    attacks: Object.values(attackCounts).reduce((a, b) => a + b, 0), criticalAttacks: attackCounts.critical ?? 0,
  }) : undefined;

  const steps: Step[] = [];
  if (stats?.critical && top) steps.push({ text: fill(h.stepCritical, { title: top.title }), href: `/incidents/${top.id}` });
  if (stats?.open) steps.push({ text: fill(h.stepTriage, { n: stats.open }), href: "/incidents?status=open" });
  if (received === 0) steps.push({ text: h.stepSyslog, href: "/syslog" });
  const visuals = [
    ...(posture ? [{ title: h.gauge, hint: h.gaugeHint, node: <ScoreGauge value={posture.score} band={band[posture.grade]} label={h.gauge} display={`${posture.score}/100`} /> }] : []),
    ...(stats ? [{ title: h.donut, hint: h.donutHint, node: <SeverityDonut locale={locale} label={h.donut}
      counts={{ critical: stats.critical, high: stats.high, other: Math.max(0, stats.active - stats.critical - stats.high) }} /> }] : []),
  ];
  const hero = stats && (
    <ZoneHero locale={locale} mode={mode} steps={steps} visuals={visuals}
      tone={stats.critical ? "critical" : stats.active ? "warn" : "calm"}
      verdict={stats.critical ? fill(h.verdictCritical, { n: stats.critical }) : stats.active ? fill(h.verdictActive, { n: stats.active }) : h.verdictCalm} />
  );
  return (
    <>
      <HubTabs locale={locale} path="/blue" on="details" />
      <Direction locale={locale} id="blue" after={<KnowledgeAsk locale={locale} category="cyber_defense" title={k.ask} />}>
        {hero}
        <dl className="sec-kpis">
          <div className="sec-kpi tone-high"><dt>{k.queue}</dt><dd><Value locale={locale} got={incidents} pick={stat("active")} /></dd></div>
          <div className="sec-kpi tone-critical"><dt>{s.critical}</dt><dd><Value locale={locale} got={incidents} pick={stat("critical")} /></dd></div>
          <div className="sec-kpi tone-medium"><dt>{k.untriaged}</dt><dd><Value locale={locale} got={incidents} pick={stat("open")} /></dd></div>
          <div className="sec-kpi tone-critical"><dt>{s.siemAttacks}</dt><dd><Value locale={locale} got={siem} pick={attacks} /></dd></div>
          <div className="sec-kpi tone-high"><dt>{s.siemAttackers}</dt><dd><Value locale={locale} got={siem} pick={() => siem.state === "ok" && siem.data.attackers.length} /></dd></div>
          <div className="sec-kpi tone-ok"><dt>{k.resolved}</dt><dd><Value locale={locale} got={incidents} pick={stat("resolved_30d")} /></dd></div>
        </dl>
        {siem.state === "ok" && (
          <div className="glance-grid">
            <ActivityChart locale={locale} timeline={siem.data.timeline} />
            <RecentEvents locale={locale} incidents={incidents.state === "ok" ? incidents.data.incidents : []}
              attackers={siem.data.attackers.slice(0, 5)} problems={siem.data.open_problems.slice(0, 5)} />
          </div>
        )}
        {geo && (
          <section className="live-map blue-map" aria-labelledby="blue-map-title">
            <header className="live-map-head">
              <div><h2 id="blue-map-title">{tm.title}</h2><p>{tm.intro}</p></div>
              <div className="live-map-tools"><Link className="chip" href={`/${locale}/threat-map`}>{tm.open}</Link></div>
            </header>
            {!geo.geoip && <p className="map-note" role="note">{tm.noDb}</p>}
            <ThreatMap locale={locale} initial={geo} t={tm} demo={false} fullscreenLabels={{ on: common.fullscreen, off: common.exitFullscreen }} />
          </section>
        )}
        <OpsConsole zone="blue" locale={locale} level={level} fullscreenLabels={{ on: common.fullscreen, off: common.exitFullscreen }} />
        {mode !== "easy" && received === 0 && <p className="banner stale" role="status"><strong>{s.telemetry}:</strong> {s.siemMissing}</p>}
      </Direction>
    </>
  );
}
