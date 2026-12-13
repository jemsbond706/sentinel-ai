import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { currentSession } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Direction, Value, loadIncidents, loadSiem, loadSyslog } from "../../directions";
import { homeCopy } from "../../home-copy";
import { KnowledgeAsk } from "../../knowledge-ask";

/** Blue Team zone: the security posture (incidents, attacks) on top, then every section, then the knowledge base. */
export default async function Blue({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const k = homeCopy[locale].blueKpi;
  const s = homeCopy[locale].securityKpi;
  const [incidents, siem, syslog] = await Promise.all([loadIncidents(), loadSiem(), loadSyslog()]);
  const stat = (key: "active" | "critical" | "open" | "resolved_30d") => () => incidents.state === "ok" && incidents.data.stats[key];
  const attacks = () => siem.state === "ok" && Object.values(siem.data.counts.attack).reduce((a, b) => a + b, 0);
  const received = syslog.state === "ok" ? syslog.data.last_24h.reduce((a, b) => a + b, 0) : null;
  return (
    <AppShell locale={locale}>
      <Direction locale={locale} id="blue" after={<KnowledgeAsk locale={locale} category="cyber_defense" title={k.ask} />}>
        <dl className="sec-kpis">
          <div className="sec-kpi tone-high"><dt>{k.queue}</dt><dd><Value locale={locale} got={incidents} pick={stat("active")} /></dd></div>
          <div className="sec-kpi tone-critical"><dt>{s.critical}</dt><dd><Value locale={locale} got={incidents} pick={stat("critical")} /></dd></div>
          <div className="sec-kpi tone-medium"><dt>{k.untriaged}</dt><dd><Value locale={locale} got={incidents} pick={stat("open")} /></dd></div>
          <div className="sec-kpi tone-critical"><dt>{s.siemAttacks}</dt><dd><Value locale={locale} got={siem} pick={attacks} /></dd></div>
          <div className="sec-kpi tone-high"><dt>{s.siemAttackers}</dt><dd><Value locale={locale} got={siem} pick={() => siem.state === "ok" && siem.data.attackers.length} /></dd></div>
          <div className="sec-kpi tone-ok"><dt>{k.resolved}</dt><dd><Value locale={locale} got={incidents} pick={stat("resolved_30d")} /></dd></div>
        </dl>
        {received === 0 && <p className="banner stale" role="status"><strong>{s.telemetry}:</strong> {s.siemMissing}</p>}
      </Direction>
    </AppShell>
  );
}
