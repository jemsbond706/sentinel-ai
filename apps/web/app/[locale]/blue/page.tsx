import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { currentSession } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Direction, Value, loadIncidents } from "../../directions";
import { homeCopy } from "../../home-copy";
import { KnowledgeAsk } from "../../knowledge-ask";

export default async function Blue({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const k = homeCopy[locale].blueKpi;
  const incidents = await loadIncidents();
  const stat = (key: "active" | "open" | "resolved_30d") => () => incidents.state === "ok" && incidents.data.stats[key];
  return (
    <AppShell locale={locale}>
      <Direction locale={locale} id="blue" after={<KnowledgeAsk locale={locale} category="cyber_defense" title={k.ask} />}>
        <dl className="sec-kpis">
          <div className="sec-kpi tone-high"><dt>{k.queue}</dt><dd><Value locale={locale} got={incidents} pick={stat("active")} /></dd></div>
          <div className="sec-kpi tone-medium"><dt>{k.untriaged}</dt><dd><Value locale={locale} got={incidents} pick={stat("open")} /></dd></div>
          <div className="sec-kpi tone-ok"><dt>{k.resolved}</dt><dd><Value locale={locale} got={incidents} pick={stat("resolved_30d")} /></dd></div>
        </dl>
      </Direction>
    </AppShell>
  );
}
