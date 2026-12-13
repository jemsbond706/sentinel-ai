import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { currentSession } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Direction, Value, loadScope, loadVulns } from "../../directions";
import { homeCopy } from "../../home-copy";
import { KnowledgeAsk } from "../../knowledge-ask";

export default async function Red({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const k = homeCopy[locale].redKpi;
  const [scope, vulns] = await Promise.all([loadScope(), loadVulns()]);
  const count = (status: string) => () => scope.state === "ok" && scope.data.authorizations.filter((a) => a.status === status).length;
  return (
    <AppShell locale={locale}>
      <Direction locale={locale} id="red">
        <dl className="sec-kpis">
          <div className="sec-kpi tone-ok"><dt>{k.active}</dt><dd><Value locale={locale} got={scope} pick={count("active")} /></dd></div>
          <div className="sec-kpi tone-medium"><dt>{k.drafts}</dt><dd><Value locale={locale} got={scope} pick={count("draft")} /></dd></div>
          <div className="sec-kpi tone-high"><dt>{k.vulns}</dt><dd><Value locale={locale} got={vulns} pick={() => vulns.state === "ok" && vulns.data.stats.active} /></dd></div>
        </dl>
        <p className="banner" role="note">{k.rule}</p>
        <KnowledgeAsk locale={locale} category="penetration_testing" title={k.ask} />
      </Direction>
    </AppShell>
  );
}
