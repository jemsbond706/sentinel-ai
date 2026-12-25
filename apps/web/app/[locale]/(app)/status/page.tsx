import { zonesCopy } from "../../../zones-copy";
import { Hub, HubTabs } from "../../../boards/hub";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../../messages";
import { currentSession } from "../../../session";
import { cookies } from "next/headers";
import { ConnectPanel } from "../../../connect-panel";
import { Direction } from "../../../directions";
import { EasyDashboard } from "../../../dashboards/EasyDashboard";
import { ExpertDashboard } from "../../../dashboards/ExpertDashboard";
import { ProDashboard } from "../../../dashboards/ProDashboard";
import { loadDashboard } from "../../../dashboards/data";
import { modeCookie, parseMode } from "../../../preferences";
import { ServersPanel } from "../../../servers-panel";
import { liveCopy } from "../../../live-copy";
import { loadLive } from "../../../live-data";
import { SystemMap, type SystemFeed } from "../../../system-map";
import { loadSiem } from "../../../directions";
import { loadAlerts, isOk } from "../../../api";
import { ActivityChart, RecentEvents } from "../../../glance";
import { glanceCopy } from "../../../glance-copy";
import { fill } from "../../../zone-hero";

/** System status zone. Simple mode leads with the health picture; Professional and Expert lead with the sections. */
export default async function Status({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ view?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  if ((await searchParams).view !== "details") {
    const hub = await Hub({ locale, path: "/status", board: "tpl:infrastructure", title: zonesCopy[locale].zones.system.title });
    if (hub) return hub;
  }
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const [data, live, siem, alerts] = await Promise.all([
    loadDashboard({ history: mode === "professional", topology: mode === "expert", mode }),
    loadLive<SystemFeed>("/live/system"), loadSiem(), loadAlerts(),
  ]);
  const g = glanceCopy[locale];
  // At a glance: problems per hour and the latest open problems and unanswered devices.
  const glance = siem.state === "ok" && (
    <div className="glance-grid">
      <ActivityChart locale={locale} timeline={siem.data.timeline} kind="system" />
      <RecentEvents locale={locale} problems={siem.data.open_problems.slice(0, 6)}
        extra={(isOk(alerts) ? alerts.data : []).filter((a) => !a.resolved_at).slice(0, 6).map((a) => ({
          at: a.opened_at, tone: "critical" as const, tag: g.tags.problem, text: fill(g.alertText, { device: a.device_name }), href: `/${locale}/alerts`,
        }))} />
    </div>
  );
  const map = live && <SystemMap locale={locale} initial={live} t={liveCopy[locale].system} common={liveCopy[locale].common} />;
  return (
    <>
      <HubTabs locale={locale} path="/status" on="details" />
      {mode === "easy" ? (
        // Simple mode: the friendly health picture comes first, then where to go, then what is missing.
        <Direction locale={locale} id="status" after={<><ConnectPanel locale={locale} /><ServersPanel locale={locale} /></>}>
          {map}
          {glance}
          <EasyDashboard locale={locale} d={data} />
        </Direction>
      ) : (
        <Direction locale={locale} id="status" after={<>
          <details className="glance-details" open>
            <summary>{g.details}</summary>
            {mode === "expert" ? <ExpertDashboard locale={locale} d={data} /> : <ProDashboard locale={locale} d={data} />}
            <ServersPanel locale={locale} />
          </details>
          <ConnectPanel locale={locale} />
        </>}>{glance}{map}</Direction>
      )}
    </>
  );
}
