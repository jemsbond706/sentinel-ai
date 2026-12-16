import { notFound, redirect } from "next/navigation";
import { isLocale, type Locale } from "../../messages";
import { currentSession } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { cookies } from "next/headers";
import { ConnectPanel } from "../../connect-panel";
import { Direction } from "../../directions";
import { EasyDashboard } from "../../dashboards/EasyDashboard";
import { ExpertDashboard } from "../../dashboards/ExpertDashboard";
import { ProDashboard } from "../../dashboards/ProDashboard";
import { loadDashboard } from "../../dashboards/data";
import { modeCookie, parseMode } from "../../preferences";
import { ServersPanel } from "../../servers-panel";
import { liveCopy } from "../../live-copy";
import { loadLive } from "../../live-data";
import { SystemMap, type SystemFeed } from "../../system-map";

/** System status zone. Simple mode leads with the health picture; Professional and Expert lead with the sections. */
export default async function Status({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const [data, live] = await Promise.all([
    loadDashboard({ history: mode === "professional", topology: mode === "expert", mode }),
    loadLive<SystemFeed>("/live/system"),
  ]);
  const map = live && <SystemMap locale={locale} initial={live} t={liveCopy[locale].system} common={liveCopy[locale].common} />;
  return (
    <AppShell locale={locale as Locale}>
      {mode === "easy" ? (
        // Simple mode: the friendly health picture comes first, then where to go, then what is missing.
        <Direction locale={locale} id="status" after={<><ConnectPanel locale={locale} /><ServersPanel locale={locale} /></>}>
          {map}
          <EasyDashboard locale={locale} d={data} />
        </Direction>
      ) : (
        <Direction locale={locale} id="status" after={<>
          {mode === "expert" ? <ExpertDashboard locale={locale} d={data} /> : <ProDashboard locale={locale} d={data} />}
          <ServersPanel locale={locale} />
          <ConnectPanel locale={locale} />
        </>}>{map}</Direction>
      )}
    </AppShell>
  );
}
