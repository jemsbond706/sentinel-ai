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

/** System status zone: its sections first, then what is still to connect, then the live infrastructure dashboard. */
export default async function Status({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const data = await loadDashboard({ history: mode === "professional", topology: mode === "expert", mode });
  return (
    <AppShell locale={locale as Locale}>
      <Direction locale={locale} id="status" after={<>
        <ConnectPanel locale={locale} />
        {mode === "easy" ? <EasyDashboard locale={locale} d={data} />
          : mode === "expert" ? <ExpertDashboard locale={locale} d={data} />
          : <ProDashboard locale={locale} d={data} />}
        <ServersPanel locale={locale} />
      </>} />
    </AppShell>
  );
}
