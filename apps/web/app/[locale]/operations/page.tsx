import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { currentSession } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { isOk, loadAssets, loadMonitoring } from "../../api";
import { Direction, Value, loadSystems } from "../../directions";
import { homeCopy } from "../../home-copy";
import { ServersPanel } from "../../servers-panel";

export default async function Operations({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const k = homeCopy[locale].opsKpi;
  const [assets, systems, monitoring] = await Promise.all([loadAssets(), loadSystems(), loadMonitoring()]);
  const asGot = <T,>(v: { state: string; data?: T }) => (v.state === "ok" ? { state: "ok" as const, data: v.data } : { state: "error" as const });
  return (
    <AppShell locale={locale}>
      <Direction locale={locale} id="operations">
        <dl className="sec-kpis">
          <div className="sec-kpi tone-low"><dt>{k.assets}</dt><dd><Value locale={locale} got={asGot(assets)} pick={() => isOk(assets) && assets.data.length} /></dd></div>
          <div className="sec-kpi tone-low"><dt>{k.systems}</dt><dd><Value locale={locale} got={systems} pick={() => systems.state === "ok" && systems.data.systems.length} /></dd></div>
          <div className="sec-kpi tone-muted"><dt>{k.schedule}</dt><dd><Value locale={locale} got={asGot(monitoring)} pick={() => isOk(monitoring) && (monitoring.data.schedule?.enabled ? k.on : k.off)} /></dd></div>
        </dl>
        <ServersPanel locale={locale} />
      </Direction>
    </AppShell>
  );
}
