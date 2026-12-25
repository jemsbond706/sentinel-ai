import Link from "next/link";
import { references, resolveNavigation } from "../../../monitoring/navigation";
import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { InventoryShell } from "../../../inventory-chrome";
import { isLocale } from "../../../messages";
import { monitoringCopy } from "../../../monitoring-copy";
import { MonitoringCenter, type ResultNotice } from "../../../monitoring/MonitoringCenter";
import { loadAudit, loadSnapshot } from "../../../monitoring/load";
import { isUuid, needsSignIn } from "../../../monitoring/model";
import { modeCookie, parseMode } from "../../../preferences";
import { currentSession } from "../../../session";
import { siemCopy } from "../../../siem-copy";

/**
 * Monitoring centre: overall status and indicators, important and latest signals, 24-hour activity and devices,
 * alerts with their audit trail, and the settings last. Every source is requested in parallel with the caller's
 * own session and judged separately, so one failing source never hides the others.
 */
export default async function Monitoring({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const query = await resolveNavigation(locale, "monitoring", await searchParams);
  // `?alert=` opens the audit trail of one alert. Anything that is not a strict UUID is never sent to the API.
  const selected = isUuid(query.alert) ? query.alert.toLowerCase() : null;
  const invalidAlert = query.alert !== undefined && selected === null;
  const result: ResultNotice = query.result === "saved" || query.result === "acknowledged" || query.result === "error" ? query.result : null;

  const [snapshot, audit, store] = await Promise.all([
    loadSnapshot(), selected ? loadAudit(selected) : null, cookies(),
  ]);
  if (needsSignIn(snapshot) || audit?.state === "unauthorized" || snapshot.overview.state === "offline") {
    if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  }

  if (selected && audit?.state === "ok" && snapshot.navigation && !snapshot.navigation.alerts?.[selected]) {
    snapshot.navigation.alerts = { ...snapshot.navigation.alerts, ...await references("monitoring", [selected]) };
  }
  const t = monitoringCopy[locale];
  const mode = parseMode(store.get(modeCookie)?.value);

  // The key is the session, not the render: the server renders this page again after a write and after
  // `router.refresh()`, and the centre then keeps its panel, filters, edited form and "seen" signals while it
  // folds the new snapshot in. Only another session (another `scope`) starts the centre from nothing.
  return (
    <InventoryShell locale={locale} area="monitoring">
      <MonitoringCenter key={snapshot.scope ?? "none"} t={t} locale={locale} mode={mode} initial={snapshot}
        initialAlert={selected} initialAudit={audit} invalidAlert={invalidAlert} result={result}
        severityLabels={siemCopy[locale].severities} />
      <details className="panel inventory-panel monitoring-guide">
        <summary>{t.real.title}</summary>
        <ol className="guide-steps" role="list">
          <li><Link href={`/${locale}/assets`}>{t.real.inventory}</Link><span>{t.real.steps[0]}</span></li>
          <li><Link href={`/${locale}/scope`}>{t.real.scope}</Link><span>{t.real.steps[1]}</span></li>
          <li><Link href={`/${locale}/collectors`}>{t.real.collectors}</Link><span>{t.real.steps[2]}</span></li>
        </ol>
      </details>
    </InventoryShell>
  );
}
