import { notFound } from "next/navigation";
import { loadAccess } from "../api";
import { DemoDashboard } from "../dashboards/DemoDashboard";
import { isLocale } from "../messages";
import { NazarHome } from "../nazar-home";
import { currentSession } from "../session";
import { AppShell } from "../shell/AppShell";
import { copy } from "../ui-copy";

export default async function Home({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ error?: string }>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const { error } = await searchParams;
  const account = await currentSession();

  if (!account?.username) {
    return <AppShell locale={locale}><DemoDashboard locale={locale} unavailable={error === "unavailable" || Boolean(account?.unavailable)} /></AppShell>;
  }

  const access = await loadAccess();
  if (access.state === "forbidden") {
    const t = copy[locale];
    return (
      <AppShell locale={locale}>
        <p className="banner forbidden" role="alert"><strong>{t.dash.noOrgTitle}.</strong> {t.states.forbidden}<br />{t.dash.noOrg}</p>
        <NazarHome locale={locale} />
      </AppShell>
    );
  }
  return <AppShell locale={locale}><NazarHome locale={locale} /></AppShell>;
}
