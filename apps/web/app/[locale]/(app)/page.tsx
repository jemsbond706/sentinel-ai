import { notFound } from "next/navigation";
import { loadAccess } from "../../api";
import { DemoDashboard } from "../../dashboards/DemoDashboard";
import { isLocale } from "../../messages";
import { NazarHome } from "../../nazar-home";
import { currentSession } from "../../session";
import { copy } from "../../ui-copy";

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
    return <><DemoDashboard locale={locale} unavailable={error === "unavailable" || Boolean(account?.unavailable)} /></>;
  }

  const access = await loadAccess();
  if (access.state === "forbidden") {
    const t = copy[locale];
    return (
      <>
        <p className="banner forbidden" role="alert"><strong>{t.dash.noOrgTitle}.</strong> {t.states.forbidden}<br />{t.dash.noOrg}</p>
        <NazarHome locale={locale} />
      </>
    );
  }
  return <><NazarHome locale={locale} /></>;
}
