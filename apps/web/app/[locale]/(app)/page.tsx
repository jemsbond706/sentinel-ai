import { notFound } from "next/navigation";
import { loadAccess } from "../../api";
import { loadMe } from "../../boards/load";
import { DemoDashboard } from "../../dashboards/DemoDashboard";
import { isLocale } from "../../messages";
import { NazarHome } from "../../nazar-home";
import { currentSession } from "../../session";
import { WorkspaceSelect } from "../../select";
import { copy } from "../../ui-copy";
import { placeIds, workspaceIds } from "../../workspaces";

/** Home of a signed-in person: choose a workspace. `?view=zones` is the older map of all sections. */
export default async function Home({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<{ error?: string; view?: string }>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const { error, view } = await searchParams;
  const account = await currentSession();
  if (!account?.username) return <DemoDashboard locale={locale} unavailable={error === "unavailable" || Boolean(account?.unavailable)} />;

  const access = await loadAccess();
  if (access.state === "forbidden") {
    const t = copy[locale];
    return <p className="banner forbidden" role="alert"><strong>{t.dash.noOrgTitle}.</strong> {t.states.forbidden}<br />{t.dash.noOrg}</p>;
  }
  const me = await loadMe();
  if (!me) return <p className="banner" role="alert" data-testid="workspace-unavailable">{copy[locale].states.error}</p>;
  const ids = placeIds.filter((id) => me.workspaces.includes(id));
  // The legacy map combines summaries from all four workspaces.
  if (view === "zones" && workspaceIds.every((id) => ids.includes(id))) return <NazarHome locale={locale} />;
  return <WorkspaceSelect locale={locale} ids={ids} user={account.username} home={me?.home_workspace ? { id: me.home_workspace, board: me.home_dashboard } : null} />;
}
