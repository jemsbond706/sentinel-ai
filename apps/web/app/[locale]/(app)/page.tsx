import Link from "next/link";
import { notFound } from "next/navigation";
import { loadAccess } from "../../api";
import { Attention } from "../../boards/attention";
import { boardCopy } from "../../boards/copy";
import { loadAttention, loadBoard, loadDatasets, loadMe } from "../../boards/load";
import { BoardView } from "../../boards/view";
import { DemoDashboard } from "../../dashboards/DemoDashboard";
import { isLocale } from "../../messages";
import { NazarHome } from "../../nazar-home";
import { currentSession } from "../../session";
import { copy } from "../../ui-copy";

/**
 * Home: what needs attention now, then the dashboard that belongs to the person's role, on one screen.
 * `?view=zones` is the map of all sections.
 */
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
    return <><p className="banner forbidden" role="alert"><strong>{t.dash.noOrgTitle}.</strong> {t.states.forbidden}<br />{t.dash.noOrg}</p><NazarHome locale={locale} /></>;
  }
  if (view === "zones") return <NazarHome locale={locale} />;
  const me = await loadMe();
  const [attention, chosen, datasets] = await Promise.all([loadAttention(), loadBoard(me?.home_dashboard ?? "tpl:executive"), loadDatasets()]);
  // A home dashboard that was deleted or made private falls back to the common one.
  const board = chosen ?? await loadBoard("tpl:executive");
  if (!board) return <NazarHome locale={locale} />;
  return <>
    <Attention locale={locale} initial={attention} />
    <BoardView key={`${board.id}:${board.version}`} heading="h1" locale={locale} board={board} datasets={datasets}
      tabs={<Link className="btn small" href={`/${locale}?view=zones`}>{boardCopy[locale].zones}</Link>} />
  </>;
}
