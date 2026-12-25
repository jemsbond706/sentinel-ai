import { notFound, redirect } from "next/navigation";
import { loadBoard, loadDatasets, loadMe } from "../../../../boards/load";
import type { Library } from "../../../../boards/types";
import { Wall } from "../../../../boards/wall";
import { loadLive } from "../../../../live-data";
import { isLocale } from "../../../../messages";
import { currentSession } from "../../../../session";

export default async function VideoWall({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ ids?: string; every?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const { ids, every } = await searchParams;
  const [datasets, me, liked] = await Promise.all([loadDatasets(), loadMe(), loadLive<Library>("/dashboards?section=favorites&limit=20")]);
  // One screen of a wall is a link: ?ids=tpl:network,tpl:vpn&every=60
  const list = ids?.split(",").slice(0, 20) ?? liked?.dashboards.map((d) => d.id) ?? [];
  const boards = (await Promise.all((list.length ? list : [me?.home_dashboard ?? "tpl:executive", "tpl:soc-overview", "tpl:infrastructure"]).map(loadBoard))).filter((b) => b !== null);
  if (!boards.length) notFound();
  const seconds = Math.min(3600, Math.max(10, Number(every) || 30));
  return <Wall locale={locale} boards={boards} datasets={datasets} every={seconds} />;
}
