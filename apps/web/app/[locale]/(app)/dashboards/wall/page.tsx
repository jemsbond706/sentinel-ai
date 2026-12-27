import { notFound, redirect } from "next/navigation";
import { currentWorkspace, loadBoard, loadDatasets } from "../../../../boards/load";
import type { Library } from "../../../../boards/types";
import { Wall } from "../../../../boards/wall";
import { loadLive } from "../../../../live-data";
import { isLocale } from "../../../../messages";
import { workspaces } from "../../../../workspaces";
import { currentSession } from "../../../../session";

/** Shown until the person marks favourites. */
const walls = { system: ["tpl:infrastructure", "tpl:network"], blue: ["tpl:soc-overview", "tpl:attack-analytics"], red: ["tpl:risk-findings", "tpl:remediation"], ai: ["tpl:ai-performance", "tpl:ai-resources"] };

export default async function VideoWall({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ ids?: string; every?: string; ws?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const { ids, every, ws } = await searchParams;
  const id = await currentWorkspace(ws);
  const [datasets, liked] = await Promise.all([loadDatasets(), loadLive<Library>(`/dashboards?section=favorites&limit=20&workspace=${id}`)]);
  // One screen of a wall is a link: ?ids=tpl:network,tpl:vpn&every=60
  const list = ids?.split(",").slice(0, 20) ?? liked?.dashboards.map((d) => d.id) ?? [];
  const boards = (await Promise.all((list.length ? list : [workspaces[id].board, ...walls[id]]).map(loadBoard))).filter((b) => b !== null);
  if (!boards.length) notFound();
  const seconds = Math.min(3600, Math.max(10, Number(every) || 30));
  return <Wall locale={locale} boards={boards} datasets={datasets} every={seconds} />;
}
