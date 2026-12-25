import { notFound, redirect } from "next/navigation";
import { loadBoard, loadDatasets } from "../../../../boards/load";
import { BoardView } from "../../../../boards/view";
import { isLocale } from "../../../../messages";
import { currentSession } from "../../../../session";

export default async function Dashboard({ params, searchParams }: { params: Promise<{ locale: string; id: string }>; searchParams: Promise<{ edit?: string; add?: string }> }) {
  const { locale, id } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const [board, datasets] = await Promise.all([loadBoard(decodeURIComponent(id)), loadDatasets()]);
  if (!board) notFound();
  const { edit, add } = await searchParams;
  return <BoardView key={`${board.id}:${board.version}`} heading="h1" locale={locale} board={board} datasets={datasets} startEditing={edit === "1"} adding={add === "1"} />;
}
