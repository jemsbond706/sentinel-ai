import type { Locale } from "../messages";
import { say, workspaces, type WorkspaceId } from "../workspaces";
import { loadBoard, loadDatasets } from "./load";
import { BoardView } from "./view";

/** Main dashboard of a workspace: one screen. The longer overview page is the first entry of its menu. */
export async function Hub({ locale, id }: { locale: Locale; id: WorkspaceId }) {
  const [board, datasets] = await Promise.all([loadBoard(workspaces[id].board), loadDatasets()]);
  if (!board) return null;
  return <BoardView key={`${board.id}:${board.version}`} heading="h1" locale={locale} board={{ ...board, name: say(workspaces[id].sub, locale) }} datasets={datasets} />;
}
