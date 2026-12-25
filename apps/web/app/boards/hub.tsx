import Link from "next/link";
import type { Locale } from "../messages";
import { boardCopy } from "./copy";
import { loadBoard, loadDatasets } from "./load";
import { BoardView } from "./view";

/** Main page of a module: one screen of figures. Everything that was on the long page is under "Details". */
export async function Hub({ locale, path, board: id, title }: { locale: Locale; path: string; board: string; title?: string }) {
  const [board, datasets] = await Promise.all([loadBoard(id), loadDatasets()]);
  if (!board) return null;
  return <BoardView key={`${board.id}:${board.version}`} heading="h1" locale={locale} board={title ? { ...board, name: title } : board} datasets={datasets} tabs={<HubTabs locale={locale} path={path} on="dashboard" />} />;
}
export function HubTabs({ locale, path, on }: { locale: Locale; path: string; on: "dashboard" | "details" }) {
  const t = boardCopy[locale];
  return <nav className="segmented nz-hub" aria-label={t.dashboard}>
    <Link href={`/${locale}${path}`} aria-current={on === "dashboard" ? "page" : undefined}>{t.dashboard}</Link>
    <Link href={`/${locale}${path}?view=details`} aria-current={on === "details" ? "page" : undefined}>{t.details}</Link></nav>;
}
