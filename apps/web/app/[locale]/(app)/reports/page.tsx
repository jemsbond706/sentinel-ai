import { notFound, redirect } from "next/navigation";
import { currentWorkspace, loadBoard } from "../../../boards/load";
import { boardCopy } from "../../../boards/copy";
import { isLocale } from "../../../messages";
import { Reports } from "../../../reports";
import { currentSession } from "../../../session";
import { workspaces } from "../../../workspaces";

export default async function ReportsPage({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ ws?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const account = await currentSession();
  if (!account?.username) redirect(`/${locale}/sign-in`);
  const id = await currentWorkspace((await searchParams).ws);
  const board = await loadBoard(workspaces[id].board);
  return board ? <Reports key={id} locale={locale} id={id} board={board} by={account.username} /> : <p className="nz-state" role="alert">{boardCopy[locale].errors.permission_denied}</p>;
}
