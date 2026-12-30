import { notFound, redirect } from "next/navigation";
import type { ReactNode } from "react";
import { currentWorkspace } from "../boards/load";
import { isLocale } from "../messages";
import { currentSession } from "../session";
import type { WorkspaceId } from "../workspaces";
import { IntelPlace } from "./kit";

export type IntelProps = { params: Promise<{ locale: string; id?: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> };
/** A page of the AI Agent Command Center: a known language, a signed-in person, and no dashboard workspace behind it. */
export async function command({ params, searchParams }: IntelProps, view: (ask: (key: string) => string, id: string) => ReactNode) {
  const { locale, id } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const query = await searchParams, ask = (key: string) => { const v = query[key]; return typeof v === "string" ? v.slice(0, 200) : ""; };
  return <IntelPlace locale={locale} ws="command">{view(ask, id ?? "")}</IntelPlace>;
}
/** Every intelligence page: a known language, a signed-in person, and the workspace the link was opened from. `own` pages belong to one. */
export async function intel({ params, searchParams }: IntelProps, view: (ask: (key: string) => string, ws: WorkspaceId, id: string) => ReactNode, own?: WorkspaceId) {
  const { locale, id } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const query = await searchParams, ask = (key: string) => { const v = query[key]; return typeof v === "string" ? v.slice(0, 200) : ""; };
  const ws = own ?? await currentWorkspace(ask("ws"));
  return <IntelPlace locale={locale} ws={ws}>{view(ask, ws, id ?? "")}</IntelPlace>;
}
