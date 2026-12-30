import { notFound, redirect } from "next/navigation";
import type { ReactNode } from "react";
import { currentWorkspace, loadMe } from "../boards/load";
import { isLocale } from "../messages";
import { currentSession } from "../session";
import type { WorkspaceId } from "../workspaces";
import type { Rights } from "./grc-types";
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
export type GrcProps = { params: Promise<{ locale: string; ref?: string[] }>; searchParams: Promise<Record<string, string | string[] | undefined>> };
/**
 * A control assessment page of the command center. What the person may do comes from their own role (agents: execute,
 * approve, configure, export) and from whether they answer for the whole organization; the API checks all of it again.
 */
export async function grc({ params }: GrcProps, view: (rights: Rights, ref: string[]) => ReactNode) {
  const { locale, ref } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const me = await loadMe(), mine = me?.permissions.agents ?? [];
  const rights: Rights = { execute: mine.includes("execute"), approve: mine.includes("approve"), configure: mine.includes("configure"), export: mine.includes("export"), scoped: me?.scope === "units" };
  return <IntelPlace locale={locale} ws="command">{view(rights, ref ?? [])}</IntelPlace>;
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
