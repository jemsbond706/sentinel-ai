import { notFound, redirect } from "next/navigation";
import { Library, type Section } from "../../../boards/library";
import { currentWorkspace } from "../../../boards/load";
import type { Library as Data } from "../../../boards/types";
import { loadLive } from "../../../live-data";
import { isLocale } from "../../../messages";
import { currentSession } from "../../../session";

export default async function Dashboards({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ id?: string; section?: string; ws?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const { id, section, ws } = await searchParams;
  // Links from the first dashboard studio.
  if (id && /^[0-9a-f-]{36}$/.test(id)) redirect(`/${locale}/dashboards/${id}`);
  const start: Section = section === "favorites" || section === "mine" || section === "templates" ? section : "all";
  const workspace = await currentWorkspace(ws);
  return <Library key={workspace} locale={locale} workspace={workspace} section={start} initial={await loadLive<Data>(`/dashboards?section=${start}&limit=48&workspace=${workspace}`)} />;
}
