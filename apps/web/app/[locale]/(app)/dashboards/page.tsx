import { notFound, redirect } from "next/navigation";
import { Library, type Section } from "../../../boards/library";
import type { Library as Data } from "../../../boards/types";
import { loadLive } from "../../../live-data";
import { isLocale } from "../../../messages";
import { currentSession } from "../../../session";

export default async function Dashboards({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ id?: string; section?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const { id, section } = await searchParams;
  // Links from the first dashboard studio.
  if (id && /^[0-9a-f-]{36}$/.test(id)) redirect(`/${locale}/dashboards/${id}`);
  const start: Section = section === "favorites" || section === "mine" || section === "templates" ? section : "all";
  return <Library locale={locale} section={start} initial={await loadLive<Data>(`/dashboards?section=${start}&limit=48`)} />;
}
