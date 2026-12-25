import { notFound, redirect } from "next/navigation";
import { currentWorkspace, loadDatasets } from "../../../boards/load";
import { Discover } from "../../../discover/Discover";
import { isLocale } from "../../../messages";
import { currentSession } from "../../../session";
import { boardCopy } from "../../../boards/copy";

export default async function DiscoverPage({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const query = await searchParams;
  const one = (name: string) => (typeof query[name] === "string" ? (query[name] as string).slice(0, 2000) : undefined);
  const [all, ws] = await Promise.all([loadDatasets(), currentWorkspace(one("ws"))]);
  // The workspace's own data sets; a link to another one still opens, if the person may read it.
  const meta = { ...all, datasets: all.datasets.filter((d) => d.workspaces.includes(ws) || d.key === one("ds")) };
  if (!meta.datasets.length) return <div className="nz-state"><h1>Discover</h1><p>{boardCopy[locale].errors.permission_denied}</p></div>;
  // A link from another page opens its own query, not the one left on screen.
  return <Discover key={`${ws}|${one("ds")}|${one("q")}|${one("id")}`} locale={locale} meta={meta} start={{ ds: one("ds"), q: one("q"), id: one("id") }} />;
}
