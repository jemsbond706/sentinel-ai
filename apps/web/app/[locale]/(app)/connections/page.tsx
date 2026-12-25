import { notFound, redirect } from "next/navigation";
import { boardCopy } from "../../../boards/copy";
import { loadLive } from "../../../live-data";
import { isLocale } from "../../../messages";
import { currentSession } from "../../../session";
import { Connections, type SourceList } from "../../../settings/Connections";

export default async function ConnectionsPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const initial = await loadLive<SourceList>("/datasources");
  return initial ? <Connections locale={locale} initial={initial} /> : <p className="nz-state" role="alert">{boardCopy[locale].errors.permission_denied}</p>;
}
