import { notFound, redirect } from "next/navigation";
import { loadMe } from "../../../boards/load";
import { loadLive } from "../../../live-data";
import { isLocale } from "../../../messages";
import { currentSession } from "../../../session";
import { Lab } from "./Lab";

export default async function LabPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const [me, flags] = await Promise.all([
    loadMe(), loadLive<{ features: { lab: boolean } }>("/features"),
  ]);
  if (!me?.workspaces.includes("red") || !me.permissions.redteam?.includes("view")
      || flags?.features?.lab !== true) notFound();
  return <Lab locale={locale} />;
}
