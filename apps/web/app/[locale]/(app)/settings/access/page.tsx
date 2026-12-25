import { notFound, redirect } from "next/navigation";
import { boardCopy } from "../../../../boards/copy";
import { loadMe } from "../../../../boards/load";
import { isLocale } from "../../../../messages";
import { currentSession } from "../../../../session";
import { Access } from "../../../../settings/Access";

export default async function AccessPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const me = await loadMe();
  const open = me && ["iam", "approvals", "audit"].some((m) => me.permissions[m]?.includes("view"));
  return open ? <Access locale={locale} rights={me.permissions} /> : <p className="nz-state" role="alert">{boardCopy[locale].errors.permission_denied}</p>;
}
