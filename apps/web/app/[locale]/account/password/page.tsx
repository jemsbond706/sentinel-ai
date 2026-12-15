import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../../messages";
import { PasswordForm } from "../../../password-form";
import { platformCopy } from "../../../platform-copy";
import { changePassword, currentSession } from "../../../session";
import { AppShell } from "../../../shell/AppShell";

export default async function ChangePassword({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const session = await currentSession();
  if (!session?.username) redirect(`/${locale}/sign-in`);
  const t = platformCopy[locale];
  const forced = Boolean(session.password_change_required);
  return (
    <AppShell locale={locale}>
      <div className="inventory narrow-page">
        <header className="page-head"><div><h1>{t.password.title}</h1>
          {forced && <p className="panel" role="status">{t.password.forced}</p>}</div></header>
        <section className="panel inventory-panel"><PasswordForm locale={locale} forced={forced} action={changePassword.bind(null, locale)} /></section>
      </div>
    </AppShell>
  );
}
