import { SecondFactor } from "../../../../intel/desk";
import { say } from "../../../../intel/words";
import { IntelPlace } from "../../../../intel/kit";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../../../messages";
import { PasswordForm } from "../../../../password-form";
import { platformCopy } from "../../../../platform-copy";
import { changePassword, currentSession } from "../../../../session";

export default async function ChangePassword({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const session = await currentSession();
  if (!session?.username) redirect(`/${locale}/sign-in`);
  const t = platformCopy[locale];
  const forced = Boolean(session.password_change_required), second = !forced && Boolean(session.mfa_setup_required);
  return (
    <>
      <div className="inventory narrow-page">
        <header className="page-head"><div><h1>{second ? say(locale, "mfa") : t.password.title}</h1>
          {forced && <p className="panel" role="status">{t.password.forced}</p>}{second && <p className="panel" role="status">{say(locale, "mfa_must")}</p>}</div></header>
        {!second && <section className="panel inventory-panel"><PasswordForm locale={locale} forced={forced} action={changePassword.bind(null, locale)} /></section>}
        {!forced && <section className="panel inventory-panel"><IntelPlace locale={locale} ws="system"><SecondFactor must={second} /></IntelPlace></section>}
      </div>
    </>
  );
}
