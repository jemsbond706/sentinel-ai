import { say } from "../../intel/words";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { Brand, LanguageSwitch } from "../../chrome";
import { isLocale, messages } from "../../messages";
import { currentSession, signIn } from "../../session";
import { Submit } from "../../submit";

export default async function SignIn({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ error?: string }>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if ((await currentSession())?.username) redirect(`/${locale}`);

  const t = messages[locale];
  const { error } = await searchParams;
  const notice = error === "invalid" || error === "limited" || error === "unavailable" ? t[error] : null;
  const second = error === "mfa_required" || error === "mfa_wrong";
  return (
    <main className="sign-in">
      <header className="sign-chrome">
        <Link href={`/${locale}`}><Brand /></Link>
        <LanguageSwitch locale={locale} path="/sign-in" />
      </header>
      <section className="panel login" aria-labelledby="login-title">
        <h1 id="login-title">{t.signInTitle}</h1>
        <p>{t.signInDetail}</p>
        {notice && <p className="error" role="alert">{notice}</p>}
        {second && <p className={error === "mfa_wrong" ? "error" : undefined} role="alert">{say(locale, error === "mfa_wrong" ? "mfa_again" : "mfa_ask")}</p>}
        <form action={signIn.bind(null, locale)}>
          <label>{t.username}<input name="username" autoComplete="username" maxLength={64} required autoCapitalize="none" spellCheck={false} /></label>
          <label>{t.password}<input name="password" type="password" autoComplete="current-password" maxLength={256} required /></label>
          {second && <label>{say(locale, "mfa_code")}<input name="code" autoComplete="one-time-code" maxLength={20} required autoCapitalize="none" spellCheck={false} /></label>}
          <Submit label={t.signIn} pending={t.pending} className="btn primary" />
        </form>
        <Link href={`/${locale}`} className="back">{t.back}</Link>
      </section>
    </main>
  );
}
