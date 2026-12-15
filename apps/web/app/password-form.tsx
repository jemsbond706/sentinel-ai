"use client";

import { useActionState } from "react";
import Link from "next/link";
import type { Locale } from "./messages";
import { platformCopy, isPlatformCode } from "./platform-copy";
import type { PasswordState } from "./session";
import { Submit } from "./submit";

export function PasswordForm({ locale, forced, action }: {
  locale: Locale; forced: boolean; action: (state: PasswordState, form: FormData) => Promise<PasswordState>;
}) {
  const t = platformCopy[locale];
  const [state, run] = useActionState(action, {});
  if (state.done) return <div className="panel" role="status"><p>{t.password.done}</p><p><Link className="btn primary" href={`/${locale}`}>→</Link></p></div>;
  return (
    <form className="inventory-form password-form" action={run}>
      {state.code && <p className="error" role="alert">{isPlatformCode(state.code) ? t.results[state.code] : t.results.error}</p>}
      <label>{forced ? t.password.currentForced : t.password.current}
        <input type="password" name="current_password" required maxLength={256} autoComplete="current-password" /></label>
      <label>{t.password.next}<input type="password" name="new_password" required minLength={12} maxLength={256} autoComplete="new-password" /></label>
      <label>{t.password.confirm}<input type="password" name="confirm_password" required minLength={12} maxLength={256} autoComplete="new-password" /></label>
      <p className="muted small">{t.password.hint}</p>
      <Submit label={t.password.submit} pending={t.password.pending} />
    </form>
  );
}
