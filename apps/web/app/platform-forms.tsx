"use client";

import { useActionState } from "react";
import type { Locale } from "./messages";
import type { OtpState } from "./platform-actions";
import { platformCopy, type PlatformOrg } from "./platform-copy";
import { Submit } from "./submit";

function OneTimePassword({ locale, state }: { locale: Locale; state: OtpState }) {
  const t = platformCopy[locale];
  if (state.password && state.username) {
    return (
      <div className="panel otp-panel" role="status">
        <h3>{t.account.otpTitle.replace("{user}", state.username)}</h3>
        <p><code className="otp">{state.password}</code></p>
        <p className="muted small">{t.account.otpBody}</p>
      </div>
    );
  }
  if (state.code && state.code !== "saved") return <p className="error" role="alert">{t.results[state.code]}</p>;
  return null;
}

export function CreateAccountForm({ locale, orgs, action }: {
  locale: Locale; orgs: PlatformOrg[]; action: (state: OtpState, form: FormData) => Promise<OtpState>;
}) {
  const t = platformCopy[locale];
  const [state, run] = useActionState(action, {});
  return (
    <>
      <form className="inventory-form scope-form" action={run}>
        <label>{t.account.username}<input name="username" required minLength={3} maxLength={64} pattern="[a-zA-Z0-9][a-zA-Z0-9._\-]{2,63}"
          autoComplete="off" spellCheck={false} /><small className="muted">{t.account.usernameHint}</small></label>
        <label>{t.account.org}<select name="org_id" defaultValue={orgs[0]?.id ?? ""}>
          <option value="">{t.account.none}</option>
          {orgs.map((o) => <option key={o.id} value={o.id}>{o.display_name}</option>)}
        </select></label>
        <label>{t.account.role}<select name="role" defaultValue="viewer">
          <option value="viewer">{t.roles.viewer}</option><option value="admin">{t.roles.admin}</option>
        </select></label>
        <label>{t.account.mode}<select name="mode" defaultValue="professional">
          <option value="easy">{t.modes.easy}</option><option value="professional">{t.modes.professional}</option><option value="expert">{t.modes.expert}</option>
        </select></label>
        <Submit label={t.account.create} pending="…" />
      </form>
      <OneTimePassword locale={locale} state={state} />
    </>
  );
}

export function ResetPasswordButton({ locale, action }: { locale: Locale; action: (state: OtpState) => Promise<OtpState> }) {
  const t = platformCopy[locale];
  const [state, run] = useActionState(action, {});
  return (
    <div className="reset-otp">
      <form action={run}><Submit label={t.account.reset} pending="…" className="btn small" /></form>
      <OneTimePassword locale={locale} state={state} />
    </div>
  );
}
