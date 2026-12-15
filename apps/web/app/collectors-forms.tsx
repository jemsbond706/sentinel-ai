"use client";

import { useActionState } from "react";
import type { TokenState } from "./collectors-actions";
import { collectorsCopy } from "./collectors-copy";
import type { Locale } from "./messages";
import { Submit } from "./submit";

function TokenPanel({ locale, state, origin }: { locale: Locale; state: TokenState; origin: string }) {
  const t = collectorsCopy[locale];
  if (state.token && state.name) {
    const command = `NAZAR_URL=${origin}/api NAZAR_ENROLLMENT_TOKEN=${state.token} python3 collector_agent.py`;
    return (
      <div className="panel otp-panel" role="status">
        <h3>{t.tokenTitle.replace("{name}", state.name)}</h3>
        <p className="muted small">{t.tokenBody}</p>
        <p><code className="otp">{command}</code></p>
        <p className="muted small">{t.tokenNote}</p>
      </div>
    );
  }
  if (state.code && state.code !== "saved") return <p className="error" role="alert">{t.results[state.code]}</p>;
  return null;
}

export function CreateCollectorForm({ locale, origin, action }: {
  locale: Locale; origin: string; action: (state: TokenState, form: FormData) => Promise<TokenState>;
}) {
  const t = collectorsCopy[locale];
  const [state, run] = useActionState(action, {});
  return (
    <>
      <form className="inventory-form scope-form" action={run}>
        <label>{t.name}<input name="name" required minLength={2} maxLength={60} placeholder={t.namePlaceholder} autoComplete="off" /></label>
        <label>{t.interval}<input name="interval_seconds" type="number" min={30} max={3600} step={1} defaultValue={60} required /></label>
        <Submit label={t.add} pending="…" />
      </form>
      <TokenPanel locale={locale} state={state} origin={origin} />
    </>
  );
}

export function ReissueButton({ locale, origin, action }: { locale: Locale; origin: string; action: () => Promise<TokenState> }) {
  const t = collectorsCopy[locale];
  const [state, run] = useActionState(action, {});
  return (
    <div className="reset-otp">
      <form action={run}><Submit label={t.newToken} pending="…" className="btn small ghost" /></form>
      <TokenPanel locale={locale} state={state} origin={origin} />
    </div>
  );
}
