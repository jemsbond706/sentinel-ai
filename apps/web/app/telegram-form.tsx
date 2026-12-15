"use client";

import { useActionState } from "react";
import type { Locale } from "./messages";
import type { CodeState } from "./telegram-actions";
import { telegramCopy } from "./telegram-copy";

export function LinkCodeForm({ locale, linked, action }: {
  locale: Locale; linked: boolean; action: (state: CodeState) => Promise<CodeState>;
}) {
  const t = telegramCopy[locale];
  const [state, run, pending] = useActionState(action, {});
  return (
    <form action={run} className="telegram-code">
      <button type="submit" className="btn primary" disabled={pending}>{state.code || linked ? t.newCode : t.getCode}</button>
      {state.error && <p className="error" role="alert">{t.results[state.error]}</p>}
      {state.code && (
        <div className="otp-panel" role="status">
          {state.bot && (
            <a className="btn primary" href={`https://t.me/${state.bot}?start=${state.code}`} target="_blank" rel="noopener noreferrer">
              {t.open} · @{state.bot}
            </a>
          )}
          <p>{t.send}</p>
          <p><code className="otp">/link {state.code}</code></p>
          <p className="muted small">{t.expires}</p>
        </div>
      )}
    </form>
  );
}
