"use client";

import { useActionState } from "react";
import { inspectText, type InspectState } from "./ai-defense-actions";
import { aiCopy } from "./ai-defense-copy";
import type { Locale } from "./messages";
import { Submit } from "./submit";

/** AI Firewall test console: shows what the current policy would do with one prompt or response. */
export function AiFirewallConsole({ locale }: { locale: Locale }) {
  const t = aiCopy[locale];
  const f = t.firewall;
  const [state, action] = useActionState<InspectState, FormData>(inspectText, {});
  const r = state.result;
  return (
    <section className="panel inventory-panel" aria-labelledby="ai-test-title">
      <h2 id="ai-test-title">{f.test}</h2>
      <form className="inventory-form" action={action}>
        <label className="wide">{f.text}
          <textarea name="text" required maxLength={6000} rows={4} placeholder={f.placeholder} defaultValue={state.text} />
        </label>
        <label>{f.direction}<select name="direction" defaultValue={state.direction ?? "prompt"}>
          <option value="prompt">{t.events.direction.prompt}</option>
          <option value="response">{t.events.direction.response}</option>
        </select></label>
        <Submit label={f.check} pending={f.checking} />
      </form>
      {state.error && <p className="error" role="alert">{state.error === "limited" ? f.limited : f.error}</p>}
      {r && <div className={`ai-verdict action-${r.action}`} aria-live="polite">
        <h3>{f.verdict}: <span className={`chip action-${r.action}`}>{t.actions[r.action]}</span>
          {r.severity && <span className={`chip sev sev-${r.severity}`}>{t.severity[r.severity]}</span>}</h3>
        {!r.findings.length ? <p>{f.clean}</p> : <ul className="ai-evidence">
          {r.findings.map((x) => <li key={x.category}><span className={`chip sev sev-${x.severity}`}>{t.severity[x.severity]}</span> {t.categories[x.category]} · {x.label} · {Math.round(x.confidence * 100)}%</li>)}
        </ul>}
        {r.output !== null && <><h4>{f.output}</h4><pre className="ai-excerpt">{r.output}</pre></>}
        <p className="muted small">{t.modeShort[r.mode]} · {t.severity[r.min_severity]}{r.event_id ? ` · ${f.recorded} ${t.events.title}` : ""}</p>
        <p className="muted small">{t.events.heuristics}</p>
      </div>}
    </section>
  );
}
