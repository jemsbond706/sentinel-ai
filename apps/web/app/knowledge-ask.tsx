"use client";

import { useActionState } from "react";
import { askQuestion, type AskState } from "./knowledge-actions";
import { categories, knowledgeCopy } from "./knowledge-copy";
import type { Locale } from "./messages";
import { Submit } from "./submit";

/** Question form and evidence-labelled answer. Model text is rendered as plain text, never as HTML. */
export function KnowledgeAsk({ locale, category, title }: { locale: Locale; category?: (typeof categories)[number]; title?: string }) {
  const t = knowledgeCopy[locale];
  const [state, action] = useActionState<AskState, FormData>(askQuestion, {});
  const result = state.result;
  return (
    <section className="panel inventory-panel" aria-labelledby="ask-title">
      <h2 id="ask-title">{title ?? t.ask.title}</h2>
      <form className="inventory-form" action={action}>
        <label className="knowledge-question">{t.ask.question}
          <textarea name="question" required minLength={2} maxLength={1000} rows={2}
            placeholder={t.ask.placeholder} defaultValue={state.question} />
        </label>
        {category ? <input type="hidden" name="category" value={category} /> : <label>{t.category}
          <select name="category" defaultValue="">
            <option value="">{t.all}</option>
            {categories.map((c) => <option key={c} value={c}>{t.categories[c]}</option>)}
          </select>
        </label>}
        <Submit label={t.ask.submit} pending={t.ask.pending} />
      </form>
      {state.error && <p className="error" role="alert">{state.error === "limited" ? t.ask.limited : t.ask.error}</p>}
      {result && <div className="knowledge-answer" aria-live="polite">
        <p className="knowledge-meta">
          <span className={`chip confidence-${result.confidence}`}>{t.ask.confidence}: {t.ask.levels[result.confidence]}</span>
          <span className="chip">{t.ask.retrieval[result.retrieval]}</span>
          {result.model && <span className="chip">{t.ask.model}: {result.model}</span>}
        </p>
        {result.status === "insufficient_evidence" && <p className="panel" role="status">{t.ask.insufficient}</p>}
        {result.status === "ai_unavailable" && <p className="panel" role="status">{t.ask.unavailable}</p>}
        {result.status === "answered" && <>
          <h3>{t.ask.answer}</h3>
          <p className="knowledge-text">{result.answer}</p>
          {!result.grounded && <p className="error">{t.ask.ungrounded}</p>}
          {!!result.assumptions.length && <><h3>{t.ask.assumptions}</h3><ul>{result.assumptions.map((a, i) => <li key={i}>{a}</li>)}</ul></>}
          {!!result.recommendations.length && <><h3>{t.ask.recommendations}</h3><ul>{result.recommendations.map((r, i) => <li key={i}>{r}</li>)}</ul></>}
          <h3>{t.ask.verified}</h3>
          <p className="muted">{t.ask.verifiedNone}</p>
        </>}
        {!!result.warnings.length && <ul className="knowledge-warnings">
          {result.warnings.map((w) => <li key={w}>{t.ask.warnings[w as keyof typeof t.ask.warnings] ?? w}</li>)}
        </ul>}
        {result.withheld_sources > 0 && <p className="muted">{t.ask.withheld.replace("{n}", String(result.withheld_sources))}</p>}
        {!!result.sources.length && <><h3>{t.ask.sources}</h3>
          <ol className="knowledge-sources">
            {result.sources.map((s, i) => <li key={`${s.document_id}-${i}`}>
              <div>{s.label && <b>[{s.label}]</b>} <strong>{s.title}</strong>
                {s.page && <> · {t.ask.page} {s.page}</>} · <span className="muted">{t.categories[s.category as keyof typeof t.categories] ?? s.category}</span></div>
              <blockquote>{s.excerpt}</blockquote>
              <small className="muted">
                {s.similarity !== null && <>{t.ask.similarity} {s.similarity.toFixed(2)} · </>}
                {t.ask.coverage} {Math.round(s.keyword_coverage * 100)}%
              </small>
            </li>)}
          </ol></>}
      </div>}
    </section>
  );
}
