"use client";

import { useState } from "react";
import { RichText } from "./rich-text";

export function AiAsk({ locale, labels }: {
  locale: "uz" | "en"; labels: { ask: string; placeholder: string; send: string; answer: string; fallback: string; error: string };
}) {
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState<{ answer: string; provider: string; tier?: string | null; effort?: string | null; cost_usd?: number; fallback_reason?: string | null } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (question.trim().length < 3) return;
    setPending(true); setError(null);
    try {
      const response = await fetch("/ai-ask", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ question, locale }),
      });
      const data = await response.json();
      if (!response.ok) setError(typeof data?.detail?.message === "string" ? data.detail.message : labels.error);
      else setAnswer(data);
    } catch { setError(labels.error); } finally { setPending(false); }
  }
  return (
    <form className="ai-ask" onSubmit={submit}>
      <label htmlFor="ai-question">{labels.ask}</label>
      <textarea id="ai-question" value={question} onChange={(event) => setQuestion(event.target.value)}
        maxLength={1000} rows={3} placeholder={labels.placeholder} />
      <button className="button" disabled={pending}>{pending ? "…" : labels.send}</button>
      {error && <p className="notice error" role="alert">{error}</p>}
      {answer && <div className="ai-box" aria-live="polite">
        <div className="panel-head"><h3>✦ {labels.answer}</h3><span className="tag subtle">{answer.provider}{answer.effort ? ` · ${answer.effort}` : ""}{answer.cost_usd ? ` · $${answer.cost_usd.toFixed(4)}` : ""}</span></div>
        {answer.fallback_reason && <p className="muted small">{labels.fallback}: {answer.fallback_reason}</p>}
        <RichText text={answer.answer} />
      </div>}
    </form>
  );
}
