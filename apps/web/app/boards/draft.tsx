"use client";

import { useRouter } from "next/navigation";
import { useRef, useState, type FormEvent } from "react";
import { Dialog, errorWords, useWords } from "../intel/kit";
import { nz } from "../nz";
import { wsHref, type WorkspaceId } from "../workspaces";
import { words, type Panel } from "./types";

type Draft = { name: string; layout: Panel[]; engine: "rules" | "model"; model: string | null; ai_error: string | null };

/** A dashboard from a sentence: ready panels are proposed, the person decides which stay, and only then it is saved. */
export function DraftDialog({ workspace, onClose }: { workspace: WorkspaceId; onClose: () => void }) {
  const { t, locale } = useWords();
  const router = useRouter();
  const [text, setText] = useState(""), [name, setName] = useState(""), [draft, setDraft] = useState<Draft | null>(null), [left, setLeft] = useState<Set<string>>(new Set()), [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null);
  const turn = useRef(0);
  const run = async (work: () => Promise<void>) => { setBusy(true); setError(null); try { await work(); } catch (e) { setError(errorWords(e, locale)); } finally { setBusy(false); } };
  const ask = (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setDraft(null);
    const mine = ++turn.current;
    void run(async () => {
      const got = await nz<Draft>("/insight/dashboard", { body: { question: text.trim(), language: locale, workspace } });
      if (turn.current === mine) { setDraft(got); setName(got.name); setLeft(new Set()); }
    });
  };
  const kept = draft?.layout.filter((p) => !left.has(p.id)) ?? [];
  const save = () => void run(async () => {
    const made = await nz<{ id: string }>("/dashboards", { body: { name: name.trim(), workspace, layout: kept } });
    router.push(wsHref(locale, workspace, `/dashboards/${made.id}?edit=1`));
  });
  return <Dialog title={t("draft_title")} onClose={onClose}>
    <form className="in-row" onSubmit={ask}><input className="nz-name" style={{ flex: "1 1 16rem", fontWeight: 400 }} aria-label={t("draft_what")} placeholder={t("draft_hint")} minLength={2} maxLength={500} required disabled={busy} value={text} onChange={(e) => { setText(e.target.value); setDraft(null); setError(null); }} /><button className="btn small primary" disabled={busy}>{t("draft_make")}</button></form>
    <p className="muted">{t("draft_note")}</p>
    {busy && <p role="status">{t("model_thinks")}</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {draft && !busy && (draft.layout.length ? <div data-testid="draft" style={{ display: "grid", gap: ".6rem", justifyItems: "stretch" }}>
      <p className="muted">{draft.engine === "model" ? t("draft_by_model", { model: draft.model }) : t("draft_by_rules")}{draft.ai_error && ` ${t("model_silent")}: ${t(`ai_${draft.ai_error}`)}.`}</p>
      <label className="in-row">{t("name")}<input className="nz-name" style={{ flex: 1 }} maxLength={120} value={name} onChange={(e) => setName(e.target.value)} /></label>
      <ul className="nz-actions" role="list">{draft.layout.map((p) => <li key={p.id}><label className="in-row"><input type="checkbox" checked={!left.has(p.id)} onChange={() => setLeft((old) => { const next = new Set(old); if (!next.delete(p.id)) next.add(p.id); return next; })} />{words(p.title, locale)}</label></li>)}</ul>
      <button type="button" className="btn small primary" style={{ justifySelf: "start" }} disabled={!kept.length || !name.trim()} onClick={save}>{t("draft_save", { n: kept.length })}</button>
    </div> : <p>{t("draft_empty")}</p>)}
  </Dialog>;
}
