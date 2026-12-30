"use client";

import type { ReactNode } from "react";
import { nz, NzError } from "../nz";
import { within } from "./command-logic";
import { VERDICTS, controlPath, dispositionTone, facts, fraction, share, verdictTone, acceptedStillFailing } from "./grc-logic";
import type { ControlRow, Rights, Score } from "./grc-types";
import { At, Dialog, Figures, Form, Go, Mark, useWords, type Column } from "./kit";

export const Demo = () => <span className="chip demo">DEMO</span>;
/** A verdict in words with its mark. The word carries the meaning; the colour only repeats it. */
export const VerdictMark = ({ value }: { value: string }) => { const { t } = useWords(); return <Mark value={value} tone={verdictTone(value)} label={t(`gr_v_${value}`)} />; };
/** An accepted risk reads as what it is: accepted, and the control still fails. */
export function Standing({ disposition, lapsed }: { disposition: string; lapsed?: boolean }) {
  const { t } = useWords();
  return <><Mark value={disposition} tone={dispositionTone(disposition)} label={acceptedStillFailing(disposition) ? `${t(`gr_dp_${disposition}`)} — ${t("gr_still_failing")}` : t(`gr_dp_${disposition}`)} />{lapsed && <span className="chip gr-old">{t("gr_lapsed")}</span>}</>;
}
/** Every verdict with its count, worst first. It is also the legend of the heatmap. */
export function VerdictCounts({ counts }: { counts: Record<string, number> }) {
  const { t } = useWords();
  return <ul className="gr-legend" aria-label={t("gr_by_verdict")}>{VERDICTS.map((v) => <li key={v} className={`gr-cell gr-v-${v}`}><span>{t(`gr_v_${v}`)}</span><b>{counts[v] ?? "—"}</b></li>)}</ul>;
}
/** The three shares, each with the counts it stands on, and "N/A" where the API had nothing to divide by. */
export function ScoreTiles({ score }: { score: Score }) {
  const { t } = useWords();
  const tile = (label: string, hint: string, value: number | null, part: number | undefined, whole: number | undefined) => ({ label, hint, value: <span className="gr-share"><b>{share(value)}</b><small>{fraction(part, whole)}</small></span> });
  return <><Figures items={[
    tile(t("gr_coverage"), t("gr_coverage_hint"), score.coverage, score.decisive, score.applicable), tile(t("gr_pass_decisive"), t("gr_pass_decisive_hint"), score.pass_of_decisive, score.counts.PASS, score.decisive),
    tile(t("gr_verified_pass"), t("gr_verified_pass_hint"), score.verified_pass, score.counts.PASS, score.applicable),
    { label: t("gr_v_FAIL"), value: score.counts.FAIL, tone: score.counts.FAIL ? "bad" : "" }, { label: t("gr_undecided"), value: score.undecided, tone: score.undecided ? "warn" : "", hint: t("gr_undecided_hint") },
  ]} /><p className="muted gr-small">{t("gr_share_note")}</p><VerdictCounts counts={score.counts} /></>;
}
/** Why the page is read-only for this person, in words; nothing when it is not. */
export function Limits({ rights, need }: { rights: Rights; need: ("execute" | "approve" | "configure" | "export")[] }) {
  const { t } = useWords();
  if (rights.scoped) return <p className="muted" role="status">{t("gr_scoped_note")}</p>;
  return need.every((n) => rights[n]) ? null : <p className="muted" role="status">{t("gr_no_rights")}: {need.filter((n) => !rights[n]).map((n) => t(`gr_right_${n}`)).join(", ")}</p>;
}
export const tooShort = (code = "cc_too_short") => Promise.reject(new NzError(422, code));
/** A decision of a second person: once, with a note that stays in the record. `approve` is left out where the request has no such field. */
export function Decide({ title, path, approve, children, onClose, done }: { title: string; path: string; approve?: boolean; children?: ReactNode; onClose: () => void; done: () => void }) {
  const { t } = useWords();
  return <Dialog title={title} onClose={onClose}>{children}
    <Form submit={title} onCancel={onClose} fields={[{ name: "note", label: t("gr_note"), type: "area", required: true, most: 500, hint: t("cc_reason_hint") }]}
      onSubmit={(v) => !within(v.note, 3, 500) ? tooShort() : nz(path, { method: "POST", body: approve === undefined ? { note: v.note.trim() } : { approve, note: v.note.trim() } }).then(() => { onClose(); done(); })} /></Dialog>;
}
/** A stored value of unknown shape as a short list of names and values. */
export function Facts({ value }: { value: unknown }) {
  const { t } = useWords(), rows = facts(value);
  return rows.length ? <dl className="in-pairs">{rows.map(([k, v]) => <div key={k}><dt><code className="cc-id">{k}</code></dt><dd>{v}</dd></div>)}</dl> : <p className="muted">{t("gr_nothing_recorded")}</p>;
}
/** Hand a JSON document to the person as a file. Nothing is kept in the page afterwards. */
export function saveJson(name: string, value: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: "application/json" })), link = document.createElement("a");
  link.href = url; link.download = name; document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
}
export const controlColumns = (t: (key: string, fill?: Record<string, unknown>) => string): Column<ControlRow>[] => [
  { key: "unit", label: t("gr_unit"), cell: (r) => <><span className="cc-id">{r.unit.code}</span>{r.demo && <> <Demo /></>}</> },
  { key: "id", label: t("gr_control"), cell: (r) => <Go to={controlPath(r.assignment_id, r.control.id)}><span className="cc-id">{r.control.id}</span></Go> },
  { key: "title", label: t("gr_requirement"), wide: true, cell: (r) => <Go to={controlPath(r.assignment_id, r.control.id)}>{r.control.title}</Go> },
  { key: "domain", label: t("gr_domain"), wide: true, cell: (r) => `${r.control.domain}. ${r.control.domain_name}` },
  { key: "method", label: t("gr_method"), cell: (r) => t(`gr_m_${r.control.method}`) },
  { key: "verdict", label: t("gr_verdict"), wide: true, cell: (r) => <><VerdictMark value={r.verdict} />{r.result && <small className="muted cc-reason">{r.result.reason_text}</small>}</> },
  { key: "checked", label: t("gr_checked_at"), cell: (r) => r.result ? <At value={r.result.checked_at} /> : <span className="muted">{t("gr_never")}</span> },
  { key: "expires", label: t("gr_expires_at"), cell: (r) => <At value={r.result?.expires_at} /> },
];
