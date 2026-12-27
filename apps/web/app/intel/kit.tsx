"use client";

import Link from "next/link";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { when } from "../boards/format";
import type { Locale } from "../messages";
import { isAbort, nz, NzError } from "../nz";
import { homeOf, wsHref, type WorkspaceId } from "../workspaces";
import { isWord, say } from "./words";

type Place = { locale: Locale; ws: WorkspaceId };
const PlaceContext = createContext<Place>({ locale: "uz", ws: "system" });
export const IntelPlace = ({ locale, ws, children }: Place & { children: ReactNode }) => <PlaceContext value={{ locale, ws }}>{children}</PlaceContext>;
export function useWords() {
  const { locale, ws } = useContext(PlaceContext);
  const t = useCallback((key: string, fill?: Record<string, unknown>) => say(locale, key, fill), [locale]);
  const href = useCallback((path: string) => wsHref(locale, homeOf(path, ws), path), [locale, ws]);
  return { t, href, locale, ws };
}
export const errorWords = (error: unknown, locale: Locale) => {
  const code = error instanceof NzError ? error.code : "error", key = `e_${code}`;
  return say(locale, isWord(key) ? key : "e_error", error instanceof NzError ? error.detail : {});
};

/** One request for a page. The previous answer stays on screen while a new one is on its way; an error is never an empty list. */
export function useLoad<T>(path: string | null) {
  const [got, setGot] = useState<{ path: string; data: T | null; error: unknown } | null>(null);
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    if (path === null) return;
    const stop = new AbortController();
    nz<T>(path, { signal: stop.signal }).then((data) => setGot({ path, data, error: null }), (error) => { if (!isAbort(error)) setGot((old) => ({ path, data: old?.path === path ? old.data : null, error })); });
    return () => stop.abort();
  }, [path, turn]);
  const reload = useCallback(() => setTurn((n) => n + 1), []);
  const mine = got?.path === path ? got : null;
  return { data: mine?.data ?? null, error: mine?.error ?? null, loading: path !== null && !mine, reload };
}

export function Page({ title, note, tools, children, load }: { title: string; note?: string; tools?: ReactNode; children?: ReactNode; load?: { data: unknown; error: unknown; loading: boolean; reload: () => void } }) {
  const { t, locale } = useWords();
  return <div className="nz-admin in">
    <div className="nz-bar"><h1 className="nz-title">{title}</h1><span className="nz-gap" />{tools}</div>
    {note && <p className="muted in-note">{note}</p>}
    {load?.error ? <p className="error" role="alert">{errorWords(load.error, locale)} <button type="button" className="btn small" onClick={load.reload}>{t("retry")}</button></p> : null}
    {load?.loading ? <p className="nz-state" role="status">{t("loading")}…</p> : (!load || load.data) ? children : null}
  </div>;
}
export const Box = ({ title, children, tools, wide }: { title?: ReactNode; children: ReactNode; tools?: ReactNode; wide?: boolean }) =>
  <section className={`in-box${wide ? " wide" : ""}`}>{title && <header><h2>{title}</h2>{tools}</header>}<div>{children}</div></section>;
export const Tabs = ({ items, value, onChange }: { items: [string, string][]; value: string; onChange: (id: string) => void }) =>
  <div className="nz-tabs" role="tablist">{items.map(([id, label]) => <button key={id} type="button" role="tab" aria-selected={id === value} onClick={() => onChange(id)}>{label}</button>)}</div>;

export type Tone = "good" | "warn" | "bad" | "info" | "";
export function Figures({ items }: { items: { label: string; value: ReactNode; tone?: Tone; hint?: string }[] }) {
  return <dl className="in-figures">{items.map((i) => <div key={i.label} className={i.tone ? `is-${i.tone}` : undefined} title={i.hint}><dt>{i.label}</dt><dd>{i.value ?? "—"}</dd></div>)}</dl>;
}
export const percentTone = (value: number | null | undefined): Tone => value === null || value === undefined ? "" : value >= 80 ? "good" : value >= 50 ? "warn" : "bad";
export const percent = (value: number | null | undefined) => value === null || value === undefined ? "—" : `${value}%`;
const tones: Record<string, Tone> = { critical: "bad", high: "warn", medium: "info", low: "good", up: "good", down: "bad", degraded: "warn", fresh: "good", stale: "warn", none: "bad", connected: "good", disconnected: "bad", auth_failed: "bad", rate_limited: "warn", not_configured: "", unsupported_version: "bad", permission_denied: "bad", passed: "good", failed: "bad", untested: "warn", missing_source: "warn", invalid: "bad", active: "good", recovered: "good", running: "info", waiting: "warn", rolled_back: "warn", approved: "good", online: "good", offline: "bad", open: "warn", yes: "good", no: "bad" };
export function Mark({ value, label, tone }: { value: string; label?: ReactNode; tone?: Tone }) {
  const { t } = useWords();
  const kind = tone ?? tones[value] ?? "";
  return <span className={`in-mark${kind ? ` is-${kind}` : ""}`}><i aria-hidden="true" />{label ?? t(value === "none" ? "missing" : value)}</span>;
}
/** Yes, no or unknown: three different answers. */
export const Tri = ({ value }: { value: boolean | null | undefined }) => <Mark value={value === null || value === undefined ? "unknown" : value ? "yes" : "no"} />;
export const At = ({ value }: { value: string | null | undefined }) => value ? <time dateTime={value}>{when(value)}</time> : <span className="muted">—</span>;

export type Column<T> = { key: string; label: string; cell: (row: T) => ReactNode; wide?: boolean };
export function Table<T>({ rows, columns, size = 12, id, onRow, chosen, empty }: { rows: T[]; columns: Column<T>[]; size?: number; id: (row: T) => string; onRow?: (row: T) => void; chosen?: string | null; empty?: string }) {
  const { t } = useWords();
  const [page, setPage] = useState(0);
  const last = Math.max(Math.ceil(rows.length / size) - 1, 0), at = Math.min(page, last);
  if (!rows.length) return <p className="muted in-empty">{empty ?? t("none")}</p>;
  return <><div className="in-scroll"><table className={`nz-table${onRow ? " is-rows" : ""}`}><thead><tr>{columns.map((c) => <th key={c.key} scope="col">{c.label}</th>)}</tr></thead>
    <tbody>{rows.slice(at * size, (at + 1) * size).map((r) => <tr key={id(r)} className={chosen === id(r) ? "open" : undefined} onClick={onRow && ((e) => { if (!(e.target as Element).closest("a,button,input,select")) onRow(r); })}>
      {columns.map((c, n) => <td key={c.key} className={c.wide ? "in-wide" : undefined}>{onRow && n === 0 ? <button type="button" className="nz-cell" onClick={() => onRow(r)}>{c.cell(r)}</button> : c.cell(r)}</td>)}</tr>)}</tbody></table></div>
    {rows.length > size && <p className="in-pages"><button type="button" className="btn small" aria-label={t("previous_page")} disabled={!at} onClick={() => setPage(at - 1)}>‹</button><span>{at + 1}/{last + 1} · {t("total")} {rows.length}</span><button type="button" className="btn small" aria-label={t("next_page")} disabled={at === last} onClick={() => setPage(at + 1)}>›</button></p>}</>;
}

/** A button that sends one request, shows that it is busy and says in words what went wrong. */
export function Act({ children, path, method, body, done, ask, kind = "", disabled }: { children: ReactNode; path: string; method?: string; body?: unknown; done?: (answer: unknown) => void; ask?: string; kind?: string; disabled?: boolean }) {
  const { locale } = useWords();
  const [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null);
  return <><button type="button" className={`btn small ${kind}`} disabled={busy || disabled} aria-busy={busy} onClick={() => {
    if (ask && !window.confirm(ask)) return;
    setBusy(true); setError(null);
    nz<unknown>(path, { method: method ?? "POST", body }).then((r) => done?.(r), (e) => setError(errorWords(e, locale))).finally(() => setBusy(false));
  }}>{children}</button>{error && <span className="error in-inline" role="alert">{error}</span>}</>;
}

export type FieldShape = { name: string; label: string; type?: "text" | "number" | "date" | "datetime-local" | "password" | "area" | "select" | "file" | "check"; options?: [string, string][]; value?: string; required?: boolean; rows?: number; hint?: string; min?: number; max?: number; most?: number };
export type Values = Record<string, string>;
export function Form({ fields, submit, onSubmit, onCancel, children }: { fields: FieldShape[]; submit: string; onSubmit: (values: Values, form: FormData) => Promise<void>; onCancel?: () => void; children?: ReactNode }) {
  const { t, locale } = useWords();
  const [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null);
  const send = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget), values: Values = {};
    for (const f of fields) { const v = form.get(f.name); values[f.name] = typeof v === "string" ? (f.type === "password" || f.type === "area" ? v : v.trim()) : ""; }
    setBusy(true); setError(null);
    onSubmit(values, form).catch((e) => setError(errorWords(e, locale))).finally(() => setBusy(false));
  };
  return <form className="in-form" onSubmit={send}>
    {fields.map((f) => <label key={f.name} className={f.type === "area" ? "wide" : f.type === "check" ? "nz-check" : undefined}><span>{f.label}{f.required ? " *" : ""}</span>
      {f.type === "select" ? <select name={f.name} defaultValue={f.value} required={f.required}>{f.options?.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        : f.type === "area" ? <textarea name={f.name} defaultValue={f.value} rows={f.rows ?? 3} required={f.required} maxLength={f.most} spellCheck={false} />
        : f.type === "check" ? <input type="checkbox" name={f.name} value="1" defaultChecked={f.value === "1"} />
        : <input name={f.name} type={f.type ?? "text"} defaultValue={f.type === "file" ? undefined : f.value} required={f.required} min={f.min} max={f.max} maxLength={f.most} autoComplete={f.type === "password" ? "new-password" : "off"} />}
      {f.hint && <small className="muted">{f.hint}</small>}</label>)}
    {children}{error && <p className="error wide" role="alert">{error}</p>}
    <div className="in-buttons wide"><button className="btn small primary" disabled={busy}>{submit}</button>{onCancel && <button type="button" className="btn small" onClick={onCancel}>{t("cancel")}</button>}</div></form>;
}
export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const { t } = useWords();
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { const box = ref.current; if (box && !box.open) box.showModal(); return () => box?.close(); }, []);
  return <dialog ref={ref} className={`in-dialog${wide ? " wide" : ""}`} aria-label={title} onCancel={(e) => { e.preventDefault(); onClose(); }} onClick={(e) => { if (e.target === ref.current) onClose(); }}>
    <div><header><h2>{title}</h2><button type="button" className="btn small" aria-label={t("close")} onClick={onClose}>✕</button></header>{children}</div></dialog>;
}
export const Go = ({ to, children }: { to: string; children: ReactNode }) => { const { href } = useWords(); return <Link href={href(to)}>{children}</Link>; };
/** Description list that shows unknown values as unknown. */
export const Pairs = ({ items }: { items: [string, ReactNode][] }) => <dl className="in-pairs">{items.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v === null || v === undefined || v === "" ? <span className="muted">—</span> : v}</dd></div>)}</dl>;

/** A small line chart for a few figures over days. Every point has a tooltip; the table beside it holds the same numbers. */
export function Lines({ series, labels, max = 100, height = 130 }: { series: { name: string; values: (number | null)[] }[]; labels: string[]; max?: number; height?: number }) {
  const w = 600, pad = { l: 30, r: 8, t: 8, b: 20 }, top = Math.max(max, 1);
  const x = (i: number) => pad.l + (labels.length < 2 ? (w - pad.l - pad.r) / 2 : (i * (w - pad.l - pad.r)) / (labels.length - 1));
  const y = (v: number) => pad.t + (1 - v / top) * (height - pad.t - pad.b);
  return <figure className="in-lines">{series.length > 1 && <figcaption>{series.map((s, n) => <span key={s.name}><i style={{ background: `var(--s${(n % 5) + 1})` }} />{s.name}</span>)}</figcaption>}
    <svg viewBox={`0 0 ${w} ${height}`} role="img" aria-label={series.map((s) => s.name).join(", ")}>
      {[0, 0.5, 1].map((k) => <g key={k}><line x1={pad.l} x2={w - pad.r} y1={y(k * top)} y2={y(k * top)} className="axis" /><text x={pad.l - 5} y={y(k * top) + 3} textAnchor="end">{Math.round(k * top)}</text></g>)}
      {labels.length > 0 && <><text x={x(0)} y={height - 5}>{labels[0]}</text>{labels.length > 1 && <text x={x(labels.length - 1)} y={height - 5} textAnchor="end">{labels.at(-1)}</text>}</>}
      {series.map((s, n) => { const pts = s.values.flatMap((v, i) => v === null ? [] : [[x(i), y(v), v, i] as const]);
        return <g key={s.name} style={{ color: `var(--s${(n % 5) + 1})` }}><polyline points={pts.map((p) => `${p[0]},${p[1]}`).join(" ")} />{pts.map((p) => <circle key={p[3]} cx={p[0]} cy={p[1]} r={pts.length > 40 ? 1.5 : 3}><title>{`${s.name}, ${labels[p[3]]}: ${p[2]}`}</title></circle>)}</g>; })}
    </svg></figure>;
}
