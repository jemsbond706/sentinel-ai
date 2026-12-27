"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import type { Locale } from "../messages";
import { Icon } from "../shell/Icon";
import { nz } from "../nz";
import { boardCopy, fieldLabel, valueLabel } from "./copy";
import { when } from "./format";
import type { DatasetInfo, Filter } from "./types";
import { useView, view } from "./view-state";

export function Popover({ label, title, children, className = "", align = "right" }: { label: ReactNode; title: string; children: (close: () => void) => ReactNode; className?: string; align?: "left" | "right" }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (event: Event) => { if (event instanceof KeyboardEvent ? event.key === "Escape" : !ref.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener("pointerdown", close); document.addEventListener("keydown", close);
    return () => { document.removeEventListener("pointerdown", close); document.removeEventListener("keydown", close); };
  }, [open]);
  return <div className={`nz-pop ${className}`} ref={ref}>
    <button type="button" className="btn small" aria-expanded={open} title={title} aria-label={title} onClick={() => setOpen(!open)}>{label}</button>
    {open && <div className={`nz-pop-box ${align}`} role="dialog" aria-label={title}>{children(() => setOpen(false))}</div>}
  </div>;
}

const local = (iso?: string) => { const d = iso ? new Date(iso) : new Date(); return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16); };
const yesterday = () => new Date(Date.now() - 864e5).toISOString();
const REFRESH = [0, 5, 10, 30, 60, 300, 900];

export function TimeControl({ locale, onRefresh, busy }: { locale: Locale; onRefresh: () => void; busy: boolean }) {
  const t = boardCopy[locale];
  const { time, refresh } = useView();
  const label = time.last ? t.ranges[time.last] ?? time.last : `${when(time.start!)} – ${when(time.end!)}`;
  const every = (s: number) => (s === 0 ? t.off : s < 60 ? `${s} s` : `${s / 60} min`);
  return <>
    <Popover className="nz-time" title={t.time} label={<><Icon name="calendar" size={16} />{label}<Icon name="down" size={14} /></>}>{(close) => <>
      <ul className="nz-ranges" role="list">{Object.entries(t.ranges).map(([key, text]) => <li key={key}><button type="button" aria-pressed={time.last === key} onClick={() => { view.setTime({ last: key }); close(); }}>{text}</button></li>)}</ul>
      <form className="nz-custom" onSubmit={(event) => {
        event.preventDefault();
        const form = new FormData(event.currentTarget), start = new Date(String(form.get("from"))), end = new Date(String(form.get("to")));
        if (end > start) { view.setTime({ start: start.toISOString(), end: end.toISOString() }); close(); }
      }}>
        <b>{t.custom}</b>
        <label>{t.from}<input type="datetime-local" name="from" required defaultValue={local(time.start ?? yesterday())} /></label>
        <label>{t.to}<input type="datetime-local" name="to" required defaultValue={local(time.end)} /></label>
        <button className="btn small primary">{t.apply}</button>
      </form></>}</Popover>
    <label className="nz-refresh"><span className="sr-only">{t.autoRefresh}</span>
      <select value={refresh} title={t.autoRefresh} onChange={(event) => view.setRefresh(Number(event.target.value))}>{REFRESH.map((s) => <option key={s} value={s}>{every(s)}</option>)}</select></label>
    <button type="button" className={`btn small nz-reload${busy ? " busy" : ""}`} onClick={onRefresh} title={t.refresh} aria-label={t.refresh}>↻</button>
  </>;
}

/** One branch or all of them. The choice is an ordinary filter, so it also shows, undoes and links like one. */
export function BranchFilter({ locale }: { locale: Locale }) {
  const t = boardCopy[locale];
  const { filters } = useView();
  const [branches, setBranches] = useState<string[]>([]);
  useEffect(() => {
    const stop = new AbortController();
    void nz<{ top: { value: string }[] }>("/discover/field", { body: { dataset: "assets", field: "location" }, signal: stop.signal }).then((r) => setBranches(r.top.map((v) => v.value).sort()), () => undefined);
    return () => stop.abort();
  }, []);
  const at = filters.findIndex((f) => f.field === "location" && f.op === "is" && !f.negate), value = at >= 0 ? String(filters[at].value) : "";
  const rest = filters.filter((_, i) => i !== at);
  return <label className="nz-branch"><Icon name="building" size={16} /><span className="sr-only">{t.branch}</span>
    <select value={value} title={t.branch} onChange={(event) => view.setFilters(event.target.value ? [...rest, { field: "location", op: "is", value: event.target.value, enabled: true, pinned: true }] : rest)}>
      <option value="">{t.allBranches}</option>{[...new Set([...branches, ...(value ? [value] : [])])].map((b) => <option key={b}>{b}</option>)}</select></label>;
}

export const filterText = (f: Filter, locale: Locale) => {
  const t = boardCopy[locale];
  const value = Array.isArray(f.value) ? f.value.map((v) => valueLabel(v, locale)).join(", ") : f.value === null || f.value === undefined ? "" : valueLabel(String(f.value), locale);
  return `${f.negate ? t.not + " " : ""}${fieldLabel(f.field, locale)} ${f.op === "is" || f.op === "in" ? "=" : f.op === "exists" ? t.exists : f.op} ${f.op === "exists" ? "" : value}`.trim();
};

/** Always on screen while a filter is on: nobody should read a filtered picture as the whole one. */
export function FilterBar({ locale, datasets }: { locale: Locale; datasets: DatasetInfo[] }) {
  const t = boardCopy[locale];
  const { filters } = useView();
  const set = (index: number, change: Partial<Filter>) => view.setFilters(filters.map((f, i) => (i === index ? { ...f, ...change } : f)));
  const fields = [...new Map(datasets.flatMap((d) => d.fields).filter((f) => f.type !== "date").map((f) => [f.name, f])).values()].sort((a, b) => a.name.localeCompare(b.name));
  return <div className="nz-filters" role="group" aria-label={t.filters}>
    {filters.map((f, i) => <span key={i} className={`nz-chip${f.enabled === false ? " off" : ""}${f.negate ? " not" : ""}`}>
      <button type="button" onClick={() => set(i, { enabled: f.enabled === false })} title={f.enabled === false ? t.enable : t.disable}>{f.pinned ? "◆ " : ""}{filterText(f, locale)}</button>
      <button type="button" onClick={() => set(i, { negate: !f.negate })} title={f.negate ? t.include : t.exclude} aria-label={f.negate ? t.include : t.exclude}>{f.negate ? "+" : "−"}</button>
      <button type="button" onClick={() => set(i, { pinned: !f.pinned })} title={f.pinned ? t.unpin : t.pin} aria-label={f.pinned ? t.unpin : t.pin}>◇</button>
      <button type="button" onClick={() => view.setFilters(filters.filter((_, x) => x !== i))} title={t.delete} aria-label={`${t.delete}: ${filterText(f, locale)}`}>×</button>
    </span>)}
    <Popover align="left" title={t.addFilter} label={<>+ {t.addFilter}</>}>{(close) => <form className="nz-form" onSubmit={(event) => {
      event.preventDefault();
      const form = new FormData(event.currentTarget), op = String(form.get("op")) as Filter["op"];
      view.setFilters([...filters, { field: String(form.get("field")), op, value: op === "exists" ? null : String(form.get("value")).trim(), enabled: true }]);
      close();
    }}>
      <label>{t.field}<select name="field">{fields.map((f) => <option key={f.name} value={f.name}>{fieldLabel(f.name, locale)}{t.fields[f.name] ? ` (${f.name})` : ""}</option>)}</select></label>
      <label>{t.operator}<select name="op"><option value="is">{t.is}</option><option value="exists">{t.exists}</option>{[">", ">=", "<", "<="].map((o) => <option key={o}>{o}</option>)}</select></label>
      <label>{t.value}<input name="value" autoComplete="off" /></label>
      <button className="btn small primary">{t.apply}</button></form>}</Popover>
    {(filters.length > 0 || view.canUndo()) && <button type="button" className="nz-link" disabled={!view.canUndo()} onClick={view.undo}>{t.undo}</button>}
    {view.canRedo() && <button type="button" className="nz-link" onClick={view.redo}>{t.redo}</button>}
    {filters.some((f) => !f.pinned) && <button type="button" className="nz-link" onClick={() => view.setFilters(filters.filter((f) => f.pinned))}>{t.clear}</button>}
  </div>;
}
