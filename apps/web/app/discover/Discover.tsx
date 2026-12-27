"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { boardCopy, errorText, fieldLabel, fill, valueLabel } from "../boards/copy";
import { full, when } from "../boards/format";
import { Chart } from "../boards/chart";
import type { Pick } from "../boards/options";
import { download, Value } from "../boards/panel";
import { FilterBar, Popover, TimeControl } from "../boards/toolbar";
import type { Cell, ChartData, Datasets, FieldInfo, Panel } from "../boards/types";
import { personalKey, useWorkspace } from "../shell/workspace-context";
import { readView, useView, view } from "../boards/view-state";
import type { Locale } from "../messages";
import { isAbort, nz, NzError, nzRaw } from "../nz";
import { Icon } from "../shell/Icon";
import { discoverCopy } from "./copy";

type Row = Record<string, Cell> & { _id: string };
type Result = { rows: Row[]; total: number; columns: string[]; histogram?: { t: string; k: string | null; v: number }[]; bucket?: number; from: string; to: string; ignored: string[]; took_ms: number };
type Stats = { field: string; total: number; present: number; uniques: number; mean?: number | null; low?: number | null; high?: number | null; top: { value: Cell; n: number }[] };
type Saved = { id: string; name: string; shared: boolean; mine: boolean; owner: string; body: { dataset: string; query: string; columns: string[] } };
const PAGE = 50;

/** Token at the cursor, for suggestions: the field being typed, or the value after `field:`. */
export function suggest(text: string, cursor: number, fields: FieldInfo[]): { from: number; options: string[] } {
  const before = text.slice(0, cursor);
  const value = /([\w.]+):\(?"?([\w-]*)$/.exec(before);
  if (value) {
    const field = fields.find((f) => f.name === value[1]);
    return { from: cursor - value[2].length, options: (field?.values ?? []).filter((v) => v.startsWith(value[2].toLowerCase()) && v !== value[2]) };
  }
  const word = /(?:^|[\s(])([\w.]*)$/.exec(before)?.[1] ?? "";
  if (!word) return { from: cursor, options: [] };
  return { from: cursor - word.length, options: fields.map((f) => f.name + ":").filter((n) => n.toLowerCase().includes(word.toLowerCase()) && n !== word).slice(0, 8) };
}

export function Discover({ locale, meta, start }: { locale: Locale; meta: Datasets; start: { ds?: string; q?: string; id?: string } }) {
  const t = discoverCopy[locale], c = boardCopy[locale];
  const router = useRouter();
  const context = useWorkspace(), viewKey = personalKey("view", context);
  const state = useView();
  const [ds, setDs] = useState(meta.datasets.some((d) => d.key === start.ds) ? start.ds! : meta.datasets[0]?.key ?? "");
  const info = meta.datasets.find((d) => d.key === ds)!;
  const [text, setText] = useState(start.q ?? "");
  const [query, setQuery] = useState(start.q ?? "");
  const [columns, setColumns] = useState<string[]>(info.columns);
  const [sort, setSort] = useState({ field: info.sort, descending: true });
  const [offset, setOffset] = useState(0);
  const [got, setGot] = useState<Result | null>(null);
  const [error, setError] = useState<{ code: string; detail?: unknown; position?: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<string | null>(start.id ?? null);
  const [live, setLive] = useState(false);
  const [note, setNote] = useState("");
  const running = useRef<AbortController | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const [cursor, setCursor] = useState(0);
  const [hint, setHint] = useState<number | null>(null);
  const [typing, setTyping] = useState(false);

  useEffect(() => { readView(viewKey); }, [viewKey]);
  const zone = () => ({ ...view.get().time, tz: Intl.DateTimeFormat().resolvedOptions().timeZone });
  const body = useMemo(() => ({ dataset: ds, query, filters: state.filters.filter((f) => info.fields.some((x) => x.name === f.field)), columns, sort: sort.field, descending: sort.descending }), [ds, query, state.filters, columns, sort, info]);
  const key = JSON.stringify([body, state.time, offset]);
  const load = useCallback(async () => {
    running.current?.abort();
    const mine = running.current = new AbortController();
    setBusy(true);
    try {
      const next = await nz<Result>("/discover/search", { body: { ...body, time: zone(), limit: PAGE, offset, histogram: true }, signal: mine.signal });
      setGot(next); setError(null);
    } catch (e) {
      if (isAbort(e)) return;
      setError(e instanceof NzError ? { code: e.code, detail: e.detail.detail, position: e.detail.kind === "nql" ? Number(e.detail.position) : undefined } : { code: "error" });
      if (e instanceof NzError && [401, 403].includes(e.status)) setGot(null);
    }
    if (running.current === mine) setBusy(false);
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps -- `key` covers body, time and offset
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- starts a request; its result arrives later
    void load();
    return () => running.current?.abort();
  }, [load]);
  const every = live ? 3 : state.refresh;
  useEffect(() => {
    if (!every || open || (offset > 0 && !live)) return; // rows must not move while someone reads them
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, every * 1000);
    return () => window.clearInterval(timer);
  }, [load, every, open, offset, live]);
  useEffect(() => {
    const url = new URL(window.location.href);
    url.searchParams.set("ds", ds);
    if (query) url.searchParams.set("q", query); else url.searchParams.delete("q");
    url.searchParams.delete("id");
    if (url.href !== window.location.href) window.history.replaceState(window.history.state, "", url);
  }, [ds, query]);

  const submit = (next = text) => { setText(next); setQuery(next.trim()); setOffset(0); setTyping(false); };
  const change = (next: string) => { const d = meta.datasets.find((x) => x.key === next)!; setDs(next); setColumns(d.columns); setSort({ field: d.sort, descending: true }); setOffset(0); setOpen(null); setGot(null); };
  const tips = typing ? suggest(text, cursor, info.fields) : { from: 0, options: [] };
  const take = (option: string) => { const next = text.slice(0, tips.from) + option + text.slice(cursor); setText(next); setHint(null); const at = tips.from + option.length; setCursor(at); window.requestAnimationFrame(() => { input.current?.focus(); input.current?.setSelectionRange(at, at); }); };
  const onSort = (field: string) => { if (info.fields.find((f) => f.name === field)) { setSort({ field, descending: sort.field === field ? !sort.descending : true }); setOffset(0); } };
  const flash = (message: string) => { setNote(message); window.setTimeout(() => setNote(""), 2500); };
  const save = async (name: string, shared: boolean) => { await nz("/discover/saved", { body: { name, shared, body: { ...body, time: state.time.last ? { last: state.time.last } : state.time } } }); flash(c.saved); };
  const exportCsv = async () => {
    try {
      const r = await nzRaw("/discover/export", { body: { ...body, time: zone() } });
      download(`nazar-${ds}.csv`, await r.text());
      if (r.headers.get("x-truncated") === "true") flash(t.cut);
    } catch (e) { setError({ code: e instanceof NzError ? e.code : "error" }); }
  };
  const toPanel = async () => {
    try {
      const nql = (await nz<{ nql: string }>("/discover/validate", { body: { dataset: ds, query, filters: body.filters } })).nql;
      const title = (query || c.datasets[ds]).slice(0, 110);
      const panels: Panel[] = [
        ...(info.time ? [{ id: "a", type: "query" as const, title, viz: "bars" as const, dataset: ds, query: nql, by: info.fields.some((f) => f.name === "severity") ? ["severity"] : [], limit: 6, x: 0, y: 0, w: 24, h: 8 }] : []),
        { id: "b", type: "query", title: c.datasets[ds], viz: "table", dataset: ds, query: nql, columns, sort: sort.field, limit: 50, x: 0, y: info.time ? 8 : 0, w: 24, h: 12 }];
      const made = await nz<{ id: string }>("/dashboards", { body: { name: title, layout: panels } });
      router.push(`/${locale}/dashboards/${made.id}?edit=1`);
    } catch (e) { setError({ code: e instanceof NzError ? e.code : "error" }); }
  };
  const histogram: ChartData | null = got?.histogram?.length ? { kind: "chart", rows: got.histogram, total: got.total, records: got.total, from: got.from, to: got.to, bucket: got.bucket ?? 3600, ignored: [], took_ms: 0 } : null;
  const shape: Panel = useMemo(() => ({ id: "h", type: "query", title: "", viz: "bars", x: 0, y: 0, w: 24, h: 5, by: info.fields.some((f) => f.name === "severity") ? ["severity"] : [], metric: { op: "count" } }), [info]);

  return (
    <div className="nz-discover">
      <div className="nz-bar">
        <h1 className="nz-title">{t.title}</h1>
        <label className="nz-inline"><span className="sr-only">{c.dataset}</span><select value={ds} onChange={(e) => change(e.target.value)}>{meta.datasets.map((d) => <option key={d.key} value={d.key}>{c.datasets[d.key]}</option>)}</select></label>
        <form className="nz-query" onSubmit={(e) => { e.preventDefault(); if (hint !== null && tips.options[hint]) take(tips.options[hint]); else submit(); }}>
          <Icon name="search" size={15} />
          <input ref={input} className="mono" role="combobox" aria-expanded={tips.options.length > 0} aria-controls="nql-tips" aria-autocomplete="list" aria-label={t.search} aria-invalid={error?.position !== undefined} spellCheck={false} autoComplete="off" placeholder={t.searchHint} value={text} maxLength={2000}
            onChange={(e) => { setText(e.target.value); setCursor(e.target.selectionStart ?? 0); setTyping(true); setHint(null); }} onBlur={() => window.setTimeout(() => setTyping(false), 150)}
            onKeyDown={(e) => {
              if (!tips.options.length) return;
              if (e.key === "ArrowDown") { e.preventDefault(); setHint(((hint ?? -1) + 1) % tips.options.length); }
              else if (e.key === "ArrowUp") { e.preventDefault(); setHint(((hint ?? 0) - 1 + tips.options.length) % tips.options.length); }
              else if (e.key === "Tab" && hint !== null) { e.preventDefault(); take(tips.options[hint]); } else if (e.key === "Escape") setTyping(false);
            }} />
          {tips.options.length > 0 && <ul id="nql-tips" role="listbox">{tips.options.map((o, i) => <li key={o} role="option" aria-selected={i === hint} onMouseDown={(e) => { e.preventDefault(); take(o); }}><code>{o}</code><span>{o.endsWith(":") ? c.fields[o.slice(0, -1)] ?? "" : valueLabel(o, locale)}</span></li>)}</ul>}
          <button className="btn small primary">{t.run}</button>
        </form>
        <Popover title={t.syntax} label="?">{() => <ul className="nz-help">{t.help.map((h) => <li key={h}>{h}</li>)}</ul>}</Popover>
        {info.time && <TimeControl locale={locale} onRefresh={() => void load()} busy={busy} />}
      </div>
      {error && <p className="error nz-nql-error" role="alert">{error.position !== undefined && <code>{text.slice(0, error.position)}<mark>{text.slice(error.position, error.position + 14) || " "}</mark></code>} {errorText(locale, error.code, error.detail)}</p>}
      <div className="nz-bar">
        <FilterBar locale={locale} datasets={[info]} />
        <span className="nz-gap" />
        <span className="muted" role="status">{note || (got && <>{fill(t.results, { n: full(got.total) })} · {fill(t.took, { n: got.took_ms })}</>)}</span>
        {info.time && ["logs", "events"].includes(ds) && <button type="button" className={`btn small${live ? " on" : ""}`} aria-pressed={live} onClick={() => { setLive(!live); setOffset(0); setSort({ field: "time", descending: true }); }}>{live ? "■ " + t.pauseLive : "● " + t.live}</button>}
        <SavedMenu locale={locale} onSave={save} onOpen={(s) => { change(s.body.dataset); if (s.body.columns.length) setColumns(s.body.columns); submit(s.body.query); }} />
        <button type="button" className="btn small" onClick={() => void navigator.clipboard?.writeText(window.location.href).then(() => flash(t.copied))}>{t.copyLink}</button>
        <button type="button" className="btn small" onClick={() => void toPanel()}>{t.toPanel}</button>
        {meta.can_export && <button type="button" className="btn small" onClick={() => void exportCsv()}>{t.export}</button>}
      </div>
      <div className="nz-find-grid">
        <Fields locale={locale} info={info.fields} columns={columns} body={{ dataset: ds, query, filters: body.filters }} zone={zone} version={key} onColumns={setColumns} />
        <section className="nz-results" aria-busy={busy}>
          {histogram && <div className="nz-histogram"><Chart panel={shape} data={histogram} locale={locale} label={fill(t.results, { n: got!.total })} onRange={view.setTime} /></div>}
          {got && !got.rows.length ? <div className="nz-state"><p><b>{c.no_data}</b></p><p>{c.no_data_hint}</p></div>
            : got ? <Rows locale={locale} got={got} columns={columns.filter((x) => got.columns.includes(x))} sort={sort} onSort={onSort} open={open} onOpen={setOpen} /> : !error && <div className="nz-skeleton" role="status"><span className="sr-only">{c.loading}</span></div>}
          {got && got.total > PAGE && <nav className="nz-pager"><button type="button" className="btn small" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - PAGE))}>{t.previous}</button>
            <span>{fill(t.page, { a: full(offset + 1), b: full(Math.min(offset + PAGE, got.total)), n: full(got.total) })}</span>
            <button type="button" className="btn small" disabled={offset + PAGE >= Math.min(got.total, 10_000)} onClick={() => setOffset(offset + PAGE)}>{t.next}</button></nav>}
        </section>
        {open && <Record key={`${ds}:${open}`} locale={locale} dataset={ds} id={open} zone={zone} onClose={() => setOpen(null)} columns={columns} onColumns={setColumns} />}
      </div>
    </div>
  );
}

function Rows({ locale, got, columns, sort, onSort, open, onOpen }: { locale: Locale; got: Result; columns: string[]; sort: { field: string; descending: boolean }; onSort: (f: string) => void; open: string | null; onOpen: (id: string | null) => void }) {
  return <div className="nz-table-wrap" tabIndex={0} role="region" aria-label={discoverCopy[locale].record}><table className="nz-table is-rows">
    <thead><tr><th aria-hidden="true" />{columns.map((c) => <th key={c} scope="col" aria-sort={sort.field === c ? (sort.descending ? "descending" : "ascending") : undefined}><button type="button" onClick={() => onSort(c)}>{fieldLabel(c, locale)}{sort.field === c ? (sort.descending ? " ↓" : " ↑") : ""}</button></th>)}</tr></thead>
    <tbody>{got.rows.map((row, i) => <tr key={`${row._id}-${i}`} className={open === row._id ? "open" : ""} onClick={() => onOpen(open === row._id ? null : row._id)}>
      <td><button type="button" className="nz-expand" aria-expanded={open === row._id} aria-label={`${discoverCopy[locale].record} ${i + 1}`} onClick={(e) => { e.stopPropagation(); onOpen(open === row._id ? null : row._id); }}>›</button></td>
      {columns.map((c) => <td key={c} title={typeof row[c] === "string" ? String(row[c]) : undefined}><Value field={c} value={row[c]} locale={locale} seconds /></td>)}</tr>)}</tbody></table></div>;
}

function Fields({ locale, info, columns, body, zone, version, onColumns }: { locale: Locale; info: FieldInfo[]; columns: string[]; body: object; zone: () => object; version: string; onColumns: (c: string[]) => void }) {
  const t = discoverCopy[locale];
  const [find, setFind] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [stats, setStats] = useState<{ field: string; version: string; data: Stats } | null>(null);
  useEffect(() => {
    if (!open) return;
    const stop = new AbortController();
    nz<Stats>("/discover/field", { body: { ...body, time: zone(), field: open }, signal: stop.signal }).then((data) => setStats({ field: open, version, data }), () => undefined);
    return () => stop.abort();
  }, [open, version]); // eslint-disable-line react-hooks/exhaustive-deps -- `version` stands for the query and time
  const icon = { keyword: "a", text: "¶", ip: "IP", number: "#", date: "◷", bool: "✓" };
  const shown = info.filter((f) => !find || f.name.includes(find.toLowerCase()) || fieldLabel(f.name, locale).toLowerCase().includes(find.toLowerCase()));
  const line = (f: FieldInfo) => {
    const on = columns.includes(f.name), now = stats?.field === f.name ? stats.data : null;
    return <li key={f.name}><div className="nz-field"><i title={f.type}>{icon[f.type]}</i><button type="button" aria-expanded={open === f.name} onClick={() => setOpen(open === f.name ? null : f.name)} title={f.name}>{fieldLabel(f.name, locale)}</button>
      <button type="button" className="nz-plus" aria-label={`${on ? t.removeColumn : t.addColumn}: ${f.name}`} onClick={() => onColumns(on ? columns.filter((x) => x !== f.name) : [...columns, f.name].slice(0, 20))}>{on ? "−" : "+"}</button></div>
      {open === f.name && <div className="nz-field-stats">{!now ? <span className="muted">…</span> : <><p><code>{f.name}</code></p><p className="muted">{t.unique} {full(now.uniques)} · {t.missing} {full(now.total - now.present)}{now.mean !== undefined && <> · {t.mean} {full(now.mean)}</>}</p>
        {now.top.length > 0 && <ul aria-label={t.top}>{now.top.map((v) => <li key={String(v.value)}><button type="button" title={t.filterFor} onClick={() => view.toggle(f.name, String(v.value))}><span>{typeof v.value === "string" ? valueLabel(v.value, locale) : String(v.value)}</span><b>{now.present ? Math.round((v.n / now.present) * 100) : 0}%</b><i style={{ width: `${now.present ? (v.n / now.present) * 100 : 0}%` }} /></button></li>)}</ul>}</>}</div>}</li>;
  };
  return <aside className="nz-fields" aria-label={t.fields}>
    <label className="nz-find"><Icon name="search" size={13} /><span className="sr-only">{t.findField}</span><input type="search" placeholder={t.findField} value={find} onChange={(e) => setFind(e.target.value)} /></label>
    <h2>{t.selected}</h2><ul role="list">{shown.filter((f) => columns.includes(f.name)).map(line)}</ul>
    <h2>{t.available}</h2><ul role="list">{shown.filter((f) => !columns.includes(f.name)).map(line)}</ul>
  </aside>;
}

function SavedMenu({ locale, onSave, onOpen }: { locale: Locale; onSave: (name: string, shared: boolean) => Promise<void>; onOpen: (s: Saved) => void }) {
  const t = discoverCopy[locale];
  const [list, setList] = useState<Saved[] | null>(null);
  const [error, setError] = useState("");
  const load = () => nz<{ searches: Saved[] }>("/discover/saved").then((r) => setList(r.searches), () => setList([]));
  return <div onClick={() => { if (list === null) void load(); }}><Popover title={t.saved} label={t.saved}>{(close) => <div className="nz-saved">
    <form className="nz-form" onSubmit={(e) => { e.preventDefault(); const f = new FormData(e.currentTarget); onSave(String(f.get("name")), f.get("shared") === "on").then(() => { setList(null); close(); }, (x) => setError(errorText(locale, x instanceof NzError ? x.code : "error"))); }}>
      <label>{t.saveName}<input name="name" required maxLength={120} /></label><label className="nz-check"><input type="checkbox" name="shared" />{t.share}</label><button className="btn small primary">{t.save}</button>{error && <p className="error" role="alert">{error}</p>}</form>
    {!list?.length ? <p className="muted">{t.none}</p> : <ul role="list">{list.map((s) => <li key={s.id}><button type="button" onClick={() => { onOpen(s); close(); }}>{s.name}<small>{s.body.dataset}{s.mine ? "" : ` · ${s.owner}`}</small></button>
      {s.mine && <button type="button" aria-label={`${boardCopy[locale].delete}: ${s.name}`} onClick={() => void nz(`/discover/saved/${s.id}`, { method: "DELETE" }).then(load)}>×</button>}</li>)}</ul>}</div>}</Popover></div>;
}

function Record({ locale, dataset, id, zone, onClose, columns, onColumns }: { locale: Locale; dataset: string; id: string; zone: () => object; onClose: () => void; columns: string[]; onColumns: (c: string[]) => void }) {
  const t = discoverCopy[locale], c = boardCopy[locale];
  const [data, setData] = useState<Record<string, Cell> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [json, setJson] = useState(false);
  const [related, setRelated] = useState<{ field: string; value: string; groups: { dataset: string; total: number | null }[] } | null>(null);
  useEffect(() => {
    const stop = new AbortController();
    nz<{ record: Record<string, Cell> }>(`/discover/record?id=${encodeURIComponent(id)}`, { body: { dataset, time: zone() }, signal: stop.signal }).then(async (r) => {
      setData(r.record);
      const field = ["source.ip", "device.ip", "device.name", "log.sender"].find((f) => r.record[f]);
      if (!field) return;
      const value = String(r.record[field]);
      const found = await nz<{ groups: { dataset: string; total: number | null }[] }>(`/discover/universal?q=${encodeURIComponent(field === "device.name" ? `"${value}"` : value)}`, { signal: stop.signal });
      setRelated({ field, value, groups: found.groups.filter((g) => g.total && c.datasets[g.dataset] && !["users", "dashboards"].includes(g.dataset)) });
    }).catch((e) => { if (!isAbort(e)) setError(e instanceof NzError ? e.code : "error"); });
    return () => stop.abort();
  }, [dataset, id]); // eslint-disable-line react-hooks/exhaustive-deps -- one request per opened record
  useEffect(() => { const close = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); }; document.addEventListener("keydown", close); return () => document.removeEventListener("keydown", close); }, [onClose]);
  const pick = (p: Pick, negate: boolean) => (negate ? view.setFilters([...view.get().filters, { field: p.field, op: "is", value: p.value, negate: true, enabled: true }]) : view.toggle(p.field, p.value));
  return <aside className="nz-record" aria-label={t.record}>
    <header><h2>{t.record}</h2><div className="segmented" role="group"><button type="button" aria-pressed={!json} onClick={() => setJson(false)}>{t.all}</button><button type="button" aria-pressed={json} onClick={() => setJson(true)}>{t.json}</button></div><button type="button" className="icon-btn" aria-label={t.close} onClick={onClose}><Icon name="close" size={16} /></button></header>
    {error && <p className="error" role="alert">{errorText(locale, error)}</p>}
    {data && (json ? <pre>{JSON.stringify(data, null, 2)}</pre> : <dl>{Object.entries(data).map(([k, v]) => <div key={k}><dt title={k}>{fieldLabel(k, locale)}</dt><dd><Value field={k} value={v} locale={locale} seconds />
      {v !== null && !/time|seen|due/.test(k) && k !== "message" && <span className="nz-value-tools"><button type="button" title={t.filterFor} aria-label={`${t.filterFor}: ${k}`} onClick={() => pick({ field: k, value: String(v) }, false)}>+</button><button type="button" title={t.filterOut} aria-label={`${t.filterOut}: ${k}`} onClick={() => pick({ field: k, value: String(v) }, true)}>−</button><button type="button" title={t.copyValue} aria-label={`${t.copyValue}: ${k}`} onClick={() => void navigator.clipboard?.writeText(String(v))}>⧉</button>
        {!columns.includes(k) && <button type="button" title={t.addColumn} aria-label={`${t.addColumn}: ${k}`} onClick={() => onColumns([...columns, k].slice(0, 20))}>▥</button>}</span>}</dd></div>)}</dl>)}
    {related && related.groups.length > 0 && <section><h3>{t.related}</h3><p className="muted"><code>{related.value}</code></p><ul role="list">{related.groups.map((g) => <li key={g.dataset}><Link href={`/${locale}/discover?ds=${g.dataset}&t=30d&q=${encodeURIComponent(related.field === "device.name" ? `"${related.value}"` : related.value)}`}>{c.datasets[g.dataset]}</Link><b>{full(g.total)}</b></li>)}</ul></section>}
    {data?.["time"] && <p className="muted small">{when(String(data.time), true)}</p>}
  </aside>;
}
