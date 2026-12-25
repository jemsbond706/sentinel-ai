"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { Locale } from "../messages";
import { Icon } from "../shell/Icon";
import { Chart } from "./chart";
import { boardCopy, errorText, fieldLabel, fill, valueLabel } from "./copy";
import { full, short, span, when } from "./format";
import { tone, type Pick } from "./options";
import { isError, words, type Cell, type ChartData, type Filter, type Panel, type PanelData, type Time } from "./types";

const TIMES = new Set(["time", "device.last_seen", "finding.due"]);
const STATUS = new Set(["severity", "status", "event.state"]);

/** Text plus a coloured dot: never colour alone. */
export function Value({ field, value, locale, seconds }: { field: string; value: Cell; locale: Locale; seconds?: boolean }) {
  if (value === null || value === "") return <span className="nz-null">—</span>;
  if (TIMES.has(field)) return <time dateTime={String(value)}>{when(String(value), seconds)}</time>;
  if (STATUS.has(field)) return <span className={`nz-status v-${value}`}><i aria-hidden="true" />{valueLabel(String(value), locale)}</span>;
  if (typeof value === "number") return <span className="nz-num">{full(value)}</span>;
  if (typeof value === "boolean") return <>{valueLabel(String(value), locale)}</>;
  if (/(\.ip|sender)$/.test(field)) return <code>{value}</code>;
  return <>{["event.action", "device.kind", "event.family", "event.category"].includes(field) ? valueLabel(value, locale) : value}</>;
}

/** Discover with the panel's own query plus what is filtered on screen. */
export function discoverHref(locale: Locale, panel: Panel, filters: Filter[], time: Time, extra?: Pick) {
  const q = [panel.query, extra && `${extra.field}:"${extra.value.replace(/["\\]/g, "\\$&")}"`].filter(Boolean).map((p, _, all) => (all.length > 1 ? `(${p})` : p)).join(" AND ");
  const params = new URLSearchParams({ ds: panel.dataset ?? "events" });
  if (q) params.set("q", q);
  if (panel.all_time) params.set("t", "90d");
  else params.set("t", time.last ?? `${time.start}~${time.end}`);
  if (filters.length) params.set("f", JSON.stringify(filters));
  return `/${locale}/discover?${params}`;
}

function Spark({ values }: { values: (number | null)[] }) {
  const known = values.map((v) => v ?? 0);
  if (known.length < 3) return null;
  const top = Math.max(...known), low = Math.min(...known), wide = 100 / (known.length - 1);
  const y = (v: number) => (top === low ? 12 : 22 - ((v - low) / (top - low)) * 20);
  return <svg className="nz-spark" viewBox="0 0 100 24" preserveAspectRatio="none" aria-hidden="true"><path d={known.map((v, i) => `${i ? "L" : "M"}${(i * wide).toFixed(1)} ${y(v).toFixed(1)}`).join("")} /></svg>;
}

function Stat({ panel, data, locale }: { panel: Panel; data: ChartData; locale: Locale }) {
  const t = boardCopy[locale];
  const state = tone(panel, data.total);
  const before = data.previous;
  const change = typeof before === "number" && Math.abs(before) >= 5 && // a share of almost nothing says nothing
    data.total !== null ? ((data.total - before) / Math.abs(before)) * 100 : null;
  const better = change === null || Math.abs(change) < .5 || !panel.good ? null : (change > 0) === (panel.good === "up");
  const unit = panel.unit === "%" ? "%" : panel.unit ? ` ${panel.unit}` : "";
  return (
    <div className={`nz-stat${state ? ` is-${state}` : ""}`}>
      <p className="nz-stat-value" title={full(data.total)}>{data.total === null ? "—" : short(data.total)}<small>{data.total === null ? "" : unit}</small>
        {state && <span className="nz-stat-flag"><Icon name="alert" size={13} />{valueLabel(state === "critical" ? "critical" : "medium", locale)}</span>}</p>
      <p className="nz-stat-foot">
        {panel.all_time || data.previous === undefined ? <span>{t.currentState}</span>
          : change === null ? <span>{t.previous}: {before === null ? "—" : full(before)}</span>
          : <span className={better === null ? "" : better ? "good" : "bad"}>{change > 0 ? "▲" : change < 0 ? "▼" : "="} {Math.abs(change) >= 1000 ? ">999" : Math.abs(change).toFixed(0)}% <em>{t.previous}: {short(before)}</em></span>}
      </p>
      {data.spark && <Spark values={data.spark.map((s) => s.v)} />}
    </div>
  );
}

export function DataTable({ columns, rows, locale, onPick, onSort, sort }: {
  columns: string[]; rows: Record<string, Cell>[]; locale: Locale; onPick?: (pick: Pick) => void; onSort?: (field: string) => void; sort?: { field: string; descending: boolean };
}) {
  return (
    <div className="nz-table-wrap" tabIndex={0} role="region" aria-label={columns.map((c) => fieldLabel(c, locale)).join(", ")}>
      <table className="nz-table">
        <thead><tr>{columns.map((c) => <th key={c} scope="col" aria-sort={sort?.field === c ? (sort.descending ? "descending" : "ascending") : undefined}>
          {onSort ? <button type="button" onClick={() => onSort(c)}>{fieldLabel(c, locale)}{sort?.field === c ? (sort.descending ? " ↓" : " ↑") : ""}</button> : fieldLabel(c, locale)}</th>)}</tr></thead>
        <tbody>{rows.map((row, i) => <tr key={`${row._id}-${i}`}>{columns.map((c) => {
          const pickable = onPick && row[c] !== null && !TIMES.has(c) && c !== "message";
          return <td key={c} title={typeof row[c] === "string" && !TIMES.has(c) ? String(row[c]) : undefined}>
            {pickable ? <button type="button" className="nz-cell" onClick={() => onPick({ field: c, value: String(row[c]) })}><Value field={c} value={row[c]} locale={locale} /></button> : <Value field={c} value={row[c]} locale={locale} />}</td>;
        })}</tr>)}</tbody>
      </table>
    </div>
  );
}

/** Chart figures as rows, for the table view and the CSV file. */
export function asRows(panel: Panel, data: PanelData): { columns: string[]; rows: Record<string, Cell>[] } {
  if (isError(data)) return { columns: [], rows: [] };
  if (data.kind === "table") return { columns: data.columns, rows: data.rows };
  if (data.kind === "source") return { columns: data.columns, rows: data.rows.map((r) => Object.fromEntries(r.map((v, i) => [data.columns[i], v]))) };
  const value = panel.metric?.op ?? "count";
  if (!data.rows.length) return { columns: [value], rows: [{ [value]: data.total }] };
  const by = panel.by ?? [];
  const timed = data.rows[0].t !== undefined;
  const columns = [...(timed ? ["time"] : []), ...(timed ? by.slice(0, 1) : by), value];
  return { columns, rows: data.rows.map((r) => {
    const keys = Array.isArray(r.k) ? r.k : r.k === undefined ? [] : [r.k];
    return { ...(timed ? { time: r.t! } : {}), ...Object.fromEntries(keys.map((k, i) => [by[i], k])), [value]: r.v };
  }) };
}
/** Same guard as the API's export: a spreadsheet must not run a cell written by an outsider. */
const csvCell = (v: Cell) => { const s = v === null || v === undefined ? "" : String(v); return `"${(typeof v === "string" && /^[=+\-@\t\r]/.test(s) ? "'" + s : s).replaceAll('"', '""')}"`; };
export function download(name: string, content: string, type = "text/csv;charset=utf-8") {
  const link = document.createElement("a");
  link.href = content.startsWith("data:") ? content : URL.createObjectURL(new Blob([content], { type }));
  link.download = name;
  link.click();
  if (!content.startsWith("data:")) window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
const safeName = (text: string) => text.replace(/[^\p{L}\p{N}._ -]+/gu, " ").trim() || "nazar";

function Summary({ panel, data, locale }: { panel: Panel; data: ChartData; locale: Locale }) {
  const t = boardCopy[locale];
  const unit = panel.unit === "%" ? "%" : panel.unit ? ` ${panel.unit}` : "";
  const values = data.rows.filter((r) => r.k !== "…").map((r) => r.v).filter((v): v is number => v !== null);
  if (!["line", "area", "stacked", "bars"].includes(panel.viz) || !values.length) return null;
  const measured = !["count", "sum", "rate", "unique"].includes(panel.metric?.op ?? "count");
  // Per-slot totals: with groups, a slot is the sum of its parts.
  const slots = new Map<string, number>();
  if (!measured) data.rows.forEach((r) => slots.set(r.t!, (slots.get(r.t!) ?? 0) + (r.v ?? 0)));
  const parts = measured ? values : [...slots.values()];
  return <p className="nz-summary">
    <span>{measured ? t.avg : t.total} <b>{short(data.total)}{unit}</b></span>
    {measured && <span>{t.min} <b>{short(Math.min(...parts))}{unit}</b></span>}
    <span>{t.max} <b>{short(Math.max(...parts))}{unit}</b></span>
  </p>;
}

export function PanelBody({ panel, data, locale, onPick, onRange, asTable, onReady }: {
  panel: Panel; data: PanelData | undefined; locale: Locale; onPick?: (pick: Pick) => void; onRange?: (time: Time) => void; asTable?: boolean; onReady?: (png: () => string) => void;
}) {
  const t = boardCopy[locale];
  if (!data) return <div className="nz-skeleton" role="status"><span className="sr-only">{t.loading}</span></div>;
  if (isError(data)) {
    const denied = data.error.status === 403;
    return <div className={`nz-state ${denied ? "denied" : "failed"}`} role="status"><Icon name={denied ? "shield" : "alert"} size={18} /><p>{errorText(locale, data.error.code, data.error.detail)}</p></div>;
  }
  if (data.kind === "chart" && panel.viz === "stat" && !asTable) return <Stat panel={panel} data={data} locale={locale} />;
  const empty = data.kind === "chart" ? data.records === 0 : data.rows.length === 0;
  if (empty) return <div className="nz-state"><p><b>{t.no_data}</b></p><p>{panel.all_time ? "" : t.no_data_hint}</p></div>;
  if (data.kind !== "chart" || asTable) {
    const got = asRows(panel, data);
    return <DataTable columns={got.columns} rows={got.rows} locale={locale} onPick={data.kind === "table" ? onPick : undefined} />;
  }
  return <><Summary panel={panel} data={data} locale={locale} />
    <Chart panel={panel} data={data} locale={locale} label={`${words(panel.title, locale)}: ${full(data.total)}`} onPick={onPick} onRange={panel.all_time ? undefined : onRange} onReady={onReady} /></>;
}

export function PanelFrame({ panel, data, locale, now, filters, time, onPick, onRange, tools, className = "" }: {
  panel: Panel; data: PanelData | undefined; locale: Locale; now: number; filters: Filter[]; time: Time; onPick?: (pick: Pick) => void; onRange?: (time: Time) => void; tools?: ReactNode; className?: string;
}) {
  const t = boardCopy[locale];
  const title = words(panel.title, locale);
  const [menu, setMenu] = useState(false);
  const [asTable, setAsTable] = useState(false);
  const [inspect, setInspect] = useState(false);
  const [big, setBig] = useState(false);
  const png = useRef<(() => string) | null>(null);
  const root = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!menu) return;
    const close = (event: Event) => { if (event instanceof KeyboardEvent ? event.key === "Escape" : !(event.target as Element).closest?.(".nz-menu, .nz-menu-btn")) setMenu(false); };
    document.addEventListener("pointerdown", close); document.addEventListener("keydown", close);
    return () => { document.removeEventListener("pointerdown", close); document.removeEventListener("keydown", close); };
  }, [menu]);
  useEffect(() => {
    if (!big) return;
    const close = (event: KeyboardEvent) => { if (event.key === "Escape") setBig(false); };
    document.addEventListener("keydown", close);
    return () => document.removeEventListener("keydown", close);
  }, [big]);
  const chart = data && !isError(data) && data.kind === "chart" ? data : null;
  const ignored = data && !isError(data) && data.kind !== "source" ? data.ignored : [];
  const latest = chart?.latest && now ? span(now - Date.parse(chart.latest), locale) : null;
  const run = (action: () => void) => () => { setMenu(false); action(); };
  const isStat = panel.viz === "stat" && !asTable;
  return (
    <section ref={root} className={`nz-panel${isStat ? " is-stat" : ""}${big ? " is-big" : ""} ${className}`} aria-label={title} data-panel={panel.id}>
      <header>
        <h3 title={title}>{panel.type === "query" && !tools ? <Link href={discoverHref(locale, panel, filters, time)}>{title}</Link> : title}</h3>
        {ignored.length > 0 && <span className="nz-ignored" title={`${t.ignored} ${ignored.join(", ")}`} role="note"><Icon name="alert" size={13} /><span className="sr-only">{t.ignored} {ignored.join(", ")}</span></span>}
        {!isStat && latest && <small title={t.latest}>{latest}</small>}
        {tools ?? <button type="button" className="nz-menu-btn" aria-label={`${t.menu}: ${title}`} aria-expanded={menu} onClick={() => setMenu(!menu)}>⋯</button>}
      </header>
      <div className="nz-body">
        {inspect ? <div className="nz-inspect">
          <dl><dt>{panel.type === "source" ? t.source : t.dataset}</dt><dd>{panel.type === "source" ? "—" : t.datasets[panel.dataset ?? ""]}</dd>
            {panel.type === "query" && <><dt>NQL</dt><dd><code>{panel.query || "*"}</code></dd><dt>{t.metric}</dt><dd>{t.metrics[panel.metric?.op ?? "count"]}{panel.metric?.field ? ` · ${panel.metric.field}` : ""}</dd>
              {panel.by?.length ? <><dt>{t.groupBy}</dt><dd>{panel.by.join(", ")}</dd></> : null}</>}
            {chart && <><dt>{t.time}</dt><dd>{when(chart.from)} – {when(chart.to)}</dd><dt>{t.total}</dt><dd>{full(chart.total)} · {fill(t.rows, { n: chart.records })} · {fill(t.took, { n: chart.took_ms })}</dd></>}</dl>
          <button type="button" className="btn small" onClick={() => setInspect(false)}>{t.done}</button></div>
          : <PanelBody panel={panel} data={data} locale={locale} onPick={onPick} onRange={onRange} asTable={asTable} onReady={(get) => { png.current = get; }} />}
      </div>
      {menu && <ul className="nz-menu" role="menu">
        {panel.type === "query" && <li role="none"><Link role="menuitem" href={discoverHref(locale, panel, filters, time)}>{t.discover}</Link></li>}
        {panel.viz !== "table" && <li role="none"><button role="menuitem" type="button" onClick={run(() => setAsTable(!asTable))}>{asTable ? t.viewChart : t.viewData}</button></li>}
        <li role="none"><button role="menuitem" type="button" onClick={run(() => setInspect(true))}>{t.inspect}</button></li>
        <li role="none"><button role="menuitem" type="button" onClick={run(() => setBig(!big))}>{big ? t.exitFullscreen : t.fullscreen}</button></li>
        {data && !isError(data) && <li role="none"><button role="menuitem" type="button" onClick={run(() => { const got = asRows(panel, data); download(`${safeName(title)}.csv`, "\ufeff" + [got.columns.map(csvCell).join(","), ...got.rows.map((r) => got.columns.map((c) => csvCell(r[c])).join(","))].join("\r\n")); })}>{t.csv}</button></li>}
        {chart && !asTable && panel.viz !== "stat" && <li role="none"><button role="menuitem" type="button" onClick={() => { setMenu(false); if (png.current) download(`${safeName(title)}.png`, png.current()); }}>{t.png}</button></li>}
      </ul>}
    </section>
  );
}
