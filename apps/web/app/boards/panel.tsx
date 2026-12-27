"use client";

import dynamic from "next/dynamic";
import Link from "next/link";
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import type { Locale } from "../messages";
import { Icon, type IconName } from "../shell/Icon";
import { Chart } from "./chart";
import { boardCopy, errorText, fieldLabel, fill, valueLabel } from "./copy";
import { full, short, span, when, withUnit } from "./format";
import { tone, type Pick } from "./options";
import { Advice, Bars, StateTimeline } from "./visuals";
import { useWorkspace } from "../shell/workspace-context";
import { isError, words, type Cell, type ChartData, type Filter, type Panel, type PanelData, type Time } from "./types";

// The map's outlines are 100 KB: only a dashboard with a map downloads them.
const Bars3d = dynamic(() => import("./bars3d"), { ssr: false, loading: () => <div className="nz-skeleton" /> });
const WorldMap = dynamic(() => import("./world"), { ssr: false, loading: () => <div className="nz-skeleton" /> });

const TIMES = new Set(["time", "device.last_seen", "finding.due", "agent.last", "document.added", "alert.first"]);
const STATUS = new Set(["severity", "status", "event.state", "ai.outcome", "alert.state"]);
const UNITS: Record<string, string> = { "interface.in": "bps", "interface.out": "bps", "storage.free": "bytes", "storage.size": "bytes", "container.memory": "bytes", "ai.duration": "ms", "ai.duration_p95": "ms", "server.cpu": "%", "server.memory": "%", "server.disk": "%", "storage.used": "%", "container.cpu": "%", "gpu.load": "%", "gpu.memory": "%", "gpu.temperature": "°C", "hardware.temperature": "°C" };
const LABELLED = new Set(["event.action", "device.kind", "event.family", "event.category", "alert.event", "audit.kind", "agent.origin", "ai.origin", "ai.operation", "document.category"]);

/** Text plus a coloured dot: never colour alone. */
export function Value({ field, value, locale, seconds }: { field: string; value: Cell; locale: Locale; seconds?: boolean }) {
  if (value === null || value === "") return <span className="nz-null">—</span>;
  if (TIMES.has(field)) return <time dateTime={String(value)}>{when(String(value), seconds)}</time>;
  if (STATUS.has(field)) return <span className={`nz-status v-${value}${field === "severity" ? " sev" : ""}`}><i aria-hidden="true" />{valueLabel(String(value), locale)}</span>;
  if (field === "interface.up" || field === "service.up") return <Value field="status" value={value === 1 ? "up" : "down"} locale={locale} />;
  if (typeof value === "number" && UNITS[field]) return <span className="nz-num">{withUnit(value, UNITS[field])}</span>;
  if (typeof value === "number") return <span className="nz-num">{full(value)}</span>;
  if (typeof value === "boolean") return <>{valueLabel(String(value), locale)}</>;
  if (/(\.ip|sender)$/.test(field)) return <code>{value}</code>;
  return <>{LABELLED.has(field) ? valueLabel(value, locale) : value}</>;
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

/** Real history of the figure as small bars; a figure without history has none. */
function Spark({ values }: { values: (number | null)[] }) {
  if (values.length < 3) return null;
  const group = Math.ceil(values.length / 10), bars: number[] = [];
  for (let i = 0; i < values.length; i += group) { const part = values.slice(i, i + group).map((v) => v ?? 0); bars.push(part.reduce((a, b) => a + b, 0) / part.length); }
  const top = Math.max(...bars), low = Math.min(...bars) * .6;
  return <svg className="nz-spark" viewBox={`0 0 ${bars.length * 7} 30`} aria-hidden="true">{bars.map((v, i) => { const h = top === low ? 3 : 3 + ((v - low) / (top - low)) * 26; return <rect key={i} x={i * 7} y={30 - h} width="5" height={h} />; })}</svg>;
}

const paths = new Set<string>(["layers", "monitor", "alert", "shieldalert", "activity", "bell", "search", "clipboard", "check", "clock", "bot", "chat", "bolt", "cpu"]);
function Stat({ panel, data, locale }: { panel: Panel; data: ChartData; locale: Locale }) {
  const t = boardCopy[locale];
  const state = tone(panel, data.total);
  const before = data.previous;
  const change = typeof before === "number" && Math.abs(before) >= 5 && // a share of almost nothing says nothing
    data.total !== null ? ((data.total - before) / Math.abs(before)) * 100 : null;
  const better = change === null || Math.abs(change) < .5 || !panel.good ? null : (change > 0) === (panel.good === "up");
  const unit = panel.unit === "%" ? "%" : panel.unit ? ` ${panel.unit}` : "";
  // "14/15": how many of all are fine, for shares of a small whole.
  const ratio = panel.unit === "ratio" && data.total !== null ? `${Math.round((data.total * data.records) / 100)}/${data.records}` : null;
  const seconds = panel.unit === "ms" && data.total !== null && data.total >= 1000 ? `${(data.total / 1000).toFixed(1)}` : null;
  return (
    <div className={`nz-stat${state ? ` is-${state}` : ""} t-${panel.tint || "none"}`}>
      {panel.icon && paths.has(panel.icon) && <span className="nz-stat-icon"><Icon name={panel.icon as IconName} size={30} /></span>}
      <p className="nz-stat-name" title={words(panel.title, locale)}>{words(panel.title, locale)}</p>
      <p className="nz-stat-value" title={full(data.total)}>{ratio ?? seconds ?? (data.total === null ? "—" : panel.unit === "%" ? `${+data.total.toFixed(2)}` : data.total < 1e6 ? full(Math.round(data.total * 10) / 10) : short(data.total))}<small>{data.total === null || ratio ? "" : seconds ? " s" : unit}</small>
        {state && <span className="nz-stat-flag"><Icon name="alert" size={14} /><span className="sr-only">{state === "critical" ? valueLabel("critical", locale) : t.states.warn}</span></span>}</p>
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

export type PageLoader = (page: number, size: number) => Promise<Record<string, Cell>[]>;

/** Shows as many rows as fit and pages through the rest, so the table never needs its own scroll bar to be read. */
export function PagedTable({ columns, rows, total, locale, onPick, onPage, all }: {
  columns: string[]; rows: Record<string, Cell>[]; total: number; locale: Locale; onPick?: (pick: Pick) => void; onPage?: PageLoader; all?: string;
}) {
  const t = boardCopy[locale];
  const host = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState(rows.length || 1);
  const [page, setPage] = useState(0);
  const [far, setFar] = useState<{ page: number; size: number; of: Record<string, Cell>[]; rows: Record<string, Cell>[] } | null>(null);
  useLayoutEffect(() => {
    const element = host.current!;
    const measure = () => {
      const head = element.querySelector("thead")?.getBoundingClientRect().height ?? 24, row = element.querySelector("tbody tr")?.getBoundingClientRect().height ?? 30;
      setSize(Math.max(1, Math.min(100, Math.floor((element.clientHeight - 30 * (parseFloat(getComputedStyle(document.documentElement).fontSize) / 16) - head) / row))));
    };
    const watch = new ResizeObserver(measure);
    watch.observe(element);
    return () => watch.disconnect();
  }, []);
  const pages = Math.max(1, Math.ceil(total / size)), at = Math.min(page, pages - 1);
  const here = rows.slice(at * size, (at + 1) * size);
  const enough = here.length === Math.min(size, total - at * size) || !onPage;
  const loaded = far && far.page === at && far.size === size && far.of === rows ? far.rows : null;
  useEffect(() => {
    if (enough || loaded || !onPage) return;
    let gone = false;
    void onPage(at, size).then((got) => { if (!gone) setFar({ page: at, size, of: rows, rows: got }); }, () => undefined);
    return () => { gone = true; };
  }, [enough, loaded, onPage, at, size, rows]);
  return <div className="nz-paged" ref={host}>
    <DataTable columns={columns} rows={enough ? here : loaded ?? here} locale={locale} onPick={onPick} />
    <nav className="nz-pager" aria-label={t.page}><span role="status">{t.total}: {full(total)}</span>
      {all && <Link href={all}>{t.viewAll}</Link>}
      <button type="button" disabled={at === 0} onClick={() => setPage(at - 1)} aria-label={t.prevPage}><Icon name="left" size={13} /></button><b aria-current="page">{at + 1}{pages > 1 ? ` / ${pages}` : ""}</b>
      <button type="button" disabled={at === pages - 1} onClick={() => setPage(at + 1)} aria-label={t.nextPage}><Icon name="right" size={13} /></button></nav>
  </div>;
}

/** Chart figures as rows, for the table view and the CSV file. */
export function asRows(panel: Panel, data: PanelData): { columns: string[]; rows: Record<string, Cell>[] } {
  if (isError(data)) return { columns: [], rows: [] };
  if (data.kind === "table") return { columns: data.columns, rows: data.rows };
  if (data.kind === "advice") return { columns: ["id", "score", "affected"], rows: data.items.map((i) => ({ _id: i.id, id: i.id, score: i.score, affected: i.affected })) };
  if (data.kind === "source") return { columns: data.columns, rows: data.rows.map((r) => Object.fromEntries(r.map((v, i) => [data.columns[i], v]))) };
  const value = panel.metric?.op ?? "count";
  if (!data.rows.length) return { columns: [value], rows: [{ [value]: data.total }] };
  const by = panel.by ?? [];
  const timed = data.rows[0].t !== undefined;
  const names = by.length ? by : data.rows[0].k !== undefined ? ["series"] : [];
  const columns = [...(timed ? ["time"] : []), ...(timed ? names.slice(0, 1) : names), value];
  return { columns, rows: data.rows.map((r) => {
    const keys = Array.isArray(r.k) ? r.k : r.k === undefined ? [] : [r.k];
    return { ...(timed ? { time: r.t! } : {}), ...Object.fromEntries(keys.map((k, i) => [names[i], k])), [value]: r.v };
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
  if (panel.type === "metrics" || panel.metric?.op === "latency") {
    // Several measures share the panel: name each one's latest value instead of mixing them into one average.
    const last = new Map<string, number>();
    data.rows.forEach((r) => { if (r.v !== null) last.set(r.k as string, r.v); });
    return <p className="nz-summary">{[...last].map(([k, v]) => <span key={k}>{valueLabel(k, locale)} <b>{withUnit(v, panel.unit)}</b></span>)}</p>;
  }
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

export function PanelBody({ panel, data, locale, onPick, onRange, asTable, onReady, onPage, all }: {
  onPage?: PageLoader; all?: string; panel: Panel; data: PanelData | undefined; locale: Locale; onPick?: (pick: Pick) => void; onRange?: (time: Time) => void; asTable?: boolean; onReady?: (png: () => string) => void;
}) {
  const t = boardCopy[locale];
  if (!data) return <div className="nz-skeleton" role="status"><span className="sr-only">{t.loading}</span></div>;
  if (isError(data)) {
    const denied = data.error.status === 403, setup = data.error.code.startsWith("metrics_") && data.error.code !== "metrics_unreachable";
    if (setup && panel.viz === "stat") return <div className={`nz-stat t-${panel.tint || "none"}`} title={errorText(locale, data.error.code)}>{panel.icon && paths.has(panel.icon) && <span className="nz-stat-icon"><Icon name={panel.icon as IconName} size={30} /></span>}
      <p className="nz-stat-name">{words(panel.title, locale)}</p><p className="nz-stat-value">—</p><p className="nz-stat-foot"><span>{t.notConnected}</span></p></div>;
    if (setup) return <div className="nz-state setup" role="status"><p><b>{t.notConnected}</b></p><p>{errorText(locale, data.error.code)}</p></div>;
    return <div className={`nz-state ${denied ? "denied" : "failed"}`} role="status"><Icon name={denied ? "shield" : "alert"} size={18} /><p>{errorText(locale, data.error.code, data.error.detail)}</p></div>;
  }
  if (data.kind === "advice") return <Advice data={data} locale={locale} />;
  if (data.kind === "chart" && panel.viz === "stat" && !asTable) return <Stat panel={panel} data={data} locale={locale} />;
  const empty = data.kind === "chart" ? data.records === 0 : data.rows.length === 0;
  if (empty) return <div className="nz-state"><p><b>{t.no_data}</b></p><p>{panel.all_time ? "" : t.no_data_hint}</p></div>;
  if (data.kind !== "chart" || asTable) {
    const got = asRows(panel, data);
    return <PagedTable columns={got.columns} rows={got.rows} total={data.kind === "table" ? data.total : got.rows.length} locale={locale} onPick={data.kind === "table" && panel.type === "query" ? onPick : undefined} onPage={data.kind === "table" ? onPage : undefined} all={panel.viz === "table" ? all : undefined} />;
  }
  if (panel.viz === "state") return <StateTimeline panel={panel} data={data} locale={locale} onPick={onPick} />;
  if (panel.viz === "progress" || panel.viz === "hbar") return <Bars panel={panel} data={data} locale={locale} onPick={onPick} />;
  if (panel.viz === "bars3d") return <Bars3d panel={panel} data={data} locale={locale} onPick={onPick} />;
  if (panel.viz === "map") return <WorldMap panel={panel} data={data} locale={locale} onPick={onPick} />;
  return <><Summary panel={panel} data={data} locale={locale} />
    <Chart panel={panel} data={data} locale={locale} label={`${words(panel.title, locale)}: ${full(data.total)}`} onPick={onPick} onRange={panel.all_time ? undefined : onRange} onReady={onReady} /></>;
}

const GLYPH: Record<string, IconName> = { state: "sitemap", donut: "target", "metrics:cpu_ram": "cpu", "metrics:servers": "server", "metrics:resources": "cpu", "advice:": "spark", "query:alerts": "bell", "query:soc_alerts": "bell", "query:incidents": "alert", "query:vulnerabilities": "clipboard", "query:ai_agents": "bot", "query:ai_models": "layers", "query:audits": "clipboard" };

export function PanelFrame({ panel, data, locale, now, filters, time, onPick, onRange, tools, onPage, className = "" }: {
  onPage?: PageLoader; panel: Panel; data: PanelData | undefined; locale: Locale; now: number; filters: Filter[]; time: Time; onPick?: (pick: Pick) => void; onRange?: (time: Time) => void; tools?: ReactNode; className?: string;
}) {
  const t = boardCopy[locale];
  const title = words(panel.title, locale);
  const ws = useWorkspace().id;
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
  const ignored = data && !isError(data) && (data.kind === "chart" || data.kind === "table") ? data.ignored : [];
  const latest = chart?.latest && now ? span(now - Date.parse(chart.latest), locale) : null;
  const run = (action: () => void) => () => { setMenu(false); action(); };
  const isStat = panel.viz === "stat" && !asTable;
  return (
    <section ref={root} className={`nz-panel${isStat ? " is-stat" : ""}${big ? " is-big" : ""} ${className}`} aria-label={title} data-panel={panel.id}>
      <header>
        {GLYPH[panel.viz === "table" || panel.type !== "query" ? `${panel.type}:${panel.series ?? panel.dataset ?? ""}` : panel.viz] && <Icon name={GLYPH[panel.viz === "table" || panel.type !== "query" ? `${panel.type}:${panel.series ?? panel.dataset ?? ""}` : panel.viz]} size={18} />}
        <h3 title={title}>{panel.type === "query" && !tools ? <Link href={discoverHref(locale, panel, filters, time) + (ws ? `&ws=${ws}` : "")}>{title}</Link> : title}</h3>
        {ignored.length > 0 && <span className="nz-ignored" title={`${t.ignored} ${ignored.join(", ")}`} role="note"><Icon name="alert" size={13} /><span className="sr-only">{t.ignored} {ignored.join(", ")}</span></span>}
        {!isStat && latest && <small title={t.latest}>{latest}</small>}
        {!tools && panel.viz === "table" && <button type="button" className="nz-menu-btn" aria-pressed={big} aria-label={`${big ? t.exitFullscreen : t.fullscreen}: ${title}`} title={big ? t.exitFullscreen : t.fullscreen} onClick={() => setBig(!big)}><Icon name="maximize" size={14} /></button>}
        {tools ?? <button type="button" className="nz-menu-btn" aria-label={`${t.menu}: ${title}`} aria-expanded={menu} onClick={() => setMenu(!menu)}>⋯</button>}
      </header>
      <div className="nz-body">
        {inspect ? <div className="nz-inspect">
          <dl><dt>{panel.type === "source" ? t.source : t.dataset}</dt><dd>{panel.type === "source" ? "—" : panel.type === "metrics" ? "Prometheus" : panel.type === "advice" ? t.attention.rules : t.datasets[panel.dataset ?? ""]}</dd>
            {panel.type === "query" && <><dt>NQL</dt><dd><code>{panel.query || "*"}</code></dd><dt>{t.metric}</dt><dd>{t.metrics[panel.metric?.op ?? "count"]}{panel.metric?.field ? ` · ${panel.metric.field}` : ""}</dd>
              {panel.by?.length ? <><dt>{t.groupBy}</dt><dd>{panel.by.join(", ")}</dd></> : null}</>}
            {chart && <><dt>{t.time}</dt><dd>{when(chart.from)} – {when(chart.to)}</dd><dt>{t.total}</dt><dd>{full(chart.total)} · {fill(t.rows, { n: chart.records })} · {fill(t.took, { n: chart.took_ms })}</dd></>}</dl>
          <button type="button" className="btn small" onClick={() => setInspect(false)}>{t.done}</button></div>
          : <PanelBody panel={panel} data={data} locale={locale} onPick={onPick} onRange={onRange} asTable={asTable} onPage={onPage} all={panel.type === "query" && !tools ? discoverHref(locale, panel, filters, time) + (ws ? `&ws=${ws}` : "") : undefined} onReady={(get) => { png.current = get; }} />}
      </div>
      {menu && <ul className="nz-menu" role="menu">
        {panel.type === "query" && <li role="none"><Link role="menuitem" href={discoverHref(locale, panel, filters, time) + (ws ? `&ws=${ws}` : "")}>{t.discover}</Link></li>}
        {panel.viz !== "table" && panel.viz !== "advice" && <li role="none"><button role="menuitem" type="button" onClick={run(() => setAsTable(!asTable))}>{asTable ? t.viewChart : t.viewData}</button></li>}
        <li role="none"><button role="menuitem" type="button" onClick={run(() => setInspect(true))}>{t.inspect}</button></li>
        <li role="none"><button role="menuitem" type="button" onClick={run(() => setBig(!big))}>{big ? t.exitFullscreen : t.fullscreen}</button></li>
        {data && !isError(data) && <li role="none"><button role="menuitem" type="button" onClick={run(() => { const got = asRows(panel, data); download(`${safeName(title)}.csv`, "\ufeff" + [got.columns.map(csvCell).join(","), ...got.rows.map((r) => got.columns.map((c) => csvCell(r[c])).join(","))].join("\r\n")); })}>{t.csv}</button></li>}
        {chart && !asTable && !["stat", "state", "progress", "hbar", "map", "bars3d"].includes(panel.viz) && <li role="none"><button role="menuitem" type="button" onClick={() => { setMenu(false); if (png.current) download(`${safeName(title)}.png`, png.current()); }}>{t.png}</button></li>}
      </ul>}
    </section>
  );
}
