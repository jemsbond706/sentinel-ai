"use client";

import { useEffect, useRef, useState, type PointerEvent as Pointer } from "react";
import type { Locale } from "../messages";
import { isAbort, nz, NzError } from "../nz";
import { Icon } from "../shell/Icon";
import { boardCopy, errorText, fieldLabel } from "./copy";
import { rowsOf, settle } from "./fit";
import { when } from "./format";
import { PanelFrame } from "./panel";
import { Popover } from "./toolbar";
import { words, type Board, type Datasets, type MetricOp, type Panel, type PanelData, type Viz } from "./types";
import { view } from "./view-state";

const ROW = 26, GAP = 8;
const VIZ: Viz[] = ["stat", "gauge", "bars", "line", "area", "stacked", "hbar", "donut", "treemap", "heatmap", "bars3d", "sankey", "map", "state", "progress", "table"];
const GROUPS: Partial<Record<Viz, number>> = { hbar: 1, donut: 1, treemap: 1, heatmap: 2, bars3d: 2, sankey: 2, map: 1, state: 1, progress: 1 };
const OPS: MetricOp[] = ["count", "unique", "sum", "avg", "min", "max", "median", "p95", "latency", "percent", "rate"];
type Source = { id: string; name: string; kind: string };
type Version = { version: number; name: string; saved_by: string; saved_at: string; panels: number };

/** Drag, resize and configure panels. Everything also works from the keyboard. */
export function Editor({ locale, board, datasets, data: first, adding = false, onClose }: {
  locale: Locale; board: Board; datasets: Datasets; data: Record<string, PanelData>; adding?: boolean; onClose: (saved: boolean) => void;
}) {
  const t = boardCopy[locale];
  const [name, setName] = useState(words(board.name, locale));
  const [org, setOrg] = useState(board.visibility === "org");
  const [layout, setLayout] = useState(board.layout);
  const [past, setPast] = useState<Panel[][]>([]);
  const [future, setFuture] = useState<Panel[][]>([]);
  const [chosen, setChosen] = useState<string | null>(null);
  const [data, setData] = useState(first);
  const [state, setState] = useState<"idle" | "saving">("idle");
  const [error, setError] = useState<{ code: string; detail?: unknown } | null>(null);
  const [now, setNow] = useState(0);
  const grid = useRef<HTMLDivElement>(null);
  const drag = useRef<{ id: string; kind: "move" | "size"; x: number; y: number; from: Panel; before: Panel[] } | null>(null);
  const dirty = past.length > 0 || name !== words(board.name, locale) || org !== (board.visibility === "org");

  useEffect(() => {
    if (!dirty) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  const commit = (next: Panel[], before = layout) => { setPast((p) => [...p.slice(-40), before]); setFuture([]); setLayout(next); };
  const undo = () => { const last = past.at(-1); if (!last) return; setPast(past.slice(0, -1)); setFuture([...future, layout]); setLayout(last); };
  const redo = () => { const next = future.at(-1); if (!next) return; setFuture(future.slice(0, -1)); setPast([...past, layout]); setLayout(next); };
  const bound = (p: Panel): Panel => { const w = Math.min(24, Math.max(3, p.w)); return { ...p, w, h: Math.min(40, Math.max(3, p.h)), x: Math.min(24 - w, Math.max(0, p.x)), y: Math.max(0, Math.min(p.y, 360)) }; };
  const put = (panel: Panel) => settle(layout.map((p) => (p.id === panel.id ? bound(panel) : p)), panel.id);

  const down = (event: Pointer, panel: Panel, kind: "move" | "size") => {
    if (event.button !== 0) return;
    event.preventDefault();
    (event.currentTarget as Element).setPointerCapture(event.pointerId);
    drag.current = { id: panel.id, kind, x: event.clientX, y: event.clientY, from: panel, before: layout };
    setChosen(panel.id);
  };
  const move = (event: Pointer) => {
    const d = drag.current;
    if (!d || !grid.current) return;
    const column = (grid.current.clientWidth + GAP) / 24;
    const dx = Math.round((event.clientX - d.x) / column), dy = Math.round((event.clientY - d.y) / (ROW + GAP));
    const next = d.kind === "move" ? { ...d.from, x: d.from.x + dx, y: d.from.y + dy } : { ...d.from, w: Math.min(d.from.w + dx, 24 - d.from.x), h: d.from.h + dy };
    setLayout(settle(d.before.map((p) => (p.id === d.id ? bound(next) : p)), d.id));
  };
  const up = () => {
    const d = drag.current;
    drag.current = null;
    if (d && JSON.stringify(d.before) !== JSON.stringify(layout)) commit(layout, d.before);
  };
  const keys = (event: React.KeyboardEvent, panel: Panel) => {
    const step = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[event.key];
    if (!step) return;
    event.preventDefault();
    commit(put(event.shiftKey ? { ...panel, w: Math.min(panel.w + step[0], 24 - panel.x), h: panel.h + step[1] } : { ...panel, x: panel.x + step[0], y: panel.y + step[1] }));
  };
  const add = () => {
    const id = `p${Date.now().toString(36)}`;
    const dataset = (datasets.datasets.find((d) => d.workspaces.includes(board.workspace ?? "system")) ?? datasets.datasets[0])?.key ?? "events";
    commit([...layout, { id, type: "query", title: t.newName, viz: "stat", dataset, query: "", metric: { op: "count" }, by: [], limit: 10, x: 0, y: rowsOf(layout), w: 8, h: 8 }]);
    setChosen(id);
  };
  const once = useRef(adding);
  useEffect(() => { if (once.current) { once.current = false; add(); } }); // opened with "+ Panel"
  const save = async () => {
    setState("saving"); setError(null);
    try {
      await nz(`/dashboards/${board.id}`, { method: "PUT", body: {
        name: name.trim() || t.newName, description: words(board.description, locale), category: board.category, folder: board.folder, tags: board.tags,
        visibility: org ? "org" : "private", workspace: board.workspace ?? "system", locked: board.locked ?? false, version: board.version, layout, settings: board.settings,
      } });
      onClose(true);
    } catch (e) { setState("idle"); setError(e instanceof NzError ? { code: e.code, detail: e.detail.detail } : { code: "error" }); }
  };
  const panel = layout.find((p) => p.id === chosen);
  const change = (next: Partial<Panel>) => { if (panel) commit(layout.map((p) => (p.id === panel.id ? { ...p, ...next } : p))); };

  return (
    <div className="nz-board is-editing">
      <div className="nz-bar">
        <input className="nz-name" aria-label={t.name} value={name} maxLength={120} onChange={(event) => setName(event.target.value)} />
        <button type="button" className="btn small" onClick={add}>+ {t.addPanel}</button>
        <Ready locale={locale} ws={board.workspace ?? "system"} onAdd={(ready) => { const id = `p${Date.now().toString(36)}`; commit([...layout, { ...ready, id, x: 0, y: rowsOf(layout) }]); setChosen(id); }} />
        <button type="button" className="btn small" disabled={!past.length} onClick={undo}>{t.undo}</button>
        <button type="button" className="btn small" disabled={!future.length} onClick={redo}>{t.redo}</button>
        <label className="nz-inline">{t.visibility}<select value={org ? "org" : "private"} onChange={(event) => setOrg(event.target.value === "org")}><option value="private">{t.private}</option><option value="org">{t.org}</option></select></label>
        <Versions locale={locale} board={board} onRestored={() => onClose(true)} />
        <span className="nz-gap" />
        <small className="muted nz-hint">{t.moveHint}</small>
        <button type="button" className="btn small" onClick={() => { if (!dirty || window.confirm(t.leave)) onClose(false); }}>{t.cancel}</button>
        <button type="button" className="btn small primary" disabled={state === "saving"} onClick={() => void save()}>{state === "saving" ? t.saving : t.save}</button>
      </div>
      {error && <p className="error" role="alert">{errorText(locale, error.code, error.detail)}</p>}
      <div className="nz-edit">
        <div className="nz-canvas" ref={grid} style={{ gridTemplateRows: `repeat(${rowsOf(layout) + 6}, ${ROW}px)`, gap: GAP }}>
          {layout.map((p) => <div key={p.id} className={`nz-slot${p.id === chosen ? " chosen" : ""}`} style={{ gridColumn: `${p.x + 1} / span ${p.w}`, gridRow: `${p.y + 1} / span ${p.h}` }}>
            <PanelFrame panel={p} data={data[p.id]} locale={locale} now={now} filters={[]} time={view.get().time} tools={<span className="nz-tools">
              <button type="button" className="nz-handle" aria-label={`${words(p.title, locale)}: ${t.moveHint}`} onPointerDown={(e) => down(e, p, "move")} onPointerMove={move} onPointerUp={up} onKeyDown={(e) => keys(e, p)}>⠿</button>
              <button type="button" aria-pressed={p.id === chosen} aria-label={`${t.panelSettings}: ${words(p.title, locale)}`} onClick={() => setChosen(p.id === chosen ? null : p.id)}>✎</button>
              <button type="button" aria-label={`${t.duplicate}: ${words(p.title, locale)}`} onClick={() => { const id = `p${Date.now().toString(36)}`; commit(settle([...layout, { ...p, id, y: p.y + p.h }], id)); setData({ ...data, [id]: data[p.id] }); }}>⧉</button>
              <button type="button" aria-label={`${t.delete}: ${words(p.title, locale)}`} onClick={() => { commit(settle(layout.filter((x) => x.id !== p.id))); if (p.id === chosen) setChosen(null); }}>×</button>
            </span>} />
            <span className="nz-size" aria-hidden="true" onPointerDown={(e) => down(e, p, "size")} onPointerMove={move} onPointerUp={up} />
          </div>)}
        </div>
        {panel && <Settings key={panel.id} ws={board.workspace ?? "system"} locale={locale} panel={panel} datasets={datasets} onChange={change} onData={(d) => { setData((old) => ({ ...old, [panel.id]: d })); setNow(Date.now()); }} onClose={() => setChosen(null)} />}
      </div>
    </div>
  );
}

/** Everything the ready dashboards of this workspace draw, one click away. */
function Ready({ locale, ws, onAdd }: { locale: Locale; ws: string; onAdd: (panel: Panel) => void }) {
  const t = boardCopy[locale];
  const [list, setList] = useState<Panel[] | null>(null);
  const [q, setQ] = useState("");
  useEffect(() => { void nz<{ panels: Panel[] }>(`/dashboards/catalog?workspace=${ws}`).then((r) => setList(r.panels), () => setList([])); }, [ws]);
  const found = list?.filter((p) => words(p.title, locale).toLowerCase().includes(q.trim().toLowerCase())) ?? [];
  return <Popover align="left" className="nz-ready" title={t.ready} label={t.ready}>{(close) => <>
    <label className="nz-find"><Icon name="search" size={14} /><span className="sr-only">{t.ready}</span><input type="search" value={q} onChange={(e) => setQ(e.target.value)} /></label>
    <ul className="nz-actions" role="list">{found.map((p, i) => <li key={i}><button type="button" onClick={() => { onAdd(p); close(); }}>{words(p.title, locale)} <small className="muted">{t.vizs[p.viz]}</small></button></li>)}</ul></>}</Popover>;
}

function Versions({ locale, board, onRestored }: { locale: Locale; board: Board; onRestored: () => void }) {
  const t = boardCopy[locale];
  const [list, setList] = useState<Version[] | null>(null);
  useEffect(() => { void nz<{ versions: Version[] }>(`/dashboards/${board.id}/versions`).then((r) => setList(r.versions), () => setList([])); }, [board.id]);
  return <Popover align="left" title={t.versions} label={`${t.versions} · v${board.version}`}>{() => !list?.length ? <p className="muted">{t.noVersions}</p>
    : <ul className="nz-versions" role="list">{list.map((v) => <li key={v.version}><span><b>v{v.version}</b> {v.name}<small>{when(v.saved_at)} · {v.saved_by} · {t.panels.replace("{n}", String(v.panels))}</small></span>
      <button type="button" className="btn small" onClick={() => void nz(`/dashboards/${board.id}/versions/${v.version}/restore`, { method: "POST" }).then(onRestored)}>{t.restoreVersion}</button></li>)}</ul>}</Popover>;
}

function Settings({ locale, ws, panel, datasets, onChange, onData, onClose }: {
  locale: Locale; ws: string; panel: Panel; datasets: Datasets; onChange: (next: Partial<Panel>) => void; onData: (data: PanelData) => void; onClose: () => void;
}) {
  const t = boardCopy[locale];
  const [title, setTitle] = useState(words(panel.title, locale));
  const [query, setQuery] = useState(panel.query ?? "");
  const [statement, setStatement] = useState(panel.statement ?? "");
  const [problem, setProblem] = useState<{ code: string; detail?: unknown } | null>(null);
  const [sources, setSources] = useState<Source[] | null>(null);
  const report = useRef(onData);
  useEffect(() => { report.current = onData; });
  useEffect(() => { void nz<{ sources: Source[]; kinds: { key: string; query: boolean }[]; can_execute: boolean }>("/datasources").then((r) => setSources(r.can_execute ? r.sources.filter((s) => r.kinds.find((k) => k.key === s.kind)?.query) : []), () => setSources([])); }, []);
  const info = datasets.datasets.find((d) => d.key === panel.dataset);
  const groupable = info?.fields.filter((f) => f.group) ?? [];
  const op = panel.metric?.op ?? "count";
  const measurable = info?.fields.filter((f) => (op === "percent" ? f.type === "bool" : op === "unique" ? f.group : f.type === "number")) ?? [];
  const need = GROUPS[panel.viz] ?? 0;
  const by = panel.by ?? [];
  // Live preview of exactly this panel, checked by the same code that will serve it later.
  const shape = JSON.stringify({ ...panel, x: 0, y: 0, title: "x" });
  useEffect(() => {
    const stop = new AbortController();
    const timer = window.setTimeout(() => {
      nz<PanelData>("/dashboards/panels/query", { body: { panel: JSON.parse(shape), workspace: ws, time: view.get().time }, signal: stop.signal })
        .then((d) => { setProblem(null); report.current(d); }, (e) => { if (!isAbort(e)) { setProblem(e instanceof NzError ? { code: e.code, detail: e.detail.detail } : { code: "error" }); } });
    }, 350);
    return () => { stop.abort(); window.clearTimeout(timer); };
  }, [shape, ws]);
  const viz = (next: Viz) => {
    const wanted = GROUPS[next] ?? 0, groups = [...by];
    for (const f of groupable) if (groups.length < wanted && !groups.includes(f.name)) groups.push(f.name);
    onChange({ viz: next, by: ["stat", "gauge"].includes(next) ? [] : groups.slice(0, wanted === 2 ? 2 : 1), columns: next === "table" && !panel.columns?.length ? info?.columns ?? [] : panel.columns });
  };
  const num = (value: string) => (value.trim() === "" ? null : Number(value));
  return (
    <aside className="nz-settings" aria-label={t.panelSettings}>
      <header><h3>{t.panelSettings}</h3><button type="button" className="icon-btn" onClick={onClose} aria-label={t.done}><Icon name="close" size={16} /></button></header>
      <label>{t.panelTitle}<input value={title} maxLength={120} onChange={(e) => setTitle(e.target.value)} onBlur={() => { if (title.trim() && title !== words(panel.title, locale)) onChange({ title: title.trim() }); }} /></label>
      {sources && sources.length > 0 && ["query", "source"].includes(panel.type) && <label>{t.source}<select value={panel.type} onChange={(e) => onChange(e.target.value === "source" ? { type: "source", source_id: sources[0].id, statement: panel.statement || "SELECT 1", viz: "table" } : { type: "query" })}><option value="query">{t.builtin}</option><option value="source">{t.external}</option></select></label>}
      {!["query", "source"].includes(panel.type) ? <p className="muted">{panel.type === "metrics" ? "Prometheus" : t.attention.rules}</p> : panel.type === "source" ? <>
        <label>{t.external}<select value={panel.source_id ?? ""} onChange={(e) => onChange({ source_id: e.target.value })}>{sources?.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
        <label>{t.statement}<textarea rows={6} className="mono" value={statement} onChange={(e) => setStatement(e.target.value)} onBlur={() => statement !== panel.statement && onChange({ statement })} /></label>
      </> : <>
        <label>{t.dataset}<select value={panel.dataset} onChange={(e) => { const next = datasets.datasets.find((d) => d.key === e.target.value)!; onChange({ dataset: next.key, by: next.fields.filter((f) => f.group).slice(0, need).map((f) => f.name), metric: { op: "count" }, columns: next.columns, sort: null }); }}>{datasets.datasets.filter((d) => d.workspaces.includes(ws) || d.key === panel.dataset).map((d) => <option key={d.key} value={d.key}>{t.datasets[d.key]}</option>)}</select></label>
        <label>{t.query}<textarea rows={3} className="mono" spellCheck={false} placeholder={t.queryHint} value={query} onChange={(e) => setQuery(e.target.value)} onBlur={() => query !== panel.query && onChange({ query })} /></label>
        <fieldset><legend>{t.viz}</legend><div className="nz-vizs">{VIZ.filter((v) => info?.time || !["bars", "line", "area", "stacked", "state"].includes(v)).map((v) => <button key={v} type="button" aria-pressed={panel.viz === v} onClick={() => viz(v)}>{t.vizs[v]}</button>)}</div></fieldset>
        {panel.viz === "table" ? <fieldset><legend>{t.columns}</legend><div className="nz-checks">{info?.fields.map((f) => <label key={f.name}><input type="checkbox" checked={panel.columns?.includes(f.name) ?? false} onChange={(e) => onChange({ columns: e.target.checked ? [...(panel.columns ?? []), f.name].slice(0, 20) : (panel.columns ?? []).filter((c) => c !== f.name) })} />{fieldLabel(f.name, locale)}</label>)}</div></fieldset> : <>
          <label>{t.metric}<select value={op} onChange={(e) => { const next = e.target.value as MetricOp; const f = info?.fields.find((x) => (next === "percent" ? x.type === "bool" : next === "unique" ? x.group : x.type === "number")); onChange({ metric: { op: next, field: ["count", "rate"].includes(next) ? null : f?.name ?? null } }); }}>
            {OPS.filter((o) => ["count", "rate"].includes(o) || info?.fields.some((x) => (o === "percent" ? x.type === "bool" : o === "unique" ? x.group : x.type === "number"))).map((o) => <option key={o} value={o}>{t.metrics[o]}</option>)}</select></label>
          {!["count", "rate"].includes(op) && <label>{t.field}<select value={panel.metric?.field ?? ""} onChange={(e) => onChange({ metric: { op, field: e.target.value } })}>{measurable.map((f) => <option key={f.name} value={f.name}>{fieldLabel(f.name, locale)}</option>)}</select></label>}
          {!["stat", "gauge"].includes(panel.viz) && <label>{t.groupBy}<select value={by[0] ?? ""} onChange={(e) => onChange({ by: e.target.value ? [e.target.value, ...by.slice(1)] : [] })}>{need === 0 && <option value="">{t.none}</option>}{groupable.map((f) => <option key={f.name} value={f.name}>{fieldLabel(f.name, locale)}</option>)}</select></label>}
          {need === 2 && <label>{t.second}<select value={by[1] ?? ""} onChange={(e) => onChange({ by: [by[0], e.target.value] })}>{groupable.map((f) => <option key={f.name} value={f.name}>{fieldLabel(f.name, locale)}</option>)}</select></label>}
        </>}
        <div className="nz-two"><label>{t.limit}<input type="number" min={1} max={100} value={panel.limit ?? 10} onChange={(e) => { const n = Number(e.target.value); if (n >= 1 && n <= 100) onChange({ limit: n }); }} /></label>
          <label>{t.unit}<input maxLength={12} value={panel.unit ?? ""} onChange={(e) => onChange({ unit: e.target.value })} /></label>
          <label>{t.warn}<input type="number" step="any" value={panel.warn ?? ""} onChange={(e) => onChange({ warn: num(e.target.value) })} /></label>
          <label>{t.critical}<input type="number" step="any" value={panel.critical ?? ""} onChange={(e) => onChange({ critical: num(e.target.value) })} /></label></div>
        <label>{t.good}<select value={panel.good ?? ""} onChange={(e) => onChange({ good: (e.target.value || null) as Panel["good"] })}><option value="">{t.none}</option><option value="up">{t.goodUp}</option><option value="down">{t.goodDown}</option></select></label>
        <label className="nz-check"><input type="checkbox" checked={panel.all_time ?? false} onChange={(e) => onChange({ all_time: e.target.checked })} />{t.allTime}</label>
      </>}
      {problem && <p className="error" role="alert">{errorText(locale, problem.code, problem.detail)}</p>}
    </aside>
  );
}
