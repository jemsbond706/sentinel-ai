"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Locale } from "../messages";
import { isAbort, nz, NzError } from "../nz";
import { Icon } from "../shell/Icon";
import { boardCopy, errorText, fill } from "./copy";
import { Editor } from "./editor";
import { rootScale } from "./options";
import { GAP, paginate, rowsOf } from "./fit";
import { when } from "./format";
import { PanelFrame } from "./panel";
import { FilterBar, TimeControl } from "./toolbar";
import { words, type Board, type Datasets, type Panel, type PanelData } from "./types";
import { readView, useView, view } from "./view-state";

// The last figures of each dashboard in this tab: coming back shows them at once while new ones load.
const kept = new Map<string, { id: string; key: string; panels: Record<string, PanelData>; at: number }>();

export function useBoardData(id: string, version: number) {
  const { time, filters, refresh } = useView();
  const key = JSON.stringify([version, time, filters]);
  const [latest, setLatest] = useState<{ id: string; key: string; panels: Record<string, PanelData>; at: number } | null>(null);
  // Figures of another dashboard are never shown under this one's titles.
  const state = latest?.id === id ? latest : kept.get(id) ?? null;
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const running = useRef<AbortController | null>(null);
  const load = useCallback(async () => {
    running.current?.abort();
    const mine = running.current = new AbortController();
    setBusy(true);
    try {
      const got = await nz<{ panels: Record<string, PanelData>; at: string }>(`/dashboards/${id}/panels/data`, { body: { time: { ...time, tz: Intl.DateTimeFormat().resolvedOptions().timeZone }, filters }, signal: mine.signal });
      const next = { id, key, panels: got.panels, at: Date.parse(got.at) };
      kept.set(id, next);
      setLatest(next); setFailed(null);
    } catch (error) {
      if (isAbort(error)) return;
      const code = error instanceof NzError ? error.code : "error";
      // Without the right to see them any more, the old figures must go too.
      if (code === "signed_out" || code === "permission_denied" || code === "not_found") { kept.delete(id); setLatest(null); }
      setFailed(code);
    }
    if (running.current === mine) setBusy(false);
  }, [id, key]); // eslint-disable-line react-hooks/exhaustive-deps -- `key` stands for time and filters
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- starts a request; its result arrives later
    void load();
    return () => running.current?.abort();
  }, [load]);
  useEffect(() => {
    if (!refresh) return;
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, refresh * 1000);
    return () => window.clearInterval(timer);
  }, [load, refresh]);
  return { panels: state?.panels, at: state?.at ?? 0, stale: state !== null && state.key !== key, busy, failed, load };
}

/** Height left on the screen below the element, so a dashboard fills the window exactly. */
function useRoom() {
  const ref = useRef<HTMLDivElement>(null);
  const [room, setRoom] = useState<{ width: number; height: number } | null>(null);
  useEffect(() => {
    const measure = () => {
      const element = ref.current;
      if (!element) return;
      const box = element.getBoundingClientRect();
      const full = element.closest(".nz-board.is-full");
      const top = full ? box.top : box.top + window.scrollY;
      setRoom({ width: Math.round(box.width), height: Math.floor(window.innerHeight - top - (full ? 8 : 10)) });
    };
    const watch = new ResizeObserver(measure);
    watch.observe(document.body);
    if (ref.current?.parentElement) watch.observe(ref.current.parentElement);
    window.addEventListener("resize", measure);
    document.addEventListener("fullscreenchange", measure);
    return () => { watch.disconnect(); window.removeEventListener("resize", measure); document.removeEventListener("fullscreenchange", measure); };
  }, []);
  return [ref, room] as const;
}

export function BoardView({ locale, board, datasets, heading = "h2", tabs, startEditing = false, kiosk }: {
  locale: Locale; board: Board; datasets: Datasets; heading?: "h1" | "h2"; tabs?: React.ReactNode; startEditing?: boolean; kiosk?: React.ReactNode;
}) {
  const t = boardCopy[locale];
  const router = useRouter();
  const state = useView();
  const { panels: data, at, stale, busy, failed, load } = useBoardData(board.id, board.version);
  const [ref, room] = useRoom();
  const [page, setPage] = useState(0);
  const [editing, setEditing] = useState(startEditing && board.can_edit);
  const [full, setFull] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => { readView(); void nz(`/dashboards/${board.id}/view`, { method: "POST" }).catch(() => undefined); }, [board.id]);
  useEffect(() => {
    const sync = () => setFull(document.fullscreenElement === root.current);
    document.addEventListener("fullscreenchange", sync);
    return () => document.removeEventListener("fullscreenchange", sync);
  }, []);

  const narrow = room !== null && room.width < 860;
  const pages = useMemo(() => (room && !narrow ? paginate(board.layout, room.height, rootScale()) : [board.layout]), [board.layout, room, narrow]);
  const current = Math.min(page, pages.length - 1);
  const shown = pages[current] ?? [];
  const rows = rowsOf(shown);
  const Heading = heading;
  const copy = async () => {
    try {
      const made = await nz<{ id: string }>(`/dashboards/${board.id}/copy`, { body: { name: fill(t.copyOf, { name: words(board.name, locale) }).slice(0, 120) } });
      router.push(`/${locale}/dashboards/${made.id}?edit=1`);
    } catch (e) { setError(e instanceof NzError ? e.code : "error"); }
  };

  if (editing) return <Editor locale={locale} board={board} datasets={datasets} data={data ?? {}} onClose={(saved) => { setEditing(false); if (saved) router.refresh(); }} />;

  return (
    <div className={`nz-board${full ? " is-full" : ""}`} ref={root}>
      <div className="nz-bar">
        <Heading className="nz-title" title={words(board.description, locale)}>{words(board.name, locale)}</Heading>
        {tabs}
        <FilterBar locale={locale} datasets={datasets.datasets} />
        <span className="nz-gap" />
        {pages.length > 1 && <nav className="nz-pages" aria-label={t.page}>{pages.map((_, i) => <button key={i} type="button" aria-current={i === current ? "page" : undefined} aria-label={`${t.page} ${i + 1}`} onClick={() => setPage(i)}>{i + 1}</button>)}</nav>}
        <span className={`nz-fresh${failed || stale ? " old" : ""}`} role="status">{failed ? `${t.stale}: ${errorText(locale, failed)}` : at ? when(at, true).slice(6) : ""}</span>
        <TimeControl locale={locale} onRefresh={() => void load()} busy={busy} />
        {kiosk}
        <button type="button" className="btn small" title={full ? t.exitFullscreen : t.fullscreen} aria-label={full ? t.exitFullscreen : t.fullscreen}
          onClick={() => { if (full) void document.exitFullscreen(); else void root.current?.requestFullscreen?.().catch(() => undefined); }}><Icon name="maximize" size={14} /></button>
        {board.can_edit ? <button type="button" className="btn small" onClick={() => setEditing(true)}>{t.edit}</button>
          : board.can_create && <button type="button" className="btn small" onClick={() => void copy()}>{t.copy}</button>}
      </div>
      {error && <p className="error" role="alert">{errorText(locale, error)}</p>}
      <div ref={ref} className={`nz-grid${narrow ? " is-narrow" : ""}${stale ? " is-stale" : ""}`}
        style={room && !narrow ? { height: Math.max(room.height, rows * MIN_VISIBLE), gridTemplateRows: `repeat(${rows}, minmax(0, 1fr))`, gap: GAP } : undefined}>
        {room && shown.map((panel) => <div key={panel.id} className="nz-slot" data-viz={panel.viz} style={narrow ? undefined : place(panel)}>
          <PanelFrame panel={panel} data={data?.[panel.id]} locale={locale} now={at} filters={state.filters} time={state.time}
            onPick={(pick) => view.toggle(pick.field, pick.value)} onRange={view.setTime} /></div>)}
        {room && !board.layout.length && <div className="nz-state"><p>{t.no_data}</p>{board.can_edit && <button type="button" className="btn primary" onClick={() => setEditing(true)}>{t.addPanel}</button>}</div>}
      </div>
    </div>
  );
}
const MIN_VISIBLE = 16;
export const place = (p: Panel) => ({ gridColumn: `${p.x + 1} / span ${p.w}`, gridRow: `${p.y + 1} / span ${p.h}` });

