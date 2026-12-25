"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import type { Locale } from "../messages";
import { IntelPlace } from "../intel/kit";
import { isAbort, nz, NzError } from "../nz";
import { Icon } from "../shell/Icon";
import { Why } from "./attention";
import { boardCopy, errorText, fill, reasonText } from "./copy";
import { when } from "./format";
import { DraftDialog } from "./draft";
import { download } from "./panel";
import { Popover } from "./toolbar";
import { wsHref, type WorkspaceId } from "../workspaces";
import { words, type Library as Data, type LibraryItem } from "./types";

const SECTIONS = ["recommended", "all", "mine", "favorites", "recent", "shared", "templates", "archived", "trash"] as const;
export type Section = (typeof SECTIONS)[number];
const STEP = 48;

/** A small drawing of the layout, from its real panel positions. */
function Shape({ item }: { item: LibraryItem }) {
  const rows = Math.max(1, ...item.shape.map((p) => p.y + p.h));
  return <svg className="nz-shape" viewBox={`0 0 96 ${Math.min(rows, 20) * 2.6}`} aria-hidden="true">{item.shape.filter((p) => p.y < 20).map((p, i) => <rect key={i} className={`k-${p.viz}`} x={p.x * 4 + .5} y={p.y * 2.6 + .5} width={p.w * 4 - 1} height={p.h * 2.6 - 1} rx="1" />)}</svg>;
}

export function Library({ locale, workspace, initial, section: start }: { locale: Locale; workspace: WorkspaceId; initial: Data | null; section: Section }) {
  const t = boardCopy[locale];
  const router = useRouter();
  const [section, setSection] = useState<Section>(start);
  const [q, setQ] = useState("");
  const [category, setCategory] = useState("");
  const [limit, setLimit] = useState(STEP);
  const [data, setData] = useState(initial);
  const [error, setError] = useState<string | null>(initial ? null : "error");
  const [list, setList] = useState(false);
  const [draft, setDraft] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      setData(await nz<Data>(`/dashboards?${new URLSearchParams({ workspace, section, q, category, limit: String(Math.min(limit, 200)) })}`, { signal }));
      setError(null);
    } catch (e) { if (!isAbort(e)) setError(e instanceof NzError ? e.code : "error"); }
  }, [workspace, section, q, category, limit]);
  useEffect(() => {
    // The first list came with the page, which the browser may have kept for some seconds: check it quietly.
    const stop = new AbortController();
    const timer = window.setTimeout(() => void load(stop.signal), q ? 200 : 0);
    return () => { stop.abort(); window.clearTimeout(timer); };
  }, [load, q]);

  const act = async (work: () => Promise<unknown>) => { try { await work(); await load(); } catch (e) { setError(e instanceof NzError ? e.code : "error"); } };
  const create = (body: unknown, path = "/dashboards") => act(async () => { const made = await nz<{ id: string }>(path, { body }); router.push(wsHref(locale, workspace, `/dashboards/${made.id}?edit=1`)); });
  const menu = (d: LibraryItem) => <Popover title={`${t.menu}: ${words(d.name, locale)}`} label="⋯">{(close) => <ul className="nz-actions" role="list">
    {data?.can_create && section !== "trash" && <li><button type="button" onClick={() => { close(); void create({ name: fill(t.copyOf, { name: words(d.name, locale) }).slice(0, 120), workspace }, `/dashboards/${d.id}/copy`); }}>{t.copy}</button></li>}
    {data?.can_export && <li><button type="button" onClick={() => { close(); void act(async () => download(`${words(d.name, locale).replace(/[^\p{L}\p{N}._ -]+/gu, " ")}.json`, JSON.stringify(await nz(`/dashboards/${d.id}/export`), null, 2), "application/json")); }}>{t.export}</button></li>}
    {d.can_edit && (section === "archived" || section === "trash"
      ? <li><button type="button" onClick={() => { close(); void act(() => nz(`/dashboards/${d.id}/state`, { method: "PUT", body: { state: "active" } })); }}>{t.restore}</button></li>
      : <><li><button type="button" onClick={() => { close(); void act(() => nz(`/dashboards/${d.id}/state`, { method: "PUT", body: { state: "archived" } })); }}>{t.archive}</button></li>
        <li><button type="button" onClick={() => { close(); void act(() => nz(`/dashboards/${d.id}/state`, { method: "PUT", body: { state: "trash" } })); }}>{t.trash}</button></li></>)}
    {d.can_edit && section === "trash" && <li><button type="button" className="danger" onClick={() => { close(); if (window.confirm(t.confirmRemove)) void act(() => nz(`/dashboards/${d.id}`, { method: "DELETE" })); }}>{t.remove}</button></li>}
  </ul>}</Popover>;
  const star = (d: LibraryItem) => <button type="button" className={`nz-star${d.mark.favorite ? " on" : ""}`} aria-pressed={d.mark.favorite} aria-label={`${d.mark.favorite ? t.unfavorite : t.favorite}: ${words(d.name, locale)}`} onClick={() => void act(() => nz(`/dashboards/${d.id}/favorite`, { body: { on: !d.mark.favorite } }))}><Icon name="star" size={15} /></button>;
  const score = (d: LibraryItem) => <span className={`nz-score lv-${d.priority.level}`} title={t.level[d.priority.level]}><b>{d.priority.score}</b><small>{t.level[d.priority.level]}</small></span>;

  return (
    <div className="nz-library">
      <header className="nz-bar">
        <h1 className="nz-title">{t.title}</h1><p className="muted nz-hint">{t.intro}</p><span className="nz-gap" />
        <Link className="btn small" href={wsHref(locale, workspace, "/dashboards/wall")} title={fill(t.kioskHint, { n: 30 })}><Icon name="maximize" size={14} />{t.kiosk}</Link>
        {data?.can_create && <><button type="button" className="btn small" onClick={() => file.current?.click()}>{t.import}</button>
          <input ref={file} type="file" accept="application/json,.json" hidden aria-label={t.import} onChange={(event) => {
            const chosen = event.target.files?.[0]; event.target.value = "";
            if (chosen) void chosen.text().then((text) => { try { void create({ ...JSON.parse(text), workspace }, "/dashboards/import"); } catch { setError("bad_file"); } });
          }} />
          {data.can_ask && <button type="button" className="btn small" onClick={() => setDraft(true)}>{t.fromWords}</button>}
          <button type="button" className="btn small primary" onClick={() => void create({ name: t.newName, workspace })}>+ {t.create}</button></>}
      </header>
      <nav className="nz-tabs" aria-label={t.title}>{SECTIONS.map((s) => <button key={s} type="button" aria-current={section === s ? "page" : undefined} onClick={() => { setSection(s); setLimit(STEP); }}>{t.sections[s]}</button>)}</nav>
      <div className="nz-bar">
        <label className="nz-find"><Icon name="search" size={15} /><span className="sr-only">{t.search}</span><input type="search" placeholder={t.search} value={q} onChange={(event) => setQ(event.target.value)} /></label>
        <label className="nz-inline"><span className="sr-only">{t.category}</span><select value={category} onChange={(event) => setCategory(event.target.value)}><option value="">{t.anyCategory}</option>{data?.categories.map((c) => <option key={c} value={c}>{t.categories[c] ?? c}</option>)}</select></label>
        <span className="muted" role="status">{data && fill(t.found, { n: data.total })}</span><span className="nz-gap" />
        <div className="segmented" role="group"><button type="button" aria-pressed={!list} onClick={() => setList(false)}>{t.grid}</button><button type="button" aria-pressed={list} onClick={() => setList(true)}>{t.list}</button></div>
      </div>
      {draft && <IntelPlace locale={locale} ws={workspace}><DraftDialog workspace={workspace} onClose={() => setDraft(false)} /></IntelPlace>}
      {error && <p className="error" role="alert">{errorText(locale, error)}</p>}
      {data && !data.dashboards.length && <p className="nz-state">{t.nothing}</p>}
      {list ? <div className="nz-table-wrap"><table className="nz-table"><tbody>{data?.dashboards.map((d) => <tr key={d.id}><td>{score(d)}</td><td><Link href={wsHref(locale, workspace, `/dashboards/${d.id}`)}>{words(d.name, locale)}</Link></td><td>{d.priority.reasons[0] ? reasonText(d.priority.reasons[0], locale) : ""}</td><td>{t.categories[d.category] ?? d.category}</td><td>{d.template ? t.template : d.owner}</td><td>{d.updated_at ? when(d.updated_at) : ""}</td><td>{star(d)}</td><td>{menu(d)}</td></tr>)}</tbody></table></div>
        : <ul className="nz-cards" role="list">{data?.dashboards.map((d) => <li key={d.id} className="nz-card">
          <Link href={wsHref(locale, workspace, `/dashboards/${d.id}`)} className="nz-card-link"><Shape item={d} /><strong>{words(d.name, locale)}</strong><span className="muted">{words(d.description, locale)}</span></Link>
          <div className="nz-card-why">{score(d)}<p>{d.priority.reasons[0] ? reasonText(d.priority.reasons[0], locale) : ""}</p>
            {d.priority.reasons.length > 0 && <Popover title={`${t.attention.why} ${words(d.name, locale)}`} label={t.attention.why}>{() => <Why item={d.priority} locale={locale} />}</Popover>}</div>
          <footer><small>{t.categories[d.category] ?? d.category} · {fill(t.panels, { n: d.panels })} · {d.template ? t.template : d.owner}</small>{star(d)}{menu(d)}</footer>
        </li>)}</ul>}
      {data && data.total > data.dashboards.length && limit < 200 && <button type="button" className="btn" onClick={() => setLimit(limit + STEP)}>{t.more}</button>}
    </div>
  );
}
