"use client";

import Link from "next/link";
import { Fragment, useState } from "react";
import type { Locale } from "../messages";
import { useWorkspace } from "../shell/workspace-context";
import { wsHref } from "../workspaces";
import { Why } from "./attention";
import { boardCopy, fieldLabel, reasonText, valueLabel } from "./copy";
import { axisTime, full, when, withUnit } from "./format";
import type { Pick } from "./options";
import { words, type AdviceData, type ChartData, type Panel } from "./types";

export type Grade = "ok" | "warn" | "down" | "none";
/** Share of answered checks in a slot. Half or less is an outage; anything short of all is a warning. */
export const grade = (value: number | null | undefined): Grade => (value === null || value === undefined ? "none" : value <= 50 ? "down" : value < 99.5 ? "warn" : "ok");

/** One row per branch, one cell per time slot. A slot without checks stays empty: silence is not health. */
export function StateTimeline({ panel, data, locale, onPick }: { panel: Panel; data: ChartData; locale: Locale; onPick?: (pick: Pick) => void }) {
  const t = boardCopy[locale];
  const step = (data.bucket ?? 3600) * 1000;
  const names = [...new Set(data.rows.map((r) => r.k as string | null))].filter((n): n is string => n !== null && n !== "…");
  const first = Date.parse(data.rows.map((r) => r.t!).sort()[0]);
  const slots: number[] = [];
  for (let at = first - Math.floor((first - Date.parse(data.from)) / step) * step; at < Date.parse(data.to); at += step) slots.push(at);
  const cells = new Map(data.rows.map((r) => [`${r.k}|${Date.parse(r.t!)}`, r.v]));
  const rank: Record<Grade, number> = { down: 0, warn: 1, none: 2, ok: 3 };
  const lines = names.map((name) => {
    const values = slots.map((at) => cells.get(`${name}|${at}`) ?? null);
    const known = values.filter((v): v is number => v !== null);
    return { name, values, now: grade(known.at(-1)), worst: Math.min(...known) };
  }).sort((a, b) => rank[a.now] - rank[b.now] || a.worst - b.worst || a.name.localeCompare(b.name));
  const field = panel.by?.[0] ?? "site";
  return <div className="nz-states">
    <ul role="list">{lines.map((line) => <li key={line.name}>
      <button type="button" title={line.name} onClick={() => onPick?.({ field, value: line.name })}>{line.name}</button>
      <span className="cells" role="img" aria-label={`${line.name}: ${t.states[line.now]}`}>{line.values.map((v, i) => <i key={i} className={`g-${grade(v)}`} title={`${when(slots[i])}: ${v === null ? t.states.none : `${t.states[grade(v)]}, ${full(v)}%`}`} />)}</span>
      <em className={`g-${line.now}`}>{t.states[line.now]}</em></li>)}</ul>
    <div className="axis" aria-hidden="true">{[0, .25, .5, .75].map((p) => <span key={p} style={{ left: `${p * 100}%` }}>{axisTime(slots[Math.floor(p * slots.length)] ?? 0, step / 1000)}</span>)}</div>
    <p className="legend">{(["ok", "warn", "down", "none"] as const).map((g) => <span key={g}><i className={`g-${g}`} />{t.states[g]}</span>)}</p>
  </div>;
}

/** Name, bar and figure in one row each: the picture and its table at once. */
export function Bars({ panel, data, locale, onPick }: { panel: Panel; data: ChartData; locale: Locale; onPick?: (pick: Pick) => void }) {
  const t = boardCopy[locale], field = panel.by?.[0];
  const share = panel.unit === "%", top = share ? 100 : Math.max(...data.rows.map((r) => r.v ?? 0), 1);
  const measure = panel.type === "metrics" ? "" : t.metrics[panel.metric?.op ?? "count"];
  return <div className="nz-bars"><p className="nz-bars-head" aria-hidden="true"><span>{field ? fieldLabel(field, locale) : panel.series === "servers" ? fieldLabel("server.name", locale) : ""}</span><span>{measure}</span></p>
    <ul role="list">{data.rows.map((r, i) => {
      const key = (r.k as (string | null)[])[0], name = key === null ? t.empty_value : key === "…" ? t.other : valueLabel(key, locale), value = r.v ?? 0;
      return <li key={i} title={`${name}: ${r.v === null ? t.no_data : withUnit(value, panel.unit)}`}>
        {field && key !== null && key !== "…" && onPick && panel.type === "query" ? <button type="button" onClick={() => onPick({ field, value: key })}>{name}</button> : <span>{name}</span>}
        <i className={`bar v-${field === "severity" || field === "status" ? key : "none"}`} data-name={panel.series === "resources" ? key : undefined}><i style={{ width: `${Math.min(100, (value / top) * 100)}%` }} /></i>
        <b>{r.v === null ? "—" : share ? `${full(Math.round(value))}%` : panel.unit ? withUnit(value, panel.unit) : full(Math.round(value * 10) / 10)}</b></li>;
    })}</ul></div>;
}

/** What to open first in this workspace, with the score, the reason and the number of assets behind it. */
export function Advice({ data, locale }: { data: AdviceData; locale: Locale }) {
  const c = boardCopy[locale], t = c.attention;
  const ws = useWorkspace();
  const [open, setOpen] = useState<string | null>(null);
  if (!data.items.length) return <div className="nz-state"><p><b>{t.calm}</b></p>{data.unavailable.length > 0 && <p>{t.unavailable}: {data.unavailable.join(", ")}</p>}</div>;
  return <div className="nz-advice"><table><thead><tr><th scope="col">#</th><th scope="col">{c.dashboard}</th><th scope="col">{t.priority}</th><th scope="col">{t.reason}</th><th scope="col" className="wide">{t.assets}</th><th /></tr></thead>
    <tbody>{data.items.map((item, i) => <Fragment key={item.id}><tr>
      <td>{i + 1}</td><td><Link href={ws.id ? wsHref(locale, ws.id, `/dashboards/${item.id}`) : `/${locale}/dashboards/${item.id}`}>{words(item.name, locale)}</Link></td>
      <td><span className={`nz-pill lv-${item.level}`} title={c.level[item.level]}>{item.score}</span></td><td className="why" title={reasonText(item.reasons[0], locale)}><span>{reasonText(item.reasons[0], locale)}</span></td><td className="wide">{item.affected || "—"}</td>
      <td><button type="button" className="nz-link" aria-expanded={open === item.id} onClick={() => setOpen(open === item.id ? null : item.id)}>{t.why}</button></td></tr>
      {open === item.id && <tr><td colSpan={6}><Why item={item} locale={locale} /></td></tr>}</Fragment>)}</tbody></table><p className="muted">{t.rules}</p></div>;
}
