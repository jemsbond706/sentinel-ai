"use client";

import { useEffect, useState } from "react";
import { asRows, download, Value } from "./boards/panel";
import { boardCopy, errorText, fieldLabel, reasonText, valueLabel } from "./boards/copy";
import { full, when, withUnit } from "./boards/format";
import { isError, words, type Board, type Panel, type PanelData } from "./boards/types";
import type { Locale } from "./messages";
import { nz, NzError } from "./nz";
import { say, workspaces, type WorkspaceId } from "./workspaces";

const copy: Record<Locale, Record<"title" | "intro" | "period" | "build" | "print" | "made" | "by" | "note" | "status", string>> = {
  uz: { title: "Hisobotlar", intro: "Hisobot shu yo‘nalishning haqiqiy ma’lumotidan, sizning ruxsatingiz doirasida tuziladi.", period: "Davr", build: "Markdown yuklash", print: "Chop etish yoki PDF", made: "Tuzildi", by: "Tuzdi", note: "PDF uchun chop etish oynasida “PDF sifatida saqlash”ni tanlang. Jadval bo‘yicha avtomatik yuborish hali yo‘q.", status: "Qurilmalar holati (Markdown)" },
  ru: { title: "Отчёты", intro: "Отчёт строится из реальных данных этого направления в пределах ваших прав.", period: "Период", build: "Скачать Markdown", print: "Печать или PDF", made: "Создан", by: "Автор", note: "Для PDF выберите «Сохранить как PDF» в окне печати. Отправки по расписанию пока нет.", status: "Состояние устройств (Markdown)" },
  en: { title: "Reports", intro: "Built from this workspace's real data, within your own rights.", period: "Period", build: "Download Markdown", print: "Print or PDF", made: "Created", by: "By", note: "For a PDF choose “Save as PDF” in the print window. Scheduled delivery is not available yet.", status: "Device status (Markdown)" },
};
const figure = (p: Panel, d: PanelData | undefined, locale: Locale) => !d ? "" : isError(d) ? errorText(locale, d.error.code) : d.kind !== "chart" || d.total === null ? "—"
  : p.unit === "ratio" ? `${Math.round((d.total * d.records) / 100)}/${d.records}` : p.unit ? withUnit(d.total, p.unit) : full(d.total);
const plain = (value: unknown) => String(value ?? "—").replace(/[|\r\n]+/g, " ");

/** The workspace's main figures and tables on paper: same queries, same rights, nothing stored. */
export function Reports({ locale, id, board, by }: { locale: Locale; id: WorkspaceId; board: Board; by: string }) {
  const t = copy[locale], c = boardCopy[locale];
  const [last, setLast] = useState("7d");
  const [got, setGot] = useState<{ last: string; panels: Record<string, PanelData>; at: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const stop = new AbortController();
    void nz<{ panels: Record<string, PanelData>; at: string }>(`/dashboards/${board.id}/panels/data`, { body: { time: { last, tz: Intl.DateTimeFormat().resolvedOptions().timeZone }, workspace: id, size: 50 }, signal: stop.signal })
      .then((r) => { setGot({ ...r, last }); setError(null); }, (e) => { if (!stop.signal.aborted) setError(e instanceof NzError ? e.code : "error"); });
    return () => stop.abort();
  }, [board.id, id, last]);
  const stats = board.layout.filter((p) => p.viz === "stat"), rest = board.layout.filter((p) => !["stat", "state", "line", "area", "bars"].includes(p.viz));
  const name = `${say(workspaces[id].name, locale)}: ${t.title}`;
  const table = (p: Panel) => { const d = got?.panels[p.id]; return d ? asRows(p, d) : { columns: [], rows: [] }; };
  const advice = (d: PanelData | undefined) => (d && !isError(d) && d.kind === "advice" ? d.items : null);
  const markdown = () => [`# ${name}`, "", `${t.period}: ${c.ranges[last]}  `, `${t.made}: ${got ? when(got.at) : ""}  `, `${t.by}: ${by}`, "", ...stats.map((p) => `- ${words(p.title, locale)}: ${figure(p, got?.panels[p.id], locale)}`),
    ...rest.flatMap((p) => {
      const items = advice(got?.panels[p.id]), { columns, rows } = table(p), d = got?.panels[p.id];
      return ["", `## ${words(p.title, locale)}`, "", ...(d && isError(d) ? [errorText(locale, d.error.code)] : items ? items.map((i) => `- ${i.score}: ${words(i.name, locale)}. ${reasonText(i.reasons[0], locale)}`) : rows.length ? [`| ${columns.map((x) => fieldLabel(x, locale)).join(" | ")} |`, `|${columns.map(() => "---").join("|")}|`, ...rows.map((r) => `| ${columns.map((x) => plain(typeof r[x] === "string" ? valueLabel(r[x] as string, locale) : r[x])).join(" | ")} |`)] : [c.no_data])];
    }), ""].join("\n");
  return <div className="nz-report">
    <div className="nz-bar no-print"><h1 className="nz-title">{t.title}</h1><p className="muted nz-hint">{t.intro}</p><span className="nz-gap" />
      <label className="nz-inline">{t.period}<select value={last} onChange={(e) => setLast(e.target.value)}>{["24h", "7d", "30d", "90d"].map((k) => <option key={k} value={k}>{c.ranges[k]}</option>)}</select></label>
      {id === "system" && <a className="btn small" href={`/api/report?locale=${locale}`}>{t.status}</a>}
      <button type="button" className="btn small" disabled={!got} onClick={() => download(`nazar-${id}-${last}.md`, markdown(), "text/markdown;charset=utf-8")}>{t.build}</button>
      <button type="button" className="btn small primary" disabled={!got} onClick={() => window.print()}>{t.print}</button></div>
    {error && <p className="error" role="alert">{errorText(locale, error)}</p>}
    {got && <article className="nz-paper"><h2>{name}</h2><p className="muted">{c.ranges[got.last]} · {t.made}: {when(got.at)} · {t.by}: {by}</p>
      <dl className="nz-figures">{stats.map((p) => <div key={p.id}><dt>{words(p.title, locale)}</dt><dd>{figure(p, got.panels[p.id], locale)}</dd></div>)}</dl>
      {rest.map((p) => { const { columns, rows } = table(p), d = got.panels[p.id], items = advice(d); return <section key={p.id}><h3>{words(p.title, locale)}</h3>
        {d && isError(d) ? <p className="muted">{errorText(locale, d.error.code)}</p> : items ? <ol>{items.map((i) => <li key={i.id}><b>{words(i.name, locale)}</b> ({i.score}): {reasonText(i.reasons[0], locale)}</li>)}</ol> : !rows.length ? <p className="muted">{c.no_data}</p>
          : <table className="nz-table"><thead><tr>{columns.map((x) => <th key={x} scope="col">{fieldLabel(x, locale)}</th>)}</tr></thead><tbody>{rows.map((r, i) => <tr key={i}>{columns.map((x) => <td key={x}><Value field={x} value={typeof r[x] === "string" ? valueLabel(r[x] as string, locale) : r[x]} locale={locale} /></td>)}</tr>)}</tbody></table>}</section>; })}
      <p className="muted small no-print">{t.note}</p></article>}
  </div>;
}
