"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import type { Locale } from "../messages";
import { nz } from "../nz";
import { Icon } from "../shell/Icon";
import { boardCopy, fill, reasonText } from "./copy";
import { span, when } from "./format";
import { Popover } from "./toolbar";
import { words, type Attention as Data, type AttentionItem, type Priority } from "./types";

export function Why({ item, locale }: { item: Priority; locale: Locale }) {
  const t = boardCopy[locale].attention;
  return <div className="nz-why">
    <b>{t.evidence}</b>
    <ul>{item.reasons.map((r) => <li key={r.code}>{reasonText(r, locale)}</li>)}</ul>
    <p className="muted">{item.first && <>{when(item.first)} · </>}{fill(t.affected, { n: item.affected })}</p>
    {item.action && <p><b>{t.action}:</b> {boardCopy[locale].actions[item.action]}</p>}
    <b>{t.points}</b>
    <table><tbody>{Object.entries(item.points).filter(([, v]) => v > 0).map(([k, v]) => <tr key={k}><th scope="row">{boardCopy[locale].parts[k]}</th><td>{v}</td></tr>)}
      {item.floor ? <tr><th scope="row">{t.floor}</th><td>{item.floor}</td></tr> : null}</tbody></table>
    <p className="muted small">{t.rules}. {t.assumption}</p>
  </div>;
}

export function Attention({ locale, initial }: { locale: Locale; initial: Data | null }) {
  const c = boardCopy[locale], t = c.attention;
  const [data, setData] = useState(initial);
  const load = useCallback(() => nz<Data>("/dashboards/attention").then(setData, () => undefined), []);
  useEffect(() => {
    const timer = window.setInterval(() => { if (!document.hidden) void load(); }, 30_000);
    return () => window.clearInterval(timer);
  }, [load]);
  if (!data) return <section className="nz-attention" aria-label={t.title}><p className="nz-calm failed"><Icon name="alert" size={15} />{t.unavailable}</p></section>;
  const at = Date.parse(data.generated_at);
  const snooze = async (item: AttentionItem) => { await nz(`/dashboards/${item.id}/snooze`, { body: { hours: 4 } }).catch(() => undefined); void load(); };
  return (
    <section className="nz-attention" aria-label={t.title}>
      {data.items.length === 0 ? <p className="nz-calm"><Icon name="shield" size={15} />{t.calm}</p>
        : <ol>{data.items.map((item) => <li key={item.id} className={`lv-${item.level}`}>
          <span className="nz-score" title={c.level[item.level]}><b>{item.score}</b><small>{c.level[item.level]}</small></span>
          <Link href={`/${locale}/dashboards/${item.id}`}><strong>{words(item.name, locale)}</strong><span>{reasonText(item.reasons[0], locale)}</span></Link>
          {item.first && <time dateTime={item.first} title={when(item.first)}>{fill(t.since, { t: span(at - Date.parse(item.first), locale) })}</time>}
          <Popover title={`${t.why} ${words(item.name, locale)}`} label={t.why}>{(close) => <><Why item={item} locale={locale} />
            <button type="button" className="btn small" onClick={() => { close(); void snooze(item); }}>{t.snooze}</button></>}</Popover>
        </li>)}</ol>}
      {data.unavailable.length > 0 && <p className="nz-calm failed"><Icon name="alert" size={15} />{t.unavailable}: {data.unavailable.join(", ")}</p>}
    </section>
  );
}
