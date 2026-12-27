"use client";

import { useEffect, useState } from "react";
import type { Locale } from "../messages";
import { nz } from "../nz";
import { fill } from "./copy";
import { span, when } from "./format";

export type Pulse = { coverage: { key: string; n: number; of: number; percent: number | null }[]; newest: string | null; state: "fresh" | "stale" | "none"; origin: string | null };
const copy = {
  uz: { label: "Qamrov va ma’lumot yangiligi", monitored: "24 soatda kuzatilgan qurilmalar", dc_fresh: "Data center o‘lchovlari yangi", logging: "24 soatda log yuborgan qurilmalar", assessed: "Bir yilda baholangan qurilmalar", ai_approved: "Tasdiqlangan AI aktivlari", of: "{p}% ({n}/{of})", none_yet: "hali yo‘q", newest: "Eng yangi yozuv", ago: "{t} oldin", stale: "eskirgan", nothing: "ma’lumot kelmagan", synthetic: "Sintetik sinov" },
  ru: { label: "Охват и свежесть данных", monitored: "Устройства, проверенные за 24 часа", dc_fresh: "Свежие измерения ЦОД", logging: "Устройства с журналами за 24 часа", assessed: "Устройства, оценённые за год", ai_approved: "Одобренные активы ИИ", of: "{p}% ({n}/{of})", none_yet: "пока нет", newest: "Последняя запись", ago: "{t} назад", stale: "устарело", nothing: "данных не поступало", synthetic: "Синтетическая проверка" },
  en: { label: "Coverage and freshness", monitored: "Devices checked in 24 hours", dc_fresh: "Fresh data centre readings", logging: "Devices with logs in 24 hours", assessed: "Devices assessed within a year", ai_approved: "Approved AI assets", of: "{p}% ({n}/{of})", none_yet: "none yet", newest: "Newest record", ago: "{t} ago", stale: "out of date", nothing: "nothing has arrived", synthetic: "Synthetic test" },
} as const;

/** One line above the panels: for how much of the organization they speak, and how old their newest record is. */
export function PulseLine({ workspace, locale, now }: { workspace: string; locale: Locale; now: number | null }) {
  const t = copy[locale];
  const [got, setGot] = useState<{ of: string; at: number; data: Pulse } | null>(null);
  useEffect(() => {
    if (now === null) return; // together with the first figures, not once before and once after them
    const stop = new AbortController();
    nz<Pulse>(`/dashboards/pulse?workspace=${workspace}`, { signal: stop.signal }).then((data) => setGot({ of: workspace, at: Date.now(), data }), () => undefined);
    return () => stop.abort();
  }, [workspace, now]);
  const d = got?.of === workspace ? got.data : null;
  return <p className="nz-pulse" role="status" aria-label={t.label}>{d && <>
    {d.origin === "synthetic" && <span className="nz-demo">{t.synthetic}</span>}
    {d.coverage.map((c) => <span key={c.key} className={c.percent === null ? "" : c.percent >= 80 ? "is-good" : c.percent >= 50 ? "is-warn" : "is-bad"}>{t[c.key as "monitored"]}: <b>{c.percent === null ? t.none_yet : fill(t.of, { p: c.percent, n: c.n, of: c.of })}</b></span>)}
    {d.coverage.length > 0 && <span className={d.state === "fresh" ? "is-good" : d.state === "stale" ? "is-warn" : ""}>{t.newest}: <b>{d.newest ? <time dateTime={d.newest} title={when(d.newest, true)}>{fill(t.ago, { t: span(got!.at - new Date(d.newest).getTime(), locale) })}</time> : t.nothing}{d.state === "stale" && `, ${t.stale}`}</b></span>}</>}</p>;
}
