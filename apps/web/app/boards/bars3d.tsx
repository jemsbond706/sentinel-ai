"use client";

import { useMemo } from "react";
import type { Locale } from "../messages";
import { bars } from "../viz/scenes";
import { Space } from "../viz/space";
import { valueLabel } from "./copy";
import { short } from "./format";
import type { Pick } from "./options";
import { words, type ChartData, type Panel } from "./types";

const SERIES = ["--s1", "--s2", "--s3", "--s4", "--s5"];
const STATUS = new Set(["critical", "high", "medium", "low", "information"]);
/** Two groups as the sides of a plate and the figure as the height. The number stands on every bar: depth alone misleads. */
export default function Bars3d({ panel, data, locale, onPick }: { panel: Panel; data: ChartData; locale: Locale; onPick?: (pick: Pick) => void }) {
  const got = useMemo(() => {
    const [fa, fb] = panel.by ?? [], name = (v: string | null | undefined, field?: string) => v === null || v === undefined ? "—" : /severity|status|state|action|kind|family/.test(field ?? "") ? valueLabel(v, locale) : v;
    const raw = new Map<string, string>(), rows = data.rows.map((r) => { const k = Array.isArray(r.k) ? r.k : [r.k ?? null, null], a = name(k[0], fa), b = name(k[1], fb); if (k[0]) raw.set(a, k[0]); return { a, b, v: r.v ?? 0, status: k[1] ?? "" }; });
    // Twelve names a side are the most that can still be told apart; the table has the rest.
    const most = (key: "a" | "b") => { const sum = new Map<string, number>(); rows.forEach((r) => sum.set(r[key], (sum.get(r[key]) ?? 0) + r.v)); return new Set([...sum].sort((x, y) => y[1] - x[1]).slice(0, 12).map(([k]) => k)); };
    const as = most("a"), bs = most("b"), kept = rows.filter((r) => as.has(r.a) && bs.has(r.b)), order = [...bs], status = new Map(kept.map((r) => [r.b, r.status]));
    const scene = bars(kept, (b) => STATUS.has(status.get(b) ?? "") ? `--sev-${status.get(b)}` : SERIES[order.indexOf(b) % SERIES.length], short);
    return { ...scene, raw, field: fa };
  }, [panel, data, locale]);
  const choose = (id: string) => { const value = got.raw.get(id.startsWith("a:") ? id.slice(2) : id.split("\n")[0]); if (value && got.field) onPick?.({ field: got.field, value }); };
  return <Space bodies={got.bodies} floors={got.floors} locale={locale} label={words(panel.title, locale)} onChoose={onPick && choose} />;
}
