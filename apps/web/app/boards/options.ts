import type { EChartsCoreOption } from "echarts/core";
import type { Locale } from "../messages";
import { boardCopy, valueLabel } from "./copy";
import { axisTime, full, short, when, withUnit } from "./format";
import type { ChartData, Panel } from "./types";

/** Colours read from the page's theme, so every theme and the print view stay consistent. */
export type Inks = { text: string; dim: string; line: string; surface: string; series: string[]; other: string; ramp: string[]; font: string; k: number; status: Record<string, string> };
/** Wall displays use a larger root font (boards.css); canvas text has to follow it. */
export const rootScale = () => parseFloat(getComputedStyle(document.documentElement).fontSize) / 16 || 1;
export function inks(element: Element): Inks {
  const css = getComputedStyle(element);
  const v = (name: string) => css.getPropertyValue(name).trim();
  return {
    text: v("--text"), dim: v("--text-2"), line: v("--border"), surface: v("--surface"), font: css.fontFamily, k: rootScale(),
    series: [1, 2, 3, 4, 5].map((n) => v(`--s${n}`)), other: v("--s-other"), ramp: [v("--ramp-0"), v("--ramp-1"), v("--ramp-2")],
    status: {
      critical: v("--sev-critical"), high: v("--sev-high"), medium: v("--sev-medium"), low: v("--sev-low"), information: v("--sev-information"),
      offline: v("--c-critical"), online: v("--c-healthy"), unknown: v("--c-muted"), problem: v("--c-critical"), recovered: v("--c-healthy"),
      open: v("--c-high"), in_progress: v("--c-medium"), investigating: v("--c-medium"), acknowledged: v("--c-medium"), contained: v("--c-info"),
      ok: v("--c-healthy"), error: v("--c-critical"), up: v("--c-healthy"), down: v("--c-critical"), approved: v("--c-healthy"), unapproved: v("--c-medium"), active: v("--c-high"), quiet: v("--c-muted"), resolved: v("--c-healthy"), fixed: v("--c-healthy"), closed: v("--c-muted"), accepted: v("--c-muted"), false_positive: v("--c-muted"),
    },
  };
}
const ORDER = ["critical", "high", "medium", "low", "information"];

/** Colour follows the thing, not its rank: a status keeps its reserved colour, other names their first-seen slot. */
export function colours(names: string[], ink: Inks, field?: string): Map<string, string> {
  const status = field === "severity" || field === "status" || field === "event.state" || field === "ai.outcome";
  const out = new Map<string, string>();
  // Measures that always appear together keep one colour everywhere.
  const fixed: Record<string, string> = { in: ink.series[0], out: ink.series[1], CPU: ink.series[3], RAM: ink.series[1], GPU: ink.series[0], VRAM: ink.series[2], P50: ink.series[1], P95: ink.series[3] };
  let slot = 0;
  for (const name of [...names].sort()) {
    out.set(name, name === "…" ? ink.other : field === "series" && fixed[name] ? fixed[name] : field === "ai.outcome" && name === "ok" ? ink.series[3] : status && ink.status[name] ? ink.status[name] : ink.series[slot] ?? ink.other);
    if (name !== "…" && !(status && ink.status[name])) slot++;
  }
  return out;
}

export type Pick = { field: string; value: string };

export function chartOption(panel: Panel, data: ChartData, ink: Inks, locale: Locale, size: { w: number; h: number }): { option: EChartsCoreOption; picks: (Pick | null)[][] | null } {
  const t = boardCopy[locale];
  const unit = panel.unit ? (panel.unit === "%" ? "%" : ` ${panel.unit}`) : "";
  const field = panel.by?.[0] ?? (panel.type === "metrics" || panel.metric?.op === "latency" ? "series" : undefined);
  const label = (name: string | null) => (name === null ? t.empty_value : name === "…" ? t.other : valueLabel(name, locale));
  const text = { color: ink.dim, fontFamily: ink.font, fontSize: 11 * ink.k };
  const tooltip = { backgroundColor: ink.surface, borderColor: ink.line, borderWidth: 1, padding: [6, 10], textStyle: { color: ink.text, fontFamily: ink.font, fontSize: 12 * ink.k }, confine: true, extraCssText: "box-shadow:0 6px 20px rgba(0,0,0,.35)" };
  const base = { animation: false, textStyle: text, tooltip, aria: { enabled: true } };

  if (["line", "area", "stacked", "bars"].includes(panel.viz)) {
    const step = (data.bucket ?? 3600) * 1000;
    const stacked = panel.viz === "stacked" || panel.viz === "bars";
    const names = field ? [...new Set(data.rows.map((r) => (r.k as string | null) ?? ""))] : [""];
    names.sort((a, b) => (ORDER.includes(a) && ORDER.includes(b) ? ORDER.indexOf(b) - ORDER.indexOf(a) : a === "…" ? -1 : b === "…" ? 1 : a.localeCompare(b)));
    // The API answers only for slots that have records. Counting: a silent slot is zero. Measuring: it is unknown.
    const counting = panel.type === "query" && ["count", "sum", "rate", "unique"].includes(panel.metric?.op ?? "count");
    const first = data.rows.length ? Date.parse(data.rows[0].t as string) : Date.parse(data.from);
    const start = first - Math.ceil((first - Date.parse(data.from)) / step) * step;
    const slots: number[] = [];
    for (let at = start; at < Date.parse(data.to); at += step) slots.push(at);
    const cells = new Map(data.rows.map((r) => [`${(r.k as string | null) ?? ""}|${Date.parse(r.t as string)}`, r.v]));
    const paint = colours(names, ink, field);
    const bar = panel.viz === "bars";
    const limits = [[panel.warn, ink.status.acknowledged], [panel.critical, ink.status.critical]] as const;
    return {
      picks: null,
      option: {
        ...base,
        grid: { left: 4, right: 10, top: 8, bottom: names.length > 1 ? 24 * ink.k : 2, containLabel: true },
        legend: names.length > 1 ? { bottom: 0, left: "center", type: "scroll", itemWidth: 10, itemHeight: 8, itemGap: 12, icon: "roundRect", textStyle: text, pageTextStyle: text, pageIconColor: ink.dim, pageIconInactiveColor: ink.line, formatter: (n: string) => label(n || null) } : undefined,
        tooltip: { ...tooltip, trigger: "axis", axisPointer: { type: bar ? "shadow" : "line", lineStyle: { color: ink.dim }, shadowStyle: { color: ink.line, opacity: .35 } },
          formatter: (items: { seriesName: string; value: [number, number | null]; marker: string }[]) => {
            const rows = items.filter((i) => i.value[1] !== null).reverse();
            return `<div style="opacity:.75">${when(items[0].value[0])}</div>` + (rows.length ? rows.map((i) => `${i.marker} ${field ? escape(label(i.seriesName || null)) + ": " : ""}<b>${panel.unit === "bps" ? withUnit(i.value[1], "bps") : full(i.value[1]) + unit}</b>`).join("<br>") : t.no_data);
          } },
        toolbox: { show: true, itemSize: 0, top: -30, feature: { dataZoom: { yAxisIndex: "none" } } },
        xAxis: { type: "time", min: start, max: Math.max(Date.parse(data.to), slots.at(-1) ?? 0), axisLabel: { ...text, hideOverlap: true, formatter: (v: number) => axisTime(v, step / 1000) }, axisLine: { lineStyle: { color: ink.line } }, axisTick: { show: false }, splitLine: { show: false }, splitNumber: Math.max(2, Math.floor(size.w / (90 * ink.k))) },
        yAxis: { type: "value", interval: panel.unit === "%" && panel.type === "metrics" ? 25 : undefined, min: panel.unit === "%" && panel.type === "metrics" ? 0 : panel.unit === "%" ? (v: { min: number }) => Math.max(0, Math.floor(v.min / 10) * 10) : undefined, max: panel.unit === "%" ? 100 : undefined, splitNumber: size.h < 150 ? 2 : 4, axisLabel: { ...text, formatter: (v: number) => (panel.unit === "bps" ? withUnit(v, "bps") : short(v) + (panel.unit === "%" ? "%" : "")) }, splitLine: { lineStyle: { color: ink.line, opacity: .6 } } },
        series: names.map((name, i) => ({
          name, type: bar ? "bar" : "line", stack: stacked ? "all" : undefined, color: paint.get(name), showSymbol: !bar && slots.length <= 60, symbol: "circle", symbolSize: 4.5,
          lineStyle: { width: 2 }, smooth: panel.viz === "area" || panel.viz === "line" ? .25 : false, areaStyle: panel.viz === "area" ? { opacity: .2 } : panel.viz === "stacked" ? { opacity: .55 } : undefined, connectNulls: false,
          barMaxWidth: 22, barCategoryGap: "18%", itemStyle: bar ? { borderColor: ink.surface, borderWidth: names.length > 1 ? .5 : 0 } : undefined, emphasis: { focus: "series" },
          // The slot still being filled would draw a cliff at the end of a line; bars show it as the low bar it is.
          data: slots.map((at) => [at, !bar && panel.type === "query" && at + step > Date.parse(data.to) ? null : cells.get(`${name}|${at}`) ?? (counting ? 0 : null)]),
          markLine: i === 0 && limits.some(([v]) => typeof v === "number") ? { silent: true, symbol: "none", label: { ...text, position: "insideEndTop" }, data: limits.filter(([v]) => typeof v === "number").map(([v, color]) => ({ yAxis: v, lineStyle: { color, type: "dashed" } })) } : undefined,
        })),
      },
    };
  }

  const rows = data.rows.map((r) => ({ k: (r.k as (string | null)[]) ?? [], v: r.v }));
  if (panel.viz === "hbar") {
    const sorted = [...rows].reverse();
    const longest = Math.max(...sorted.map((r) => label(r.k[0]).length), 1);
    const status = field === "severity" || field === "status";
    return {
      picks: [sorted.map((r) => (r.k[0] === null || panel.type === "metrics" ? null : { field: field!, value: r.k[0] }))],
      option: {
        ...base,
        grid: { left: 4, right: 46 * ink.k, top: 2, bottom: 2, containLabel: true },
        tooltip: { ...tooltip, trigger: "item", formatter: (i: { name: string; value: number }) => `${escape(i.name)}: <b>${full(i.value)}${unit}</b>` },
        xAxis: { type: "value", show: false, max: panel.unit === "%" ? 100 : undefined },
        yAxis: { type: "category", data: sorted.map((r) => label(r.k[0])), axisLine: { show: false }, axisTick: { show: false }, axisLabel: { ...text, color: ink.text, width: Math.min(size.w * .42, (longest * 7 + 6) * ink.k), overflow: "truncate", interval: 0 } },
        series: [{ type: "bar", barMaxWidth: 14 * ink.k, itemStyle: { borderRadius: [0, 3, 3, 0] }, showBackground: true, backgroundStyle: { color: ink.line, opacity: .3, borderRadius: 3 },
          label: { show: true, position: "right", ...text, color: ink.text, formatter: (i: { value: number }) => short(i.value) + unit },
          data: sorted.map((r) => ({ value: r.v, itemStyle: { color: status && r.k[0] ? ink.status[r.k[0]] ?? ink.series[0] : ink.series[0] } })) }],
      },
    };
  }
  if (panel.viz === "donut") {
    const names = rows.map((r) => r.k[0] ?? "");
    const paint = colours(names, ink, field);
    const wide = size.w > size.h * 1.35;
    return {
      picks: [rows.map((r) => (r.k[0] === null ? null : { field: field!, value: r.k[0] }))],
      option: {
        ...base,
        tooltip: { ...tooltip, trigger: "item", formatter: (i: { name: string; value: number; percent: number }) => `${escape(label(i.name || null))}: <b>${full(i.value)}</b> (${i.percent}%)` },
        legend: { ...(wide ? { orient: "vertical", left: "54%", top: "middle" } : { bottom: 0, left: "center" }), type: rows.length > 6 ? "scroll" : "plain", itemGap: 8, itemWidth: 10, itemHeight: 8, icon: "roundRect", textStyle: { ...text, color: ink.text },
          formatter: (n: string) => `${label(n || null)}  ${short(rows.find((r) => (r.k[0] ?? "") === n)?.v)}` },
        series: [{ type: "pie", radius: wide ? ["58%", "82%"] : ["46%", "66%"], center: wide ? ["27%", "50%"] : ["50%", "36%"], padAngle: 1.5, itemStyle: { borderRadius: 2 }, emphasis: { scaleSize: 3 },
          label: { show: true, position: "center", formatter: short(data.total), color: ink.text, fontSize: 18 * ink.k, fontWeight: 650, fontFamily: ink.font },
          data: rows.map((r) => ({ name: r.k[0] ?? "", value: r.v, itemStyle: { color: paint.get(r.k[0] ?? "") } })) }],
      },
    };
  }
  if (panel.viz === "treemap") {
    return {
      picks: [rows.map((r) => (r.k[0] === null ? null : { field: field!, value: r.k[0] }))],
      option: {
        ...base,
        tooltip: { ...tooltip, formatter: (i: { name: string; value: number }) => `${escape(i.name)}: <b>${full(i.value)}</b>` },
        visualMap: { show: false, min: 0, max: Math.max(...rows.map((r) => r.v ?? 0), 1), inRange: { color: ink.ramp } },
        series: [{ type: "treemap", roam: false, nodeClick: false, breadcrumb: { show: false }, left: 0, right: 0, top: 0, bottom: 0, itemStyle: { borderColor: ink.surface, borderWidth: 2, gapWidth: 2 },
          label: { color: ink.text, fontSize: 12 * ink.k, fontFamily: ink.font, formatter: (i: { name: string; value: number }) => `${i.name}\n${short(i.value)}` },
          data: rows.map((r) => ({ name: label(r.k[0]), value: r.v })) }],
      },
    };
  }
  if (panel.viz === "heatmap") {
    const xs = [...new Set(rows.map((r) => r.k[0]))], ys = [...new Set(rows.map((r) => r.k[1]))]
      .sort((a, b) => (ORDER.includes(a ?? "") && ORDER.includes(b ?? "") ? ORDER.indexOf(b!) - ORDER.indexOf(a!) : 0));
    return {
      picks: [rows.map((r) => (r.k[0] === null ? null : { field: field!, value: r.k[0] }))],
      option: {
        ...base,
        grid: { left: 4, right: 8, top: 4, bottom: 4, containLabel: true },
        tooltip: { ...tooltip, formatter: (i: { value: [number, number, number] }) => `${escape(label(xs[i.value[0]]))} · ${escape(label(ys[i.value[1]]))}: <b>${full(i.value[2])}</b>` },
        xAxis: { type: "category", data: xs.map(label), axisLabel: { ...text, interval: 0, width: Math.max(48, size.w / (xs.length + 1.5)), overflow: "truncate" }, axisLine: { show: false }, axisTick: { show: false } },
        yAxis: { type: "category", data: ys.map(label), axisLabel: text, axisLine: { show: false }, axisTick: { show: false } },
        visualMap: { show: false, min: 0, max: Math.max(...rows.map((r) => r.v ?? 0), 1), inRange: { color: ink.ramp } },
        series: [{ type: "heatmap", itemStyle: { borderColor: ink.surface, borderWidth: 2, borderRadius: 2 }, label: { show: true, color: ink.text, fontFamily: ink.font, fontSize: 11 * ink.k, formatter: (i: { value: [number, number, number] }) => short(i.value[2]) },
          data: rows.map((r) => [xs.indexOf(r.k[0]), ys.indexOf(r.k[1]), r.v]) }],
      },
    };
  }
  if (panel.viz === "sankey") {
    // The two sides may share a name (an address that is both source and target), so nodes are prefixed.
    const left = [...new Set(rows.map((r) => r.k[0]))], right = [...new Set(rows.map((r) => r.k[1]))];
    const paint = colours(left.map((n) => n ?? ""), ink);
    const node = (side: string, n: string | null, color: string) => ({ name: side + (n ?? ""), itemStyle: { color, borderWidth: 0 } });
    return {
      picks: null,
      option: {
        ...base,
        tooltip: { ...tooltip, formatter: (i: { dataType: string; data: { source?: string; target?: string; value: number; name?: string }; value: number }) => i.dataType === "edge"
          ? `${escape(label(i.data.source!.slice(2) || null))} → ${escape(label(i.data.target!.slice(2) || null))}: <b>${full(i.data.value)}</b>` : `${escape(label(i.data.name!.slice(2) || null))}: <b>${full(i.value)}</b>` },
        series: [{ type: "sankey", left: 4, right: 92 * ink.k, top: 6, bottom: 6, nodeWidth: 10, nodeGap: 7, draggable: false, emphasis: { focus: "adjacency" }, lineStyle: { color: "source", opacity: .3, curveness: .5 },
          label: { ...text, color: ink.text, formatter: (i: { name: string }) => label(i.name.slice(2) || null) },
          data: [...left.map((n) => node("a:", n, paint.get(n ?? "") ?? ink.other)), ...right.map((n) => node("b:", n, ink.dim))],
          links: rows.map((r) => ({ source: "a:" + (r.k[0] ?? ""), target: "b:" + (r.k[1] ?? ""), value: r.v })) }],
      },
    };
  }
  // gauge
  const value = data.total ?? 0;
  const max = panel.unit === "%" ? 100 : Math.max(value, panel.critical ?? 0, 1) * 1.2;
  return {
    picks: null,
    option: { ...base, series: [{ type: "gauge", min: 0, max, startAngle: 200, endAngle: -20, radius: "95%", center: ["50%", "62%"], pointer: { show: false }, axisTick: { show: false }, splitLine: { show: false }, axisLabel: { show: false },
      progress: { show: true, width: 12, itemStyle: { color: ink.status[{ critical: "critical", medium: "acknowledged", none: "online" }[tone(panel, data.total) ?? "none"]] } }, axisLine: { lineStyle: { width: 12, color: [[1, ink.line]] } },
      detail: { valueAnimation: false, formatter: () => (data.total === null ? "—" : short(data.total) + unit), color: ink.text, fontSize: 24 * ink.k, fontWeight: 650, fontFamily: ink.font, offsetCenter: [0, "-8%"] }, data: [{ value }] }] },
  };
}

/** Whether a figure crossed its limit. `good: "up"` means small values are the bad ones. */
export function tone(panel: Panel, value: number | null | undefined): "critical" | "medium" | null {
  if (value === null || value === undefined) return null;
  const beyond = (limit?: number | null) => typeof limit === "number" && (panel.good === "up" ? value < limit : value >= limit);
  return beyond(panel.critical) ? "critical" : beyond(panel.warn) ? "medium" : null;
}
/** Names come from logs written by outsiders; ECharts tooltips are HTML. */
export const escape = (value: string) => value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
