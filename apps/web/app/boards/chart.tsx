"use client";

import { useEffect, useRef, useState } from "react";
import type { Locale } from "../messages";
import type { EChartsType } from "./echarts";
import { chartOption, inks, type Pick } from "./options";
import type { ChartData, Panel, Time } from "./types";

/** One ECharts canvas. It keeps its instance while data changes, so a refresh never blanks the panel. */
export function Chart({ panel, data, locale, label, onPick, onRange, onReady }: {
  panel: Panel; data: ChartData; locale: Locale; label: string; onPick?: (pick: Pick) => void; onRange?: (time: Time) => void; onReady?: (png: () => string) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  const chart = useRef<EChartsType | null>(null);
  const [size, setSize] = useState<{ w: number; h: number } | null>(null);
  const [theme, setTheme] = useState(0);
  const calls = useRef({ onPick, onRange, onReady });
  useEffect(() => { calls.current = { onPick, onRange, onReady }; });

  useEffect(() => {
    const element = host.current!;
    const box = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (width > 20 && height > 20) setSize({ w: Math.round(width), h: Math.round(height) });
    });
    box.observe(element);
    const root = new MutationObserver(() => setTheme((n) => n + 1));
    root.observe(document.documentElement, { attributeFilter: ["data-theme"] });
    return () => { box.disconnect(); root.disconnect(); chart.current?.dispose(); chart.current = null; };
  }, []);

  useEffect(() => {
    if (!size) return;
    let gone = false;
    void import("./echarts").then(({ connect, init }) => {
      const element = host.current;
      if (gone || !element) return;
      let c = chart.current;
      if (!c) {
        c = chart.current = init(element, undefined, { width: size.w, height: size.h });
        c.group = "board";
        connect("board"); // one crosshair across every time chart of the dashboard
        const mine = c;
        calls.current.onReady?.(() => mine.getDataURL({ pixelRatio: 2, backgroundColor: inks(element).surface }));
      } else c.resize({ width: size.w, height: size.h });
      const ink = inks(element);
      const { option, picks } = chartOption(panel, data, ink, locale, size);
      c.setOption(option, { notMerge: true });
      c.off("click"); c.off("datazoom");
      if (picks) c.on("click", (event) => { const pick = picks[event.seriesIndex ?? 0]?.[event.dataIndex]; if (pick) calls.current.onPick?.(pick); });
      if (["line", "area", "stacked", "bars"].includes(panel.viz) && calls.current.onRange) {
        c.dispatchAction({ type: "takeGlobalCursor", key: "dataZoomSelect", dataZoomSelectActive: true });
        c.on("datazoom", (event) => {
          const range = (event as { batch?: { startValue?: number; endValue?: number }[] }).batch?.[0];
          if (!range?.startValue || !range.endValue || range.endValue - range.startValue < 1000) return;
          calls.current.onRange?.({ start: new Date(range.startValue).toISOString(), end: new Date(range.endValue).toISOString() });
        });
      }
    });
    return () => { gone = true; };
  }, [panel, data, locale, size, theme]);

  return <div ref={host} className="nz-chart" role="img" aria-label={label} />;
}
