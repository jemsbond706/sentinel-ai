"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, useTransition } from "react";

const intervals = [0, 30, 60, 300] as const;

/** Manual refresh plus opt-in polling. Polling pauses while the tab is hidden and never overlaps a refresh. */
export function RefreshControls({ label, pending, autoLabel, offLabel, secondsLabel }: {
  label: string; pending: string; autoLabel: string; offLabel: string; secondsLabel: string;
}) {
  const router = useRouter();
  const [refreshing, startTransition] = useTransition();
  const [every, setEvery] = useState<number>(0);
  useEffect(() => {
    if (!every) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") startTransition(() => router.refresh());
    }, every * 1000);
    return () => window.clearInterval(timer);
  }, [every, router]);
  return (
    <div className="refresh-controls">
      <button className="btn" type="button" disabled={refreshing} onClick={() => startTransition(() => router.refresh())}>
        {refreshing ? pending : label}
      </button>
      <label className="select-inline">
        <span>{autoLabel}</span>
        <select value={every} onChange={(event) => setEvery(Number(event.target.value))}>
          {intervals.map((value) => (
            <option key={value} value={value}>
              {value === 0 ? offLabel : value >= 60 ? `${value / 60} ${secondsLabel === "s" ? "min" : "min"}` : `${value} ${secondsLabel}`}
            </option>
          ))}
        </select>
      </label>
    </div>
  );
}
