"use client";

import { useSyncExternalStore } from "react";
import { REFRESH_SECONDS, REFRESH_STORAGE_KEY, fill, parseRefreshSeconds, type RefreshSeconds } from "./monitoring/model";

// The chosen interval lives for the browser session only. If the storage is blocked, the choice still works
// from memory until the page is closed. Nothing but this one number is ever written to browser storage.
let memory: RefreshSeconds | null = null;
const listeners = new Set<() => void>();

function readSeconds(): RefreshSeconds {
  if (memory === null) {
    try {
      memory = parseRefreshSeconds(window.sessionStorage.getItem(REFRESH_STORAGE_KEY));
    } catch {
      memory = 0;
    }
  }
  return memory;
}

function writeSeconds(value: unknown) {
  memory = parseRefreshSeconds(value);
  try {
    window.sessionStorage.setItem(REFRESH_STORAGE_KEY, String(memory));
  } catch { /* storage unavailable: keep the choice in memory */ }
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/** 0 (manual) on the server and during hydration; afterwards the stored, validated choice. */
export function useRefreshSeconds(): [RefreshSeconds, (value: unknown) => void] {
  return [useSyncExternalStore(subscribe, readSeconds, () => 0 as RefreshSeconds), writeSeconds];
}

/** The page's single refresh control: one button and one interval selector. */
export function MonitoringRefresh({ label, pending, autoLabel, offLabel, everySeconds, everyMinutes, busy, seconds, onRefresh, onSeconds }: {
  label: string; pending: string; autoLabel: string; offLabel: string; everySeconds: string; everyMinutes: string;
  busy: boolean; seconds: RefreshSeconds; onRefresh: () => void; onSeconds: (value: unknown) => void;
}) {
  return (
    <div className="refresh-controls">
      <button className="button" type="button" disabled={busy} aria-busy={busy} onClick={onRefresh}>
        {busy ? pending : label}
      </button>
      <label className="select-inline">
        <span>{autoLabel}</span>
        <select value={seconds} onChange={(event) => onSeconds(event.target.value)}>
          {REFRESH_SECONDS.map((value) => (
            <option key={value} value={value}>
              {value === 0 ? offLabel : value >= 60 ? fill(everyMinutes, { n: value / 60 }) : fill(everySeconds, { n: value })}
            </option>
          ))}
        </select>
      </label>
    </div>
  );
}
