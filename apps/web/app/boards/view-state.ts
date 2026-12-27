"use client";

import { useSyncExternalStore } from "react";
import type { Filter, Time } from "./types";

/**
 * Time range, refresh interval and filters shared by every dashboard and Discover. It lives outside React, next
 * to the persistent shell, and is kept per person and per workspace: Blue Team opens with Blue Team's own window
 * and filters, never with those of another workspace. The address
 * bar carries the same state, so a link opens the same picture for a colleague (with the colleague's own rights).
 */
export type ViewState = { time: Time; refresh: number; filters: Filter[] };
const initial: ViewState = { time: { last: "24h" }, refresh: 60, filters: [] };

let state: ViewState = initial;
let past: Filter[][] = [], future: Filter[][] = [];
const listeners = new Set<() => void>();
let key = "";

const emit = () => {
  try { window.localStorage.setItem(key, JSON.stringify(state)); } catch { /* private mode: only the link keeps it */ }
  const url = new URL(window.location.href);
  const time = state.time.last ?? (state.time.start && state.time.end ? `${state.time.start}~${state.time.end}` : "24h");
  if (time === "24h") url.searchParams.delete("t"); else url.searchParams.set("t", time);
  if (state.filters.length) url.searchParams.set("f", JSON.stringify(state.filters)); else url.searchParams.delete("f");
  if (url.href !== window.location.href) window.history.replaceState(window.history.state, "", url);
  listeners.forEach((listener) => listener());
};

const isFilter = (value: unknown): value is Filter =>
  Boolean(value && typeof value === "object" && typeof (value as Filter).field === "string" && typeof (value as Filter).op === "string");

/** Reads the link first, then what this person last used in this workspace. Called by every page that uses the view. */
export function readView(mine: string) {
  const query = new URLSearchParams(window.location.search);
  const entered = key !== mine;
  let next = state;
  if (entered) {
    key = mine; past = []; future = []; next = initial;
    try {
      const saved = JSON.parse(window.localStorage.getItem(key) ?? "null");
      if (saved?.time && Array.isArray(saved.filters)) next = { ...initial, ...saved, filters: saved.filters.filter(isFilter) };
    } catch { /* unreadable: start from the default */ }
  }
  const t = query.get("t");
  if (t) {
    const [start, end] = t.split("~");
    next = { ...next, time: end ? { start, end } : { last: t } };
  }
  const f = query.get("f");
  if (f) {
    try {
      const parsed = JSON.parse(f);
      if (Array.isArray(parsed)) next = { ...next, filters: parsed.filter(isFilter).slice(0, 30) };
    } catch { /* a broken link still opens, without its filters */ }
  }
  if (next !== state || entered) { state = next; emit(); }
}

export const view = {
  get: () => state,
  setTime(time: Time) { state = { ...state, time }; emit(); },
  setRefresh(refresh: number) { state = { ...state, refresh }; emit(); },
  setFilters(filters: Filter[]) { past = [...past.slice(-20), state.filters]; future = []; state = { ...state, filters }; emit(); },
  /** Clicking the same mark twice removes the filter again. */
  toggle(field: string, value: string) {
    const at = state.filters.findIndex((f) => f.field === field && f.op === "is" && f.value === value && !f.negate);
    view.setFilters(at >= 0 ? state.filters.filter((_, i) => i !== at)
      : [...state.filters.filter((f) => !(f.field === field && f.op === "is" && !f.negate && !f.pinned)), { field, op: "is", value, enabled: true }]);
  },
  undo() { const last = past.pop(); if (last) { future.push(state.filters); state = { ...state, filters: last }; emit(); } },
  redo() { const next = future.pop(); if (next) { past.push(state.filters); state = { ...state, filters: next }; emit(); } },
  canUndo: () => past.length > 0,
  canRedo: () => future.length > 0,
};

const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
export const useView = () => useSyncExternalStore(subscribe, view.get, () => initial);
