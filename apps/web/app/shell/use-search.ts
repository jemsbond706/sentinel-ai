"use client";

import { useCallback, useEffect, useState } from "react";
import { assetHits, failureOf, searchKey, viewOf, type Answer, type AssetHit, type SearchFailure } from "./search-state";

export type DataHit = { dataset: string; total: number };
const WAIT = 220, LIMIT = 12_000;

/** Reads the data-set counts; a data set that failed makes the whole answer a failure, not a smaller answer. */
function dataHits(value: unknown): DataHit[] | SearchFailure {
  const groups = (value as { groups?: unknown } | null)?.groups;
  if (!Array.isArray(groups)) return "invalid";
  if (groups.some((group) => group?.error || typeof group?.total !== "number")) return "unavailable";
  return groups.filter((group) => group.total > 0).map(({ dataset, total }) => ({ dataset, total }));
}

/**
 * The palette's two searches: devices, and counts per data set. A new question aborts the previous request, and
 * an answer is used only for the question it was asked for (see search-state.ts).
 */
export function useSearch(scope: string, workspace: string | null, query: string, onSessionChanged: () => void) {
  const [attempt, setAttempt] = useState(0);
  const [assets, setAssets] = useState<Answer<AssetHit> | null>(null);
  const [data, setData] = useState<Answer<DataHit> | null>(null);
  const key = searchKey(scope, workspace, query, attempt), text = query.trim();

  useEffect(() => {
    if (!key) return;
    const stop = new AbortController();
    async function ask<T>(url: string, read: (body: unknown) => T[] | SearchFailure, set: (answer: Answer<T>) => void) {
      const late = AbortSignal.timeout(LIMIT);
      let result: T[] | SearchFailure;
      try {
        const response = await fetch(url, { headers: { "X-Session-Scope": scope }, signal: AbortSignal.any([stop.signal, late]), cache: "no-store" });
        if (stop.signal.aborted) return;
        const received = response.headers.get("X-Session-Scope");
        if (response.status === 409 || (received !== null && received !== scope)) { onSessionChanged(); return; }
        const failure = failureOf(response.status);
        result = failure ?? read(await response.json().catch(() => null));
      } catch { result = late.aborted ? "timeout" : "network"; }
      if (stop.signal.aborted) return;
      set(typeof result === "string" ? { key, rows: [], failure: result } : { key, rows: result, failure: null });
    }
    const timer = window.setTimeout(() => {
      const q = encodeURIComponent(text);
      // The AI workspace has no devices of its own.
      if (workspace === "ai") setAssets({ key, rows: [], failure: null });
      else void ask(`/api/search?q=${q}`, (body) => assetHits(body) ?? "invalid", setAssets);
      void ask(`/api/nz/discover/universal?q=${q}${workspace ? `&workspace=${workspace}` : ""}`, dataHits, setData);
    }, WAIT);
    return () => { stop.abort(); window.clearTimeout(timer); };
  }, [key, scope, workspace, text, onSessionChanged]);

  return { assets: viewOf(assets, key), data: viewOf(data, key), retry: useCallback(() => setAttempt((n) => n + 1), []) };
}
