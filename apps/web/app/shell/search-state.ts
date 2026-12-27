/**
 * State of the palette's server search, kept apart from React so its rules can be tested on their own.
 * Every answer carries the key of the question it belongs to (session, workspace, text). Anything that does not
 * match the question on screen does not exist: it is neither shown nor can it be opened.
 */
export type SearchFailure = "network" | "timeout" | "signed_out" | "forbidden" | "unavailable" | "invalid";
export type Answer<T> = { key: string; rows: T[]; failure: SearchFailure | null };
export type SearchView<T> = { status: "idle" | "searching" | "ready" | SearchFailure; rows: T[] };

export const MIN_QUERY = 2;
/** One question. The attempt is part of it, so "Retry" also drops the failed answer at once. */
export const searchKey = (scope: string, workspace: string | null, text: string, attempt = 0): string =>
  text.trim().length < MIN_QUERY ? "" : JSON.stringify([scope, workspace, text.trim(), attempt]);

export function viewOf<T>(answer: Answer<T> | null, key: string): SearchView<T> {
  if (!key) return { status: "idle", rows: [] };
  if (!answer || answer.key !== key) return { status: "searching", rows: [] };
  return answer.failure ? { status: answer.failure, rows: [] } : { status: "ready", rows: answer.rows };
}

/** What an HTTP status means to a person. Only 200 is an answer; an error is never "nothing found". */
export const failureOf = (status: number): SearchFailure | null =>
  status === 200 ? null : status === 401 ? "signed_out" : status === 403 ? "forbidden" : status === 504 ? "timeout" : status === 502 ? "invalid" : "unavailable";

/** The failure to report when several sources answered: the one the person can act on first. */
const ORDER: SearchFailure[] = ["signed_out", "network", "timeout", "unavailable", "invalid", "forbidden"];
export const worst = (views: SearchView<unknown>[]): SearchFailure | null => ORDER.find((kind) => views.some((view) => view.status === kind)) ?? null;

export type AssetHit = { id: string; name: string; address: string };
/** Checks an upstream answer: a broken list is an error, never a shorter or an empty one. */
export function assetHits(value: unknown): AssetHit[] | null {
  if (!Array.isArray(value)) return null;
  const rows: AssetHit[] = [];
  for (const row of value) {
    if (!row || typeof row !== "object") return null;
    const { id, name, address } = row as Record<string, unknown>;
    if (typeof id !== "string" || !/^[0-9a-f-]{36}$/i.test(id) || typeof name !== "string" || (address !== null && typeof address !== "string")) return null;
    rows.push({ id, name, address: address ?? "" });
  }
  return rows;
}
/** Status the browser gets for a status of the API. Codes only: the API's own text stays on the server. */
export const proxyStatus = (upstream: number): number =>
  upstream === 200 ? 200 : upstream === 401 || upstream === 403 ? upstream : upstream === 408 || upstream === 504 ? 504 : upstream === 429 || (upstream >= 500 && upstream !== 502) ? 503 : 502;
