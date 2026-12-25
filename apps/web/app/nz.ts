"use client";

/** Error of the API bridge: `code` is stable, `detail` is the part that helps (a field name, a position). */
export class NzError extends Error {
  constructor(readonly status: number, readonly code: string, readonly detail: Record<string, unknown> = {}) { super(code); }
}

export async function nzRaw(path: string, options: { method?: string; body?: unknown; signal?: AbortSignal } = {}): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(`/api/nz${path}`, {
      method: options.method ?? (options.body === undefined ? "GET" : "POST"),
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: options.signal, cache: "no-store",
    });
  } catch (error) {
    if (options.signal?.aborted) throw error;
    throw new NzError(0, "offline");
  }
  if (response.ok) return response;
  const detail = (await response.json().catch(() => null))?.detail;
  throw new NzError(response.status, typeof detail?.code === "string" ? detail.code : response.status === 401 ? "signed_out" : response.status === 422 ? "invalid" : "error",
    detail && typeof detail === "object" ? detail : {});
}

export async function nz<T>(path: string, options: Parameters<typeof nzRaw>[1] = {}): Promise<T> {
  const response = await nzRaw(path, options);
  return (response.status === 204 ? null : await response.json()) as T;
}

export const isAbort = (error: unknown) => error instanceof DOMException && error.name === "AbortError";
