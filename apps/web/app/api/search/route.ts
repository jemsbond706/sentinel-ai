import { NextResponse } from "next/server";
import { inventoryFetch, sessionScope } from "../../session";
import { assetHits, failureOf, MIN_QUERY, proxyStatus } from "../../shell/search-state";

// Same-origin proxy for the command palette. The browser never sees the httpOnly session token;
// the backend still enforces authentication, organization scope and role on every call.
// 200 is a real answer (possibly empty). Everything else is a status and a short code: 401 sign in, 403 not
// allowed, 409 another session, 502 the API answered something unusable, 503 unreachable, 504 too slow.
export async function GET(request: Request) {
  const q = new URL(request.url).searchParams.get("q")?.trim().slice(0, 120) ?? "";
  const session = await sessionScope();
  const scope = session ?? "anonymous";
  const headers = { "Cache-Control": "no-store", "X-Session-Scope": scope };
  const refuse = (status: number, error: string) => NextResponse.json({ error }, { status, headers });
  const expected = request.headers.get("X-Session-Scope");
  // A query typed into a previous account's screen must not reach the new account.
  if (expected !== null && expected !== scope) return refuse(409, "session_changed");
  if (!session) return refuse(401, "signed_out");
  if (q.length < MIN_QUERY) return NextResponse.json([], { headers });
  let response: Response | null;
  try {
    response = await inventoryFetch(`/assets?${new URLSearchParams({ q, limit: "8" })}`);
  } catch (error) {
    const slow = error instanceof Error && error.name === "TimeoutError";
    return slow ? refuse(504, "timeout") : refuse(503, "unavailable");
  }
  if (!response) return refuse(401, "signed_out");
  const status = proxyStatus(response.status);
  if (status !== 200) return refuse(status, failureOf(status) ?? "invalid");
  let rows;
  try { rows = assetHits(await response.json()); }
  catch (error) { return error instanceof Error && error.name === "TimeoutError" ? refuse(504, "timeout") : refuse(502, "invalid"); }
  return rows ? NextResponse.json(rows, { headers }) : refuse(502, "invalid");
}
