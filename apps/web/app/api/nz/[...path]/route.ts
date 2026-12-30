import { NextResponse } from "next/server";
import { readBody } from "../../../body";
import { inventoryRequest, requestOrigin, sessionScope } from "../../../session";

// Same-origin bridge to the API for the interactive pages (dashboards, discover, connections, access). The
// browser never holds the session token, only the prefixes below are reachable, and every rule about who may
// do what is enforced by the API itself. Requests that change something must come from this very site.
const PREFIXES = new Set(["dashboards", "discover", "datasources", "iam", "approvals",
  "passport", "coverage", "twin", "detections", "purple", "investigations", "replay", "evidence", "lessons", "handovers", "calendar", "engine", "healing", "insight", "briefings",
  "datacenter", "alert-groups", "maintenance", "schedule", "forecasts", "assurance", "exercises", "mail", "purple-lab", "rule-center", "ioc-catalog", "command-center"]);
const NO_STORE = { "Cache-Control": "no-store" };
// Larger bodies where the API accepts them: integration samples, lab reports of up to 1 MiB (JSON-escaped), STIX bundles.
const BODY_LIMIT: Record<string, number> = { engine: 1_050_000, "purple-lab": 2_100_000, "ioc-catalog": 1_050_000 };

async function forward(request: Request, { params }: { params: Promise<{ path: string[] }> }) {
  const { path } = await params;
  if (!(PREFIXES.has(path[0]) || (path[0] === "auth" && path[1] === "mfa")) || path.some((part) => part === "." || part === "..")) {
    return NextResponse.json({ detail: { code: "not_found" } }, { status: 404, headers: NO_STORE });
  }
  // A question typed into a previous account's screen must not be answered as the new account.
  const expected = request.headers.get("X-Session-Scope");
  if (expected !== null && expected !== (await sessionScope() ?? "anonymous")) {
    return NextResponse.json({ detail: { code: "session_changed" } }, { status: 409, headers: NO_STORE });
  }
  const write = request.method !== "GET";
  if (write && !(await requestOrigin())) {
    return NextResponse.json({ detail: { code: "bad_origin" } }, { status: 403, headers: NO_STORE });
  }
  const body = write ? await readBody(request, BODY_LIMIT[path[0]] ?? 300_000) : undefined;
  if (body === null) return NextResponse.json({ detail: { code: "too_large" } }, { status: 413, headers: NO_STORE });
  const url = `/${path.map(encodeURIComponent).join("/").replaceAll("%3A", ":")}${new URL(request.url).search}`;
  const response = await inventoryRequest(url, {
    method: request.method, body: body?.byteLength ? body : undefined,
    ...(body?.byteLength ? { headers: { "Content-Type": "application/json" } } : {}),
  // A language model on an ordinary processor may think for two minutes.
  }, (path[0] === "insight" || path[2] === "look") && write ? 150_000 : 35_000);
  if (!response) return NextResponse.json({ detail: { code: "offline" } }, { status: 503, headers: NO_STORE });
  const headers = new Headers(NO_STORE);
  for (const name of ["content-type", "content-disposition", "x-truncated", "x-total-rows"]) {
    const value = response.headers.get(name);
    if (value) headers.set(name, value);
  }
  return new NextResponse(response.status === 204 ? null : response.body, { status: response.status, headers });
}

export { forward as DELETE, forward as GET, forward as POST, forward as PUT };
