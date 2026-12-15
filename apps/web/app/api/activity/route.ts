import { NextResponse } from "next/server";
import { logCategories, logLevels } from "../../logs-copy";
import { inventoryRequest } from "../../session";

// Same-origin proxy for the live log view. Only known filter values are forwarded; the API still
// enforces the session, the organization and its own validation.
export async function GET(request: Request) {
  const input = new URL(request.url).searchParams;
  const query = new URLSearchParams({ limit: "300" });
  for (const level of input.getAll("level")) if ((logLevels as readonly string[]).includes(level)) query.append("level", level);
  const category = input.get("category") ?? "";
  if ((logCategories as readonly string[]).includes(category)) query.set("category", category);
  const q = (input.get("q") ?? "").trim().slice(0, 120);
  if (q) query.set("q", q);
  const headers = { "Cache-Control": "no-store" };
  const response = await inventoryRequest(`/activity?${query}`);
  if (!response) return NextResponse.json({ error: "unavailable" }, { status: 503, headers });
  if (!response.ok) return NextResponse.json({ error: "failed" }, { status: response.status === 401 ? 401 : 502, headers });
  return NextResponse.json(await response.json(), { headers });
}
