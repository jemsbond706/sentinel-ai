import { NextResponse } from "next/server";
import { inventoryRequest } from "../../session";

// Same-origin proxy for the command palette. The browser never sees the httpOnly session token;
// the backend still enforces authentication, organization scope and role on every call.
export async function GET(request: Request) {
  const q = new URL(request.url).searchParams.get("q")?.trim().slice(0, 120) ?? "";
  const headers = { "Cache-Control": "no-store" };
  if (q.length < 2) return NextResponse.json([], { headers });
  const response = await inventoryRequest(`/assets?${new URLSearchParams({ q, limit: "8" })}`);
  if (!response?.ok) return NextResponse.json([], { status: response?.status === 401 ? 401 : 200, headers });
  const rows = (await response.json()) as { id: string; name: string; address: string }[];
  return NextResponse.json(rows.map(({ id, name, address }) => ({ id, name, address })), { headers });
}
