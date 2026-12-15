import { NextResponse } from "next/server";
import { inventoryRequest } from "../../session";

// Same-origin feed for the live attack map. Only two whole numbers are forwarded; the API enforces the session
// and the organization.
export async function GET(request: Request) {
  const input = new URL(request.url).searchParams;
  const hours = Math.min(720, Math.max(1, Number.parseInt(input.get("hours") ?? "24", 10) || 24));
  const since = Math.max(0, Number.parseInt(input.get("since") ?? "0", 10) || 0);
  const headers = { "Cache-Control": "no-store" };
  const response = await inventoryRequest(`/siem/geo?hours=${hours}&since=${since}`);
  if (!response) return NextResponse.json({ error: "unavailable" }, { status: 503, headers });
  if (!response.ok) return NextResponse.json({ error: "failed" }, { status: response.status === 401 ? 401 : 502, headers });
  return NextResponse.json(await response.json(), { headers });
}
