import { NextResponse } from "next/server";
import { inventoryRequest } from "../../../session";

const VIEWS = new Set(["system", "red", "coverage"]);

// Same-origin feeds for the live zone maps and the coverage panel. Only a fixed view name is forwarded; the API
// enforces the session and the organization.
export async function GET(_request: Request, { params }: { params: Promise<{ view: string }> }) {
  const { view } = await params;
  const headers = { "Cache-Control": "no-store" };
  if (!VIEWS.has(view)) return NextResponse.json({ error: "not_found" }, { status: 404, headers });
  const response = await inventoryRequest(`/live/${view}`);
  if (!response) return NextResponse.json({ error: "unavailable" }, { status: 503, headers });
  if (!response.ok) return NextResponse.json({ error: "failed" }, { status: response.status === 401 ? 401 : 502, headers });
  return NextResponse.json(await response.json(), { headers });
}
