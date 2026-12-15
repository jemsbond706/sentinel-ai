import { inventoryRequest } from "../session";

export async function GET(request: Request) {
  const since = new URL(request.url).searchParams.get("since") ?? "0";
  const safe = /^\d{1,18}$/.test(since) ? since : "0";
  const response = await inventoryRequest(`/geo/traffic?minutes=60&since=${safe}&limit=200`);
  if (!response) return Response.json({ error: "unavailable" }, { status: 503 });
  return new Response(await response.text(), {
    status: response.status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}
