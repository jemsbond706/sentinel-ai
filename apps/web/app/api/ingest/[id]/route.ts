import { NextResponse } from "next/server";

/** Delivery address of webhook connectors for systems that reach only the web port. The API checks the token; nothing here is trusted. */
export async function POST(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const answer = (code: string, status: number) => NextResponse.json({ detail: { code } }, { status, headers: { "Cache-Control": "no-store" } });
  if (!/^[0-9a-f-]{36}$/.test(id)) return answer("not_found", 404);
  if (Number(request.headers.get("content-length") ?? 0) > 1_000_000) return answer("too_large", 413);
  const body = await request.arrayBuffer();
  if (body.byteLength > 1_000_000) return answer("too_large", 413);
  const response = await fetch(`${process.env.SENTINEL_API_URL ?? "http://127.0.0.1:8000"}/ingest/${id}`, {
    method: "POST", body, headers: { Authorization: request.headers.get("authorization") ?? "" }, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(30_000),
  }).catch(() => null);
  return response ? new NextResponse(response.body, { status: response.status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } }) : answer("offline", 503);
}
