import { readBody } from "../../../body";

// Public entry for collector agents: they reach Nazar through the same HTTPS origin as people do, because the
// API itself listens only on the internal network. Exactly three endpoints are forwarded, with the agent's own
// Authorization header (a collector secret, never a session) and a small body limit. The API authenticates
// every call; this route adds nothing but transport.
const FORWARD: Record<string, "GET" | "POST"> = { enroll: "POST", tasks: "GET", results: "POST" };
// The API accepts the same: a results batch with SNMP values can be large; enrollment is a token and a host name.
const MAX_BODY: Record<string, number> = { enroll: 8 * 1024, results: 256 * 1024 };

async function forward(request: Request, action: string) {
  const method = FORWARD[action];
  const headers = { "Cache-Control": "no-store", "Content-Type": "application/json" };
  if (!method || request.method !== method) return new Response('{"detail":"Not found"}', { status: 404, headers });
  let body: Uint8Array<ArrayBuffer> | undefined;
  if (method === "POST") {
    const read = await readBody(request, MAX_BODY[action] ?? 0);
    if (!read) return new Response('{"detail":"Request payload too large"}', { status: 413, headers });
    body = read;
  }
  const authorization = request.headers.get("authorization") ?? "";
  const api = process.env.SENTINEL_API_URL ?? "http://127.0.0.1:8000";
  const response = await fetch(`${api}/collector-agent/${action}`, {
    method,
    headers: { "Content-Type": "application/json", ...(authorization.startsWith("Bearer nzc_") && { Authorization: authorization.slice(0, 120) }) },
    body,
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  }).catch(() => null);
  if (!response) return new Response('{"detail":"Collector service unavailable"}', { status: 503, headers });
  return new Response(await response.text(), { status: response.status, headers });
}

export async function GET(request: Request, { params }: { params: Promise<{ action: string }> }) {
  return forward(request, (await params).action);
}

export async function POST(request: Request, { params }: { params: Promise<{ action: string }> }) {
  return forward(request, (await params).action);
}
