import { inventoryRequest, requestOrigin } from "../session";

export async function POST(request: Request) {
  if (!(await requestOrigin())) return Response.json({ error: "origin" }, { status: 403 });
  let body: { question?: unknown; locale?: unknown };
  try { body = await request.json(); } catch { return Response.json({ error: "invalid" }, { status: 422 }); }
  const question = typeof body.question === "string" ? body.question.slice(0, 1000) : "";
  const locale = body.locale === "en" ? "en" : "uz";
  const response = await inventoryRequest("/ai/ask", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ question, locale }),
  });
  if (!response) return Response.json({ error: "unavailable" }, { status: 503 });
  return new Response(await response.text(), {
    status: response.status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}
