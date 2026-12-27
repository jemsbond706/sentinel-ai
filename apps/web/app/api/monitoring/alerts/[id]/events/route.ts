import { NextResponse } from "next/server";
import { loadAudit } from "../../../../../monitoring/load";
import { isUuid } from "../../../../../monitoring/model";
import { currentSession, sessionScope } from "../../../../../session";

const STATUS = { ok: 200, loading: 200, missing: 404, unauthorized: 401, forbidden: 403, error: 502, offline: 503 } as const;

// Same-origin audit trail of one monitoring alert. Only a strict UUID is forwarded; an alert of another
// organization is answered by the API exactly like one that does not exist (404).
export async function GET(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const headers = { "Cache-Control": "no-store" };
  if (!isUuid(id)) return NextResponse.json({ events: [] }, { status: 404, headers });
  // `scope` lets the page notice that the session changed since it was loaded and drop what it still shows.
  const scope = await sessionScope();
  const expected = request.headers.get("X-Session-Scope");
  if (expected !== null && expected !== scope) {
    return NextResponse.json({ scope, events: [], sessionEnded: !scope }, { status: scope ? 409 : 401, headers });
  }
  const audit = await loadAudit(id);
  const sessionEnded = audit.state === "unauthorized" && (await currentSession()) === null;
  return NextResponse.json({ scope, events: audit.events, sessionEnded }, { status: STATUS[audit.state], headers });
}
