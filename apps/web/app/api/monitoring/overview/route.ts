import { NextResponse } from "next/server";
import { loadSnapshot } from "../../../monitoring/load";
import { needsSignIn } from "../../../monitoring/model";
import { currentSession, sessionScope } from "../../../session";

// Same-origin, read-only feed for the Monitoring centre's refresh. It forwards nothing from the browser: the
// paths are fixed, and the API enforces the session, the organization and the role for every source.
export async function GET(request: Request) {
  const headers = { "Cache-Control": "no-store" };
  const expected = request.headers.get("X-Session-Scope");
  const scope = await sessionScope();
  if (expected !== null && expected !== scope) {
    return NextResponse.json({ scope }, { status: scope ? 409 : 401, headers });
  }
  const snapshot = await loadSnapshot();
  // A 401 from one source is not yet "the session ended": that is confirmed separately with the account
  // endpoint. Only then does the whole feed answer 401 (and the page goes to the sign-in flow). Otherwise the
  // snapshot is delivered with that one source marked as refused, and the page clears that source alone.
  if (needsSignIn(snapshot) && (await currentSession()) === null) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401, headers });
  }
  return NextResponse.json(snapshot, { headers });
}
