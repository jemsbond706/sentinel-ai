"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";
import { isAgentResult } from "./siem-copy";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function outcome(response: Response | null, ok: string) {
  if (response?.ok) return ok;
  try {
    const code = (await response?.json())?.detail?.code;
    if (isAgentResult(code)) return code;
  } catch { /* generic */ }
  return "error";
}

export async function decideProposal(locale: Locale, id: string, decision: "approve" | "reject", form: FormData) {
  if (!(await requestOrigin()) || !UUID.test(id)) redirect(`/${locale}/agents?result=error`);
  const note = String(form.get("note") ?? "").slice(0, 500);
  const response = await inventoryRequest(`/agent/proposals/${id}/decision`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ decision, note }),
  });
  redirect(`/${locale}/agents?result=${await outcome(response, decision === "approve" ? "approved" : "rejected")}`);
}

export async function markApplied(locale: Locale, id: string) {
  if (!(await requestOrigin()) || !UUID.test(id)) redirect(`/${locale}/agents?result=error`);
  const response = await inventoryRequest(`/agent/proposals/${id}/applied`, { method: "POST" });
  redirect(`/${locale}/agents?result=${await outcome(response, "applied")}`);
}
