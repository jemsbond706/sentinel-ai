"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { isCollectorCode, type CollectorCode } from "./collectors-copy";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const json = (body: unknown) => ({ headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
/** The enrollment token lives only in this action's answer to the form that asked for it: never in a URL or cookie. */
export type TokenState = { code?: CollectorCode; name?: string; token?: string; expires?: string };

async function codeOf(response: Response | null): Promise<CollectorCode> {
  if (response?.ok) return "saved";
  if (response?.status === 422) {
    try {
      const code = (await response.json())?.detail?.code;
      return isCollectorCode(code) ? code : "invalid";
    } catch { return "invalid"; }
  }
  try {
    const code = (await response?.json())?.detail?.code;
    if (isCollectorCode(code)) return code;
  } catch { /* generic error */ }
  return "error";
}

export async function createCollector(locale: Locale, _state: TokenState, form: FormData): Promise<TokenState> {
  if (!(await requestOrigin())) return { code: "error" };
  const interval = Number(form.get("interval_seconds"));
  const response = await inventoryRequest("/collectors", {
    method: "POST",
    ...json({ name: String(form.get("name") ?? "").trim(), interval_seconds: Number.isInteger(interval) ? interval : 60 }),
  });
  if (!response?.ok) return { code: await codeOf(response) };
  const body = await response.json();
  revalidatePath(`/${locale}/collectors`);
  return { code: "saved", name: body.name, token: body.enrollment_token, expires: body.enrollment_expires_at };
}

export async function reissueToken(locale: Locale, id: string, name: string): Promise<TokenState> {
  if (!(await requestOrigin()) || !UUID.test(id)) return { code: "error" };
  const response = await inventoryRequest(`/collectors/${id}/token`, { method: "POST" });
  if (!response?.ok) return { code: await codeOf(response) };
  const body = await response.json();
  revalidatePath(`/${locale}/collectors`);
  return { code: "saved", name, token: body.enrollment_token, expires: body.enrollment_expires_at };
}

export async function saveTargets(locale: Locale, id: string, form: FormData) {
  if (!(await requestOrigin()) || !UUID.test(id)) redirect(`/${locale}/collectors?result=error`);
  const ids = form.getAll("asset_id").map(String).filter((v) => UUID.test(v)).slice(0, 50);
  const response = await inventoryRequest(`/collectors/${id}/targets`, { method: "PUT", ...json({ asset_ids: ids }) });
  redirect(`/${locale}/collectors?result=${await codeOf(response)}`);
}

export async function revokeCollector(locale: Locale, id: string) {
  if (!(await requestOrigin()) || !UUID.test(id)) redirect(`/${locale}/collectors?result=error`);
  const response = await inventoryRequest(`/collectors/${id}/revoke`, { method: "POST" });
  redirect(`/${locale}/collectors?result=${await codeOf(response)}`);
}
