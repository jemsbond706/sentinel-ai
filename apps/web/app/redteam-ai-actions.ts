"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { isResult, KINDS, type Result } from "./redteam-ai-copy";
import { inventoryRequest, requestOrigin } from "./session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const lang = (locale: Locale) => (locale === "ru" || locale === "en" ? locale : "uz");
const back = (locale: Locale, result: Result): never => redirect(`/${lang(locale)}/redteam-ai?result=${result}`);

async function codeOf(response: Response | null): Promise<Result> {
  if (response?.status === 429) return "daily_limit";
  if (response?.status === 403) return "forbidden";
  try {
    const code = (await response?.json())?.detail?.code;
    if (isResult(code)) return code;
  } catch { /* generic */ }
  return "error";
}

export async function generatePlan(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) back(locale, "error");
  const name = String(form.get("target_name") ?? "").trim().slice(0, 160);
  if (!name) back(locale, "empty");
  const kind = String(form.get("target_kind") ?? "host");
  if (!(KINDS as readonly string[]).includes(kind)) back(locale, "error");
  const body: Record<string, string> = { target_name: name, target_kind: kind };
  const scope = String(form.get("scope_ref") ?? "");
  if (UUID.test(scope)) body.scope_ref = scope;
  const response = await inventoryRequest("/redteam-ai", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  if (response?.ok) {
    const id = String((await response.json()).id ?? "");
    if (UUID.test(id)) redirect(`/${lang(locale)}/redteam-ai/${id}`);
  }
  back(locale, await codeOf(response));
}
