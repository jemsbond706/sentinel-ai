"use server";

import { redirect } from "next/navigation";
import { isResult, type Result } from "./ai-redteam-copy";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const lang = (locale: Locale): Locale => (locale === "ru" || locale === "en" ? locale : "uz");
const back = (locale: Locale, result: Result): never =>
  redirect(`/${lang(locale)}/ai-redteam?result=${result}`);

async function codeOf(response: Response | null): Promise<Result> {
  if (response?.status === 429) return "rate_limited";
  if (response?.status === 403) return "forbidden";
  try {
    const code = (await response?.json())?.detail?.code;
    if (isResult(code)) return code;
  } catch {
    /* fall through to the generic message */
  }
  return "error";
}

export async function startAssessment(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) back(locale, "error");
  const asset = String(form.get("ai_asset_id") ?? "");
  if (!UUID.test(asset)) back(locale, "asset_not_found");
  const response = await inventoryRequest("/ai-redteam", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ai_asset_id: asset }),
  });
  if (response?.ok) {
    const id = String((await response.json()).id ?? "");
    if (UUID.test(id)) redirect(`/${lang(locale)}/ai-redteam/${id}?result=queued`);
  }
  back(locale, await codeOf(response));
}
