"use server";

import { redirect } from "next/navigation";
import { isResult, kinds, type Result } from "./control-audit-copy";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_BYTES = 2 * 1024 * 1024;
const FORMATS = new Set(["iptables", "cisco", "fortigate", "ufw", "table"]);
const lang = (locale: Locale) => (locale === "ru" || locale === "en" ? locale : "uz");
const back = (locale: Locale, result: Result): never => redirect(`/${lang(locale)}/control-audit?result=${result}`);

async function codeOf(response: Response | null): Promise<Result> {
  if (response?.status === 413) return "too_large";
  if (response?.status === 429) return "daily_limit";
  try {
    const code = (await response?.json())?.detail?.code;
    if (isResult(code)) return code;
  } catch { /* generic */ }
  return "error";
}

/** The configuration goes to the API as raw text; nothing is written to disk on the way. */
export async function auditConfig(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) back(locale, "error");
  const kind = String(form.get("control_kind") ?? "firewall");
  if (!(kinds as readonly string[]).includes(kind)) back(locale, "bad_kind");
  const file = form.get("file");
  const pasted = String(form.get("config") ?? "");
  let body: BodyInit;
  let fallbackName = "config";
  if (file instanceof File && file.size > 0) {
    if (file.size > MAX_BYTES) back(locale, "too_large");
    body = file;
    fallbackName = file.name || "config";
  } else if (pasted.trim()) {
    if (new TextEncoder().encode(pasted).byteLength > MAX_BYTES) back(locale, "too_large");
    body = pasted;
  } else {
    back(locale, "empty");
    return;
  }
  const name = (String(form.get("name") ?? "").trim() || fallbackName).slice(0, 160);
  const fmt = String(form.get("format") ?? "");
  const query = new URLSearchParams({ name, control_kind: kind });
  if (FORMATS.has(fmt)) query.set("fmt", fmt);
  const assetId = String(form.get("asset_id") ?? "");
  if (UUID.test(assetId)) query.set("asset_id", assetId);
  const response = await inventoryRequest(`/control-audit/analyze?${query}`, {
    method: "POST", headers: { "Content-Type": "application/octet-stream" }, body,
  });
  if (response?.ok) {
    const id = String((await response.json()).id ?? "");
    if (UUID.test(id)) redirect(`/${lang(locale)}/control-audit/${id}`);
  }
  back(locale, await codeOf(response));
}
