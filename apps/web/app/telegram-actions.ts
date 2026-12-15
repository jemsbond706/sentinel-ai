"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { modeCookie, parseMode } from "./preferences";
import { inventoryRequest, requestOrigin } from "./session";

export type CodeState = { code?: string; bot?: string | null; error?: "too_many_codes" | "error" };
const json = (body: unknown) => ({ headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
const page = (locale: Locale, result: string) => `/${locale}/account/telegram?result=${result}`;

/** The code comes back in the action result only: never in a URL, cookie or log. */
export async function createLinkCode(locale: Locale): Promise<CodeState> {
  if (!(await requestOrigin())) return { error: "error" };
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const response = await inventoryRequest("/telegram/link-code", { method: "POST", ...json({ locale, mode }) });
  if (response?.status === 429) return { error: "too_many_codes" };
  if (!response?.ok) return { error: "error" };
  const body: { code: string; bot: { username: string | null } } = await response.json();
  return { code: body.code, bot: body.bot.username };
}

export async function saveTelegram(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) redirect(page(locale, "error"));
  const response = await inventoryRequest("/telegram/link", { method: "PATCH", ...json({ notify: form.get("notify") === "on" }) });
  redirect(page(locale, response?.ok ? "saved" : response?.status === 404 ? "not_linked" : "error"));
}

export async function unlinkTelegram(locale: Locale) {
  if (!(await requestOrigin())) redirect(page(locale, "error"));
  const response = await inventoryRequest("/telegram/link", { method: "DELETE" });
  redirect(page(locale, response?.ok ? "unlinked" : "error"));
}
