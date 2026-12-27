"use server";

import { revalidatePath } from "next/cache";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

const lang = (locale: Locale) => (locale === "ru" || locale === "en" ? locale : "uz");

/** Ask the API to recompute the brief and, when a local model is connected, rewrite it with AI. */
export async function refreshBrief(locale: Locale) {
  if (!(await requestOrigin())) return;
  await inventoryRequest(`/dashboard/brief?locale=${lang(locale)}`, { method: "POST" });
  // The home page re-reads GET /dashboard/brief and shows the stored result.
  revalidatePath(`/${lang(locale)}`);
}
