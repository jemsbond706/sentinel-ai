"use server";

import { revalidatePath } from "next/cache";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

const lang = (locale: Locale) => (locale === "ru" || locale === "en" ? locale : "uz");

/** Toggle one module. The hidden `enabled` field carries the desired new state. */
export async function setFeature(locale: Locale, key: string, form: FormData) {
  if (!(await requestOrigin())) return;
  const enabled = form.get("enabled") === "1";
  await inventoryRequest(`/features/${encodeURIComponent(key)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
  // The shell navigation is rendered in the layout, so revalidate the whole tree.
  revalidatePath("/", "layout");
  revalidatePath(`/${lang(locale)}/features`);
}
