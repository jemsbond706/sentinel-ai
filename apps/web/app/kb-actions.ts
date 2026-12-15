"use server";

import { redirect } from "next/navigation";
import { isKbResult } from "./kb-copy";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

const SLUG = /^[a-z0-9_]{2,40}$/;

export async function importStandard(locale: Locale, slug: string) {
  const back = (result: string) => `/${locale}/kb?result=${result}#standards`;
  if (!(await requestOrigin()) || !SLUG.test(slug)) redirect(back("error"));
  const response = await inventoryRequest(`/kb/standards/${slug}/import`, { method: "POST" });
  let result = response?.ok ? "imported" : "error";
  if (!response?.ok) {
    try {
      const code = (await response?.json())?.detail?.code;
      if (isKbResult(code)) result = code;
    } catch { /* keep generic */ }
  }
  redirect(back(result));
}
