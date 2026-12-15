"use server";

import { redirect } from "next/navigation";
import { isIntelResult } from "./intel-copy";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

export async function askIntel(locale: Locale, form: FormData) {
  const ip = String(form.get("ip") ?? "").trim().slice(0, 45);
  const back = (result: string) => `/${locale}/integrations?ip=${encodeURIComponent(ip)}&result=${result}`;
  if (!(await requestOrigin()) || !/^[0-9a-fA-F.:]{3,45}$/.test(ip)) redirect(back("not_public"));
  const response = await inventoryRequest("/intel/lookup", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ip }),
  });
  let result = response?.ok ? "queued" : "error";
  if (!response?.ok) {
    try {
      const code = (await response?.json())?.detail?.code;
      if (isIntelResult(code)) result = code;
    } catch { /* keep generic */ }
  }
  redirect(back(result));
}
