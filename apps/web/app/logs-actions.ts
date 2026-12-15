"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

export async function clearActivityLog(locale: Locale, form: FormData) {
  if (!(await requestOrigin()) || form.get("confirm") !== "on") redirect(`/${locale}/logs?result=error`);
  const response = await inventoryRequest("/activity", { method: "DELETE" });
  redirect(`/${locale}/logs?result=${response?.ok ? "cleared" : "error"}`);
}
