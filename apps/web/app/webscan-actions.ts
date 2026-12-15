"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";
import { isWebscanResult } from "./webscan-copy";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function queueWebscan(locale: Locale, systemId: string) {
  if (!(await requestOrigin()) || !UUID.test(systemId)) redirect(`/${locale}/webscan?result=error`);
  const response = await inventoryRequest("/webscans", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ system_id: systemId }),
  });
  let result = response?.ok ? "queued" : "error";
  if (response && !response.ok) {
    try {
      const code = (await response.json())?.detail?.code;
      if (isWebscanResult(code)) result = code;
    } catch { /* generic error */ }
  }
  redirect(`/${locale}/webscan?result=${result}`);
}
