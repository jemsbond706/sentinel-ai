"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { isSyslogCode } from "./syslog-copy";
import { inventoryRequest, requestOrigin } from "./session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const text = (value: FormDataEntryValue | null) => String(value ?? "").trim();

async function done(locale: Locale, response: Response | null, success: string) {
  const back = `/${locale}/syslog`;
  const tab = "tab=sources&";
  if (response?.ok) redirect(`${back}?${tab}result=${success}`);
  let code = "error";
  try {
    const detail = (await response?.json())?.detail;
    if (isSyslogCode(detail?.code)) code = detail.code;
  } catch { /* keep the generic error */ }
  redirect(`${back}?${tab}result=${code}`);
}

const channel = (form: FormData) => ["tcp", "tls"].includes(text(form.get("transport"))) ? text(form.get("transport")) : "any";

async function guard(locale: Locale) {
  if (!(await requestOrigin())) redirect(`/${locale}/syslog?tab=sources&result=error`);
}

export async function createSource(locale: Locale, form: FormData) {
  await guard(locale);
  const asset = text(form.get("asset_id"));
  await done(locale, await inventoryRequest("/syslog/sources", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: text(form.get("name")), network: text(form.get("network")), asset_id: UUID.test(asset) ? asset : null, transport: channel(form) }),
  }), "saved");
}

export async function setSourceEnabled(locale: Locale, id: string, enabled: boolean) {
  await guard(locale);
  if (!UUID.test(id)) redirect(`/${locale}/syslog?tab=sources&result=error`);
  await done(locale, await inventoryRequest(`/syslog/sources/${id}`, {
    method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enabled }),
  }), enabled ? "enabled" : "disabled");
}

export async function setSourceChannel(locale: Locale, id: string, form: FormData) {
  await guard(locale);
  if (!UUID.test(id)) redirect(`/${locale}/syslog?tab=sources&result=error`);
  await done(locale, await inventoryRequest(`/syslog/sources/${id}`, {
    method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ transport: channel(form) }),
  }), "saved");
}

export async function deleteSource(locale: Locale, id: string) {
  await guard(locale);
  if (!UUID.test(id)) redirect(`/${locale}/syslog?tab=sources&result=error`);
  await done(locale, await inventoryRequest(`/syslog/sources/${id}`, { method: "DELETE" }), "deleted");
}
