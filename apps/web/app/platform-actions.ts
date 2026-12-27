"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { isPlatformCode, type PlatformCode } from "./platform-copy";
import { inventoryRequest, requestOrigin } from "./session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const text = (value: FormDataEntryValue | null) => String(value ?? "").trim();
const json = (body: unknown) => ({ headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

async function codeOf(response: Response | null): Promise<PlatformCode> {
  if (response?.ok) return "saved";
  if (response?.status === 422) return "invalid";
  try {
    const detail = (await response?.json())?.detail;
    if (isPlatformCode(detail?.code)) return detail.code;
  } catch { /* generic error */ }
  return "error";
}

async function back(locale: Locale, tab: string, response: Response | null): Promise<never> {
  redirect(`/${locale}/platform?tab=${tab}&result=${await codeOf(response)}`);
}

async function guard(locale: Locale, tab: string) {
  if (!(await requestOrigin())) redirect(`/${locale}/platform?tab=${tab}&result=error`);
}

export async function createOrg(locale: Locale, form: FormData) {
  await guard(locale, "orgs");
  await back(locale, "orgs", await inventoryRequest("/platform/organizations", {
    method: "POST", ...json({ slug: text(form.get("slug")).toLowerCase(), display_name: text(form.get("display_name")) }),
  }));
}

export async function renameOrg(locale: Locale, id: string, form: FormData) {
  await guard(locale, "orgs");
  if (!UUID.test(id)) redirect(`/${locale}/platform?tab=orgs&result=error`);
  await back(locale, "orgs", await inventoryRequest(`/platform/organizations/${id}`, {
    method: "PATCH", ...json({ display_name: text(form.get("display_name")) }),
  }));
}

export type OtpState = { code?: PlatformCode; username?: string; password?: string; enrollment?: string };

/** Creates an account and returns its one-time password to the client form once. It never travels in a URL or cookie. */
export async function createAccount(locale: Locale, _state: OtpState, form: FormData): Promise<OtpState> {
  if (!(await requestOrigin())) return { code: "error" };
  const org = text(form.get("org_id"));
  const response = await inventoryRequest("/platform/accounts", {
    method: "POST",
    ...json({
      username: text(form.get("username")).toLowerCase(),
      org_id: UUID.test(org) ? org : null,
      role: form.get("role") === "admin" ? "admin" : "viewer",
      mode: ["easy", "professional", "expert"].includes(text(form.get("mode"))) ? text(form.get("mode")) : "professional",
    }),
  });
  if (!response?.ok) return { code: await codeOf(response) };
  const body = await response.json();
  revalidatePath(`/${locale}/platform`);
  return { code: "saved", username: body.username, password: body.one_time_password, enrollment: body.enrollment_code ?? undefined };
}

export async function resetPassword(locale: Locale, id: string): Promise<OtpState> {
  if (!(await requestOrigin()) || !UUID.test(id)) return { code: "error" };
  const response = await inventoryRequest(`/platform/accounts/${id}/reset-password`, { method: "POST" });
  if (!response?.ok) return { code: await codeOf(response) };
  const body = await response.json();
  revalidatePath(`/${locale}/platform`);
  return { code: "saved", username: body.username, password: body.one_time_password };
}

export async function issueEnrollmentCode(locale: Locale, id: string): Promise<OtpState> {
  if (!(await requestOrigin()) || !UUID.test(id)) return { code: "error" };
  const response = await inventoryRequest(`/platform/accounts/${id}/enrollment-code`, { method: "POST" });
  if (!response?.ok) return { code: await codeOf(response) };
  const body = await response.json();
  return { code: "saved", username: body.username, enrollment: body.enrollment_code };
}

export async function updateAccount(locale: Locale, id: string, hadOrg: boolean, form: FormData) {
  await guard(locale, "accounts");
  if (!UUID.test(id)) redirect(`/${locale}/platform?tab=accounts&result=error`);
  const org = text(form.get("org_id"));
  const mode = text(form.get("mode"));
  const body: Record<string, unknown> = {};
  if (["easy", "professional", "expert"].includes(mode)) body.mode = mode;
  if (UUID.test(org)) {
    body.org_id = org;
    body.role = form.get("role") === "admin" ? "admin" : "viewer";
  } else if (hadOrg) body.detach = true;
  await back(locale, "accounts", await inventoryRequest(`/platform/accounts/${id}`, { method: "PATCH", ...json(body) }));
}

export async function setDisabled(locale: Locale, id: string, disabled: boolean) {
  await guard(locale, "accounts");
  if (!UUID.test(id)) redirect(`/${locale}/platform?tab=accounts&result=error`);
  await back(locale, "accounts", await inventoryRequest(`/platform/accounts/${id}`, { method: "PATCH", ...json({ disabled }) }));
}

function systemBody(form: FormData) {
  return {
    name: text(form.get("name")), kind: text(form.get("kind")), location: text(form.get("location")),
    environment: text(form.get("environment")) || "production", description: text(form.get("description")),
  };
}

export async function createPlatformSystem(locale: Locale, form: FormData) {
  await guard(locale, "systems");
  const org = text(form.get("org_id"));
  if (!UUID.test(org)) redirect(`/${locale}/platform?tab=systems&result=org_not_found`);
  await back(locale, "systems", await inventoryRequest("/platform/systems", { method: "POST", ...json({ org_id: org, ...systemBody(form) }) }));
}

export async function deletePlatformSystem(locale: Locale, orgId: string, id: string) {
  await guard(locale, "systems");
  if (!UUID.test(orgId) || !UUID.test(id)) redirect(`/${locale}/platform?tab=systems&result=error`);
  await back(locale, "systems", await inventoryRequest(`/platform/organizations/${orgId}/systems/${id}`, { method: "DELETE" }));
}

export async function createOrgSystem(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) redirect(`/${locale}/systems?result=error`);
  redirect(`/${locale}/systems?result=${await codeOf(await inventoryRequest("/systems", { method: "POST", ...json(systemBody(form)) }))}`);
}

export async function deleteOrgSystem(locale: Locale, id: string) {
  if (!(await requestOrigin()) || !UUID.test(id)) redirect(`/${locale}/systems?result=error`);
  redirect(`/${locale}/systems?result=${await codeOf(await inventoryRequest(`/systems/${id}`, { method: "DELETE" }))}`);
}
