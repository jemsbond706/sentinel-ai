"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { isScopeCode } from "./scope-copy";
import { inventoryRequest, requestOrigin } from "./session";

const lines = (value: FormDataEntryValue | null) =>
  String(value ?? "").split(/[\n,]+/).map((line) => line.trim()).filter(Boolean).slice(0, 50);
const iso = (value: FormDataEntryValue | null) => {
  const text = String(value ?? "");
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(text) ? `${text}:00Z` : text;
};
const optional = (value: FormDataEntryValue | null) => (String(value ?? "").trim() || null);

async function outcome(locale: Locale, response: Response | null) {
  if (response?.ok) redirect(`/${locale}/scope?result=saved`);
  let code = "error";
  try {
    const detail = (await response?.json())?.detail;
    if (isScopeCode(detail?.code)) code = detail.code;
  } catch { /* keep the generic error */ }
  redirect(`/${locale}/scope?result=${code}`);
}

export async function createAuthorization(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) redirect(`/${locale}/scope?result=error`);
  const response = await inventoryRequest("/scope/authorizations", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      title: form.get("title"), target_owner: form.get("target_owner"), legal_basis: form.get("legal_basis"),
      valid_from: iso(form.get("valid_from")), valid_to: iso(form.get("valid_to")), max_rps: Number(form.get("max_rps")),
      window_start: optional(form.get("window_start")), window_end: optional(form.get("window_end")),
      include: lines(form.get("include")), exclude: lines(form.get("exclude")),
      evidence_sha256: optional(form.get("evidence_sha256")), notes: String(form.get("notes") ?? ""),
      attestation: form.get("attestation") === "on",
    }),
  });
  await outcome(locale, response);
}

export async function approveAuthorization(locale: Locale, id: string, form: FormData) {
  if (!(await requestOrigin())) redirect(`/${locale}/scope?result=error`);
  const response = await inventoryRequest(`/scope/authorizations/${encodeURIComponent(id)}/approve`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ attestation: form.get("attestation") === "on" }),
  });
  await outcome(locale, response);
}

export async function revokeAuthorization(locale: Locale, id: string, form: FormData) {
  if (!(await requestOrigin())) redirect(`/${locale}/scope?result=error`);
  const response = await inventoryRequest(`/scope/authorizations/${encodeURIComponent(id)}/revoke`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ reason: String(form.get("reason") ?? "") }),
  });
  await outcome(locale, response);
}

export async function deleteAuthorization(locale: Locale, id: string) {
  if (!(await requestOrigin())) redirect(`/${locale}/scope?result=error`);
  await outcome(locale, await inventoryRequest(`/scope/authorizations/${encodeURIComponent(id)}`, { method: "DELETE" }));
}
