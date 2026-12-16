"use server";

import { redirect } from "next/navigation";
import { deviceFacts, mobileFacts, type Result } from "./assessment-copy";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const lang = (locale: Locale) => (locale === "ru" || locale === "en" ? locale : "uz");
const go = (locale: Locale, path: string, result: Result): never => redirect(`/${lang(locale)}/assessment${path}?result=${result}`);
const text = (form: FormData, name: string, max: number) => String(form.get(name) ?? "").trim().slice(0, max);
const day = (form: FormData, name: string) => { const v = text(form, name, 10); return DATE.test(v) ? v : null; };

/** Tri-state checklist: "yes" → true, "no" → false, anything else → not checked (left out). */
function facts(form: FormData, keys: readonly string[]) {
  const out: Record<string, boolean> = {};
  for (const key of keys) {
    const v = form.get(`fact:${key}`);
    if (v === "yes") out[key] = true;
    else if (v === "no") out[key] = false;
  }
  return out;
}

async function outcome(response: Response | null): Promise<Result> {
  if (response?.ok) return "saved";
  if (response?.status === 422) return "invalid";
  if (response?.status === 429) return "too_soon";
  try {
    if ((await response?.json())?.detail?.code === "name_taken") return "name_taken";
  } catch { /* generic */ }
  return "error";
}

export async function runAssessment(locale: Locale) {
  if (!(await requestOrigin())) go(locale, "", "error");
  const response = await inventoryRequest("/assessment/run", { method: "POST" });
  go(locale, "", response?.ok ? "ran" : await outcome(response));
}

export async function saveProfile(locale: Locale, assetId: string, form: FormData) {
  if (!(await requestOrigin()) || !UUID.test(assetId)) go(locale, "", "error");
  const ports = text(form, "open_ports", 400).split(/[\s,;]+/).filter(Boolean).map(Number);
  if (ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535) || ports.length > 64) go(locale, `/asset/${assetId}`, "invalid");
  const response = await inventoryRequest(`/assessment/profiles/${assetId}`, {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      device_class: text(form, "device_class", 20), os: text(form, "os", 80), os_version: text(form, "os_version", 80),
      firmware: text(form, "firmware", 80), last_update: day(form, "last_update"), open_ports: ports,
      facts: facts(form, deviceFacts), notes: text(form, "notes", 2000),
    }),
  });
  go(locale, `/asset/${assetId}`, await outcome(response));
}

function mobileBody(form: FormData) {
  return JSON.stringify({
    name: text(form, "name", 120), owner: text(form, "owner", 120), platform: text(form, "platform", 10),
    model: text(form, "model", 80), os_version: text(form, "os_version", 40), patch_level: day(form, "patch_level"),
    facts: facts(form, mobileFacts), notes: text(form, "notes", 2000),
  });
}

export async function addMobile(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) go(locale, "", "error");
  const response = await inventoryRequest("/assessment/mobile", { method: "POST", headers: { "Content-Type": "application/json" }, body: mobileBody(form) });
  if (response?.ok) {
    const id = String((await response.json()).id ?? "");
    if (UUID.test(id)) go(locale, `/mobile/${id}`, "added");
  }
  go(locale, "", await outcome(response));
}

export async function updateMobile(locale: Locale, id: string, form: FormData) {
  if (!(await requestOrigin()) || !UUID.test(id)) go(locale, "", "error");
  const response = await inventoryRequest(`/assessment/mobile/${id}`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: mobileBody(form) });
  go(locale, `/mobile/${id}`, await outcome(response));
}

export async function deleteMobile(locale: Locale, id: string) {
  if (!(await requestOrigin()) || !UUID.test(id)) go(locale, "", "error");
  const response = await inventoryRequest(`/assessment/mobile/${id}`, { method: "DELETE" });
  go(locale, "", response?.ok ? "deleted" : "error");
}
