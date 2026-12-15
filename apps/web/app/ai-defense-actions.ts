"use server";

import { redirect } from "next/navigation";
import { isAiCode, type AiAsset, type InspectResult } from "./ai-defense-copy";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const text = (value: FormDataEntryValue | null) => String(value ?? "").trim();
const json = (method: string, body?: unknown): RequestInit => ({
  method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
});

async function codeOf(response: Response | null) {
  if (response?.status === 429) return "too_many";
  try {
    const code = (await response?.json())?.detail?.code;
    if (isAiCode(code)) return code;
  } catch { /* generic error */ }
  return "error";
}

/** Same-origin check first; then the API decides (it re-checks role and organization on every call). */
async function act(target: string, path: string, init: RequestInit, success = "saved") {
  if (!(await requestOrigin())) redirect(`${target}?result=error`);
  const response = await inventoryRequest(path, init);
  if (response?.ok) redirect(`${target}${target.includes("?") ? "&" : "?"}result=${success}`);
  redirect(`${target}${target.includes("?") ? "&" : "?"}result=${await codeOf(response)}`);
}

export async function savePolicy(locale: Locale, form: FormData) {
  await act(`/${locale}/ai-shield`, "/ai-defense/policy", json("PUT", { mode: text(form.get("mode")), min_severity: text(form.get("min_severity")) }));
}

export async function setDemo(locale: Locale, enabled: boolean) {
  await act(`/${locale}/ai-defense`, "/ai-defense/demo", json("PUT", { enabled }));
}

export async function changeEventStatus(locale: Locale, id: string, form: FormData) {
  if (!UUID.test(id)) redirect(`/${locale}/ai-defense/events?result=error`);
  await act(`/${locale}/ai-defense/events`, `/ai-defense/events/${id}/status`,
    json("POST", { status: text(form.get("status")), note: text(form.get("note")) }));
}

export async function openIncident(locale: Locale, id: string) {
  if (!UUID.test(id)) redirect(`/${locale}/ai-defense/events?result=error`);
  if (!(await requestOrigin())) redirect(`/${locale}/ai-defense/events?result=error`);
  const response = await inventoryRequest(`/ai-defense/events/${id}/incident`, json("POST"));
  if (response?.ok) redirect(`/${locale}/incidents/${(await response.json()).incident_id}?result=saved`);
  redirect(`/${locale}/ai-defense/events?result=${await codeOf(response)}`);
}

export async function createAsset(locale: Locale, form: FormData) {
  await act(`/${locale}/ai-defense/assets`, "/ai-defense/assets", json("POST", {
    name: text(form.get("name")), kind: text(form.get("kind")), provider: text(form.get("provider")), owner: text(form.get("owner")),
    endpoint: text(form.get("endpoint")), data_access: text(form.get("data_access")) || "none",
    approved: form.get("approved") === "on", notes: text(form.get("notes")),
  }));
}

export async function setAssetApproval(locale: Locale, asset: AiAsset, approved: boolean) {
  if (!UUID.test(asset.id)) redirect(`/${locale}/ai-defense/assets?result=error`);
  const { name, kind, provider, owner, endpoint, data_access, notes } = asset;
  await act(`/${locale}/ai-defense/assets`, `/ai-defense/assets/${asset.id}`,
    json("PUT", { name, kind, provider, owner, endpoint, data_access, notes, approved }));
}

export async function deleteAsset(locale: Locale, id: string) {
  if (!UUID.test(id)) redirect(`/${locale}/ai-defense/assets?result=error`);
  await act(`/${locale}/ai-defense/assets`, `/ai-defense/assets/${id}`, { method: "DELETE" });
}

export type InspectState = { result?: InspectResult; error?: "limited" | "error"; text?: string; direction?: string };

/** The AI Firewall test console. On success the text is not echoed back; it stays only in the browser form. */
export async function inspectText(_: InspectState, form: FormData): Promise<InspectState> {
  const body = { text: String(form.get("text") ?? "").slice(0, 6000), direction: text(form.get("direction")) === "response" ? "response" : "prompt" };
  if (!body.text.trim()) return { error: "error" };
  if (!(await requestOrigin())) return { error: "error" };
  const response = await inventoryRequest("/ai-defense/inspect", json("POST", body));
  if (response?.status === 429) return { error: "limited", text: body.text, direction: body.direction };
  if (!response?.ok) return { error: "error", text: body.text, direction: body.direction };
  return { result: await response.json(), direction: body.direction };
}
