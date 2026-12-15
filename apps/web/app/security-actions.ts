"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

async function call(path: string, method: string, body?: unknown) {
  return inventoryRequest(path, {
    method,
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function done(locale: Locale, target: string, response: Response | null, extra = "") {
  let query = response?.ok ? "result=saved" : response?.status === 429 ? "result=limited" : "result=error";
  if (!response?.ok) {
    try {
      const detail = (await response?.json())?.detail;
      if (detail?.code) query += `&code=${encodeURIComponent(detail.code)}`;
    } catch { /* not JSON */ }
    if (response?.status === 409 && !query.includes("code=")) query += "&code=duplicate";
  }
  redirect(`/${locale}${target}${target.includes("?") ? "&" : "?"}${query}${extra}`);
}

async function guard(locale: Locale, target: string) {
  if (!(await requestOrigin())) redirect(`/${locale}${target}${target.includes("?") ? "&" : "?"}result=error`);
}

const text = (form: FormData, key: string) => {
  const value = form.get(key);
  return typeof value === "string" ? value.trim() : "";
};

export async function updateIncident(locale: Locale, id: string, form: FormData) {
  const target = `/soc?incident=${encodeURIComponent(id)}`;
  await guard(locale, target);
  const body: Record<string, string> = {};
  if (text(form, "status")) body.status = text(form, "status");
  if (text(form, "note")) body.note = text(form, "note").slice(0, 2000);
  await done(locale, target, await call(`/incidents/${encodeURIComponent(id)}`, "PATCH", body), "#incident");
}

export async function explainIncident(locale: Locale, id: string) {
  const target = `/soc?incident=${encodeURIComponent(id)}`;
  await guard(locale, target);
  await done(locale, target, await call(`/incidents/${encodeURIComponent(id)}/explain`, "POST", { locale }), "#incident");
}

export async function saveRule(locale: Locale, key: string, form: FormData) {
  await guard(locale, "/soc");
  await done(locale, "/soc", await call(`/detection-rules/${encodeURIComponent(key)}`, "PUT", {
    enabled: form.get("enabled") === "on",
    threshold: Number(text(form, "threshold")),
    window_seconds: Number(text(form, "window")),
  }), "#rules");
}

export async function addIoc(locale: Locale, form: FormData) {
  await guard(locale, "/soc");
  await done(locale, "/soc", await call("/iocs", "POST", { value: text(form, "value"), note: text(form, "note") || null }), "#iocs");
}

export async function removeIoc(locale: Locale, id: string) {
  await guard(locale, "/soc");
  await done(locale, "/soc", await call(`/iocs/${encodeURIComponent(id)}`, "DELETE"), "#iocs");
}

export async function scanSurface(locale: Locale) {
  await guard(locale, "/attack-surface");
  await done(locale, "/attack-surface", await call("/exposure/scan", "POST"));
}

export async function setFinding(locale: Locale, id: string, status: "open" | "accepted") {
  await guard(locale, "/attack-surface");
  await done(locale, "/attack-surface", await call(`/exposure/${encodeURIComponent(id)}`, "PATCH", { status }), "#findings");
}

export async function runSimulation(locale: Locale, scenario: string) {
  await guard(locale, "/attack-surface");
  const response = await call("/simulations", "POST", { scenario });
  let extra = "#simulations";
  if (response?.ok) {
    const result = await response.clone().json();
    extra = `&sim=${encodeURIComponent(scenario)}&detected=${result.detected ? 1 : 0}${result.incident_id ? `&inc=${result.incident_id}` : ""}#simulations`;
  }
  await done(locale, "/attack-surface", response, extra);
}

export async function saveSecuritySettings(locale: Locale, form: FormData) {
  await guard(locale, "/ai");
  await done(locale, "/ai", await call("/security/settings", "PUT", {
    site_name: text(form, "site_name"),
    site_lat: Number(text(form, "site_lat")),
    site_lon: Number(text(form, "site_lon")),
    ai_mode: text(form, "ai_mode"),
    claude_consent: form.get("claude_consent") === "on",
    claude_budget_usd: text(form, "claude_budget_usd") ? Number(text(form, "claude_budget_usd")) : null,
  }));
}
