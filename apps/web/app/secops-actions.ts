"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { isSecopsCode } from "./secops-copy";
import { inventoryRequest, requestOrigin } from "./session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const list = (value: FormDataEntryValue | null) =>
  String(value ?? "").split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean).slice(0, 20);
const text = (value: FormDataEntryValue | null) => String(value ?? "").trim();
const optionalId = (value: FormDataEntryValue | null) => (UUID.test(text(value)) ? text(value) : null);
const json = (method: string, body?: unknown): RequestInit => ({
  method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
});

async function errorCode(response: Response | null) {
  try {
    const detail = (await response?.json())?.detail;
    if (isSecopsCode(detail?.code)) return { code: detail.code as string, value: String(detail.value ?? "") };
  } catch { /* keep the generic error */ }
  return { code: "error", value: "" };
}

async function guard(target: string) {
  if (!(await requestOrigin())) redirect(`${target}?result=error`);
}

async function finish(target: string, response: Response | null, success = "saved") {
  if (response?.ok) redirect(`${target}?result=${success}`);
  redirect(`${target}?result=${(await errorCode(response)).code}`);
}

const incidentPath = (locale: Locale, id: string) => `/${locale}/incidents/${encodeURIComponent(id)}`;

export async function createIncident(locale: Locale, form: FormData) {
  const back = `/${locale}/incidents`;
  await guard(back);
  const response = await inventoryRequest("/incidents", json("POST", {
    title: text(form.get("title")), description: text(form.get("description")), severity: text(form.get("severity")),
    asset_id: optionalId(form.get("asset_id")), alert_id: optionalId(form.get("alert_id")), techniques: list(form.get("techniques")),
  }));
  if (response?.ok) redirect(`${incidentPath(locale, (await response.json()).id)}?result=saved`);
  const { code, value } = await errorCode(response);
  if (code === "alert_has_incident" && UUID.test(value)) redirect(`${incidentPath(locale, value)}?result=${code}`);
  redirect(`${back}?result=${code}`);
}

export async function changeIncidentStatus(locale: Locale, id: string, form: FormData) {
  const target = incidentPath(locale, id);
  await guard(target);
  await finish(target, await inventoryRequest(`/incidents/${encodeURIComponent(id)}/status`,
    json("POST", { status: text(form.get("status")), note: text(form.get("note")) })));
}

export async function addIncidentNote(locale: Locale, id: string, form: FormData) {
  const target = incidentPath(locale, id);
  await guard(target);
  await finish(target, await inventoryRequest(`/incidents/${encodeURIComponent(id)}/notes`, json("POST", { text: text(form.get("text")) })));
}

export async function updateIncident(locale: Locale, id: string, form: FormData) {
  const target = incidentPath(locale, id);
  await guard(target);
  await finish(target, await inventoryRequest(`/incidents/${encodeURIComponent(id)}`, json("PATCH", {
    severity: text(form.get("severity")) || null, assignee: text(form.get("assignee")), techniques: list(form.get("techniques")),
  })));
}

export async function attachPlaybook(locale: Locale, id: string, form: FormData) {
  const target = incidentPath(locale, id);
  await guard(target);
  const playbook = text(form.get("playbook"));
  if (!/^[a-z_]{2,40}$/.test(playbook)) redirect(`${target}?result=unknown_playbook`);
  await finish(target, await inventoryRequest(`/incidents/${encodeURIComponent(id)}/playbooks/${playbook}`, { method: "POST" }));
}

export async function toggleStep(locale: Locale, id: string, playbook: string, step: number, done: boolean) {
  const target = incidentPath(locale, id);
  await guard(target);
  if (!/^[a-z_]{2,40}$/.test(playbook)) redirect(`${target}?result=unknown_playbook`);
  const response = await inventoryRequest(`/incidents/${encodeURIComponent(id)}/playbooks/${playbook}/steps`, json("POST", { step, done }));
  if (response?.ok) redirect(target);
  redirect(`${target}?result=${(await errorCode(response)).code}`);
}

const vulnPath = (locale: Locale) => `/${locale}/vulnerabilities`;

export async function createVulnerability(locale: Locale, form: FormData) {
  const target = vulnPath(locale);
  await guard(target);
  const cvss = text(form.get("cvss"));
  const response = await inventoryRequest("/vulnerabilities", json("POST", {
    title: text(form.get("title")), description: text(form.get("description")), remediation: text(form.get("remediation")),
    severity: text(form.get("severity")) || null, cvss: cvss ? Number(cvss) : null, cvss_vector: text(form.get("cvss_vector")) || null,
    cve: list(form.get("cve")), cwe: text(form.get("cwe")) || null, asset_id: optionalId(form.get("asset_id")),
  }));
  if (response?.ok) {
    const body = await response.json();
    redirect(`${target}?result=${body.duplicate ? "duplicate" : "saved"}&open=${encodeURIComponent(body.id)}#${encodeURIComponent(body.id)}`);
  }
  redirect(`${target}?result=${(await errorCode(response)).code}`);
}

export async function assignVulnerability(locale: Locale, id: string, form: FormData) {
  const target = vulnPath(locale);
  await guard(target);
  const response = await inventoryRequest(`/vulnerabilities/${encodeURIComponent(id)}/assignee`, json("PUT", { username: text(form.get("assignee")) || null }));
  redirect(`${target}?result=${response?.ok ? "saved" : (await errorCode(response)).code}&open=${encodeURIComponent(id)}#${encodeURIComponent(id)}`);
}

export async function changeVulnerabilityStatus(locale: Locale, id: string, form: FormData) {
  const target = vulnPath(locale);
  await guard(target);
  const until = text(form.get("accepted_until"));
  const response = await inventoryRequest(`/vulnerabilities/${encodeURIComponent(id)}/status`, json("POST", {
    status: text(form.get("status")), note: text(form.get("note")),
    accepted_until: /^\d{4}-\d{2}-\d{2}$/.test(until) ? `${until}T23:59:59Z` : null,
  }));
  if (response?.ok) redirect(`${target}?result=saved&open=${encodeURIComponent(id)}#${encodeURIComponent(id)}`);
  redirect(`${target}?result=${(await errorCode(response)).code}&open=${encodeURIComponent(id)}`);
}
