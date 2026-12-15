"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

type Target = string;

async function call(path: string, method: string, body?: unknown) {
  return inventoryRequest(path, {
    method,
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function finish(locale: Locale, target: Target, response: Response | null, extra = "") {
  let result = "saved";
  let code = "";
  if (!response?.ok) {
    result = response?.status === 429 ? "limited" : "error";
    if (response?.status === 409) code = "duplicate";
    try {
      const detail = (await response?.json())?.detail;
      if (detail && typeof detail === "object" && typeof detail.code === "string") code = detail.code;
    } catch { /* body is not JSON */ }
  }
  const separator = target.includes("?") ? "&" : "?";
  const query = `result=${result}${code ? `&code=${encodeURIComponent(code)}` : ""}${extra}`;
  redirect(`/${locale}${target}${separator}${query}`);
}

async function guard(locale: Locale, target: Target) {
  if (!(await requestOrigin())) redirect(`/${locale}${target}${target.includes("?") ? "&" : "?"}result=error`);
}

function text(form: FormData, key: string) {
  const value = form.get(key);
  return typeof value === "string" ? value.trim() : "";
}

function ports(value: string) {
  return value.split(/[\s,;]+/).filter(Boolean).map(Number).filter((port) => Number.isInteger(port));
}

export async function addNetwork(locale: Locale, form: FormData) {
  await guard(locale, "/connect");
  const response = await call("/networks", "POST", { name: text(form, "name") || text(form, "cidr"), cidr: text(form, "cidr") });
  await finish(locale, "/connect", response, "#networks");
}

export async function removeNetwork(locale: Locale, id: string) {
  await guard(locale, "/connect");
  await finish(locale, "/connect", await call(`/networks/${encodeURIComponent(id)}`, "DELETE"), "#networks");
}

export async function addProfile(locale: Locale, form: FormData) {
  await guard(locale, "/connect");
  const version = text(form, "version") === "v3" ? "v3" : "v2c";
  const body: Record<string, unknown> = {
    name: text(form, "name"), version, port: Number(text(form, "port") || 161),
  };
  if (version === "v2c") body.community = text(form, "community");
  else Object.assign(body, {
    username: text(form, "username"), auth_protocol: text(form, "auth_protocol") || "SHA-256",
    auth_key: text(form, "auth_key"), priv_protocol: text(form, "priv_protocol") || "AES-128",
    priv_key: text(form, "priv_key"),
  });
  await finish(locale, "/connect", await call("/snmp-profiles", "POST", body), "#snmp");
}

export async function removeProfile(locale: Locale, id: string) {
  await guard(locale, "/connect");
  await finish(locale, "/connect", await call(`/snmp-profiles/${encodeURIComponent(id)}`, "DELETE"), "#snmp");
}

export async function startDiscovery(locale: Locale, form: FormData) {
  await guard(locale, "/connect");
  const profile = text(form, "snmp_profile_id");
  const response = await call("/discovery/jobs", "POST", {
    cidr: text(form, "cidr"), tcp_ports: ports(text(form, "ports")), snmp_profile_id: profile || null,
  });
  let job = "";
  if (response?.ok) job = (await response.clone().json()).job_id ?? "";
  await finish(locale, job ? `/connect?job=${encodeURIComponent(job)}` : "/connect", response, "#discovery");
}

export async function importDiscovery(locale: Locale, job: string, form: FormData) {
  const target = `/connect?job=${encodeURIComponent(job)}`;
  await guard(locale, target);
  const addresses = form.getAll("address").filter((value): value is string => typeof value === "string");
  if (!addresses.length) redirect(`/${locale}${target}&result=error#discovery`);
  const response = await call(`/discovery/jobs/${encodeURIComponent(job)}/import`, "POST", { addresses });
  let extra = "#discovery";
  if (response?.ok) extra = `&imported=${(await response.clone().json()).imported}#discovery`;
  await finish(locale, target, response, extra);
}

export async function saveMonitoring(locale: Locale, id: string, form: FormData) {
  const target = `/assets?asset=${encodeURIComponent(id)}`;
  await guard(locale, target);
  const response = await call(`/assets/${encodeURIComponent(id)}/monitoring`, "PUT", {
    live: form.get("live") === "on",
    check_icmp: form.get("check_icmp") === "on",
    tcp_ports: ports(text(form, "tcp_ports")),
    snmp_profile_id: text(form, "snmp_profile_id") || null,
    syslog_enabled: form.get("syslog_enabled") === "on",
  });
  await finish(locale, target, response, "#live");
}

export async function probeAsset(locale: Locale, id: string) {
  const target = `/assets?asset=${encodeURIComponent(id)}`;
  await guard(locale, target);
  await finish(locale, target, await call(`/assets/${encodeURIComponent(id)}/probe`, "POST"), "&probe=queued#live");
}
