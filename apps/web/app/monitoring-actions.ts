"use server";

import { references } from "./monitoring/navigation";
import { loadMonitoring } from "./api";
import { loadCollectorPanel } from "./monitoring/load";
import { collectorEditable, collectorVersion, retiredTargets, parseOverview, scheduleVersion, source } from "./monitoring/model";
import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin, sessionScope } from "./session";

export async function scheduleMonitoring(locale: Locale, scope: string | null, version: string, form: FormData) {
  if (!scope || !(await requestOrigin()) || scope !== await sessionScope()) redirect(`/${locale}/monitoring?result=error`);
  const current = await loadMonitoring();
  const overview = current.state === "ok" ? parseOverview(current.data) : null;
  if (overview?.role !== "admin" || scheduleVersion(overview) !== version) redirect(`/${locale}/monitoring?result=error`);
  const response = await inventoryRequest("/monitoring/schedule", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      enabled: form.get("enabled") === "on",
      interval_seconds: Number(form.get("interval")),
    }),
  });
  redirect(`/${locale}/monitoring?result=${response?.ok ? "saved" : "error"}`);
}

export async function acknowledgeAlert(locale: Locale, scope: string | null, alertId: string) {
  if (!scope || !(await requestOrigin()) || scope !== await sessionScope()) redirect(`/${locale}/monitoring?result=error`);
  const response = await inventoryRequest(
    `/monitoring/alerts/${encodeURIComponent(alertId)}/acknowledge`,
    { method: "POST" },
  );
  const reference = (await references("monitoring", [alertId]))[alertId];
  redirect(`/${locale}/monitoring?ref=${reference}&result=${response?.ok ? "acknowledged" : "error"}`);
}

export async function saveCollector(locale: Locale, scope: string | null, version: string, form: FormData) {
  if (!scope || !(await requestOrigin()) || scope !== await sessionScope()) redirect(`/${locale}/monitoring?result=error`);
  const [current, collector] = await Promise.all([loadMonitoring(), loadCollectorPanel()]);
  const overview = source(current.state, current.state === "ok" ? parseOverview(current.data) : null, current.at);
  if (!collector.data || !collectorEditable(overview, collector) || collectorVersion(collector.data) !== version) {
    redirect(`/${locale}/monitoring?result=error`);
  }
  if (retiredTargets(collector.data).length && form.get("confirmRetired") !== "on") {
    redirect("/" + locale + "/monitoring?result=error");
  }
  const targets = Array.from(form.entries()).flatMap(([key, protocol]) =>
    key.startsWith("target:") && (protocol === "icmp" || protocol === "snmpv3")
      ? [{ address: key.slice(7), protocol }] : [],
  );
  const enabled = form.get("enabled") === "on";
  if ((enabled && !targets.length) || targets.some(({ address }) => !collector.data?.devices.some((device) => device.address === address))) {
    redirect("/" + locale + "/monitoring?result=error");
  }
  const response = await inventoryRequest("/collector", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled, targets }),
  });
  redirect(`/${locale}/monitoring?result=${response?.ok ? "saved" : "error"}`);
}
