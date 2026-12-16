"use server";

import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";
import { actions, isResult, severities, triggers, type Result } from "./soar-copy";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PLAYBOOK = /^[a-z_]{1,60}$/;
const back = (locale: Locale, result: Result): never => redirect(`/${locale === "ru" || locale === "en" ? locale : "uz"}/automation?result=${result}`);

async function outcome(response: Response | null, ok: Result): Promise<Result> {
  if (response?.ok) return ok;
  if (response?.status === 422) return "invalid";
  try {
    const code = (await response?.json())?.detail?.code;
    if (isResult(code)) return code;
  } catch { /* generic */ }
  return "error";
}

const one = <T extends string>(list: readonly T[], value: FormDataEntryValue | null): T | null =>
  typeof value === "string" && (list as readonly string[]).includes(value) ? (value as T) : null;

/** A rule from the form (custom) or from a ready-made template (all fields come as hidden inputs). */
export async function createRule(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) back(locale, "error");
  const trigger = one(triggers, form.get("trigger"));
  const severity = one(severities, form.get("min_severity"));
  const steps = form.getAll("actions").map((a) => one(actions, a)).filter((a) => a !== null);
  const name = String(form.get("name") ?? "").trim().slice(0, 120);
  const events = Math.trunc(Number(form.get("min_events") ?? 1));
  const playbook = String(form.get("playbook") ?? "");
  if (!trigger || !severity || !steps.length || name.length < 3 || !(events >= 1 && events <= 10000)) back(locale, "invalid");
  const response = await inventoryRequest("/automation/rules", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name, trigger, min_severity: severity, min_events: events, actions: [...new Set(steps)],
      playbook: steps.includes("playbook") && PLAYBOOK.test(playbook) ? playbook : null,
    }),
  });
  back(locale, await outcome(response, "created"));
}

export async function toggleRule(locale: Locale, id: string, enabled: boolean) {
  if (!(await requestOrigin()) || !UUID.test(id)) back(locale, "error");
  const response = await inventoryRequest(`/automation/rules/${id}/enabled`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enabled: enabled === true }),
  });
  back(locale, await outcome(response, enabled ? "enabled" : "disabled"));
}

export async function deleteRule(locale: Locale, id: string) {
  if (!(await requestOrigin()) || !UUID.test(id)) back(locale, "error");
  const response = await inventoryRequest(`/automation/rules/${id}`, { method: "DELETE" });
  back(locale, await outcome(response, "deleted"));
}
