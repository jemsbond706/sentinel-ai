"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import type { Placed } from "./dashboard-studio-copy";
import { inventoryRequest, requestOrigin } from "./session";

const lang = (locale: Locale) => (locale === "ru" || locale === "en" ? locale : "uz");
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Create an empty dashboard from the list page, then open its editor. */
export async function createDashboard(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) redirect(`/${lang(locale)}/dashboards`);
  const name = String(form.get("name") ?? "").trim().slice(0, 120);
  if (!name) redirect(`/${lang(locale)}/dashboards?error=1`);
  const response = await inventoryRequest("/custom-dashboards", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, layout: [] }),
  });
  if (response?.ok) {
    const id = String((await response.json()).id ?? "");
    if (UUID.test(id)) redirect(`/${lang(locale)}/dashboards?id=${id}`);
  }
  redirect(`/${lang(locale)}/dashboards?error=1`);
}

/** Save the arranged layout (and name) of an existing dashboard. */
export async function saveLayout(locale: Locale, id: string, name: string, layout: Placed[]) {
  if (!(await requestOrigin()) || !UUID.test(id)) return { ok: false };
  const response = await inventoryRequest(`/custom-dashboards/${id}`, {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: name.slice(0, 120), layout }),
  });
  revalidatePath(`/${lang(locale)}/dashboards`);
  return { ok: Boolean(response?.ok) };
}

export async function deleteDashboard(locale: Locale, id: string) {
  if (!(await requestOrigin()) || !UUID.test(id)) redirect(`/${lang(locale)}/dashboards`);
  await inventoryRequest(`/custom-dashboards/${id}`, { method: "DELETE" });
  redirect(`/${lang(locale)}/dashboards`);
}
