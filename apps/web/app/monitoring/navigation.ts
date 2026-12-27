import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { cache } from "react";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import type { Locale } from "../messages";

// Opaque, session-specific navigation hints, never credentials. Only the destination
// reads them. A tab opened later or from a different account lands on the unfiltered
// page. Existing role, organization and resource checks still apply on every read.
type Target = "assets" | "siem" | "monitoring" | "incidents";
const navigationKey = cache(async () => {
  const token = (await cookies()).get("sentinel_session")?.value;
  return token ? createHash("sha256").update("nazar.navigation.v1\\0").update(token).digest() : null;
});

export async function references(target: Target, values: (string | null)[]): Promise<Record<string, string>> {
  const key = await navigationKey();
  if (!key) return {};
  const result: Record<string, string> = Object.create(null);
  for (const value of new Set(values)) {
    if (!value) continue;
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from(target));
    const body = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
    result[value] = Buffer.concat([nonce, cipher.getAuthTag(), body]).toString("base64url");
  }
  return { ...result };
}

export async function resolveNavigation(locale: Locale, target: Target, query: Record<string, string | string[] | undefined>) {
  if (query.ref === undefined) return query;
  const key = await navigationKey();
  const fallback = "/" + locale + "/" + target;
  if (!key || typeof query.ref !== "string" || !/^[a-zA-Z0-9_-]{39,460}$/.test(query.ref)) redirect(fallback);
  let value: string;
  try {
    const data = Buffer.from(query.ref, "base64url");
    const cipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
    cipher.setAAD(Buffer.from(target));
    cipher.setAuthTag(data.subarray(12, 28));
    value = Buffer.concat([cipher.update(data.subarray(28)), cipher.final()]).toString("utf8");
  } catch {
    redirect(fallback);
  }
  const resolved: Record<string, string | string[] | undefined> = target === "siem" ? { family: "attack", ip: value }
    : target === "assets" ? { asset: value } : { alert: value };
  if (target === "monitoring" && (query.result === "acknowledged" || query.result === "error")) {
    resolved.result = query.result;
  }
  return resolved;
}
