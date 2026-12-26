import { cache } from "react";
import { revalidatePath } from "next/cache";
import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import type { Locale } from "./messages";
import { trustedAuthOrigin } from "./origin";
import { isMode, isTheme, modeCookie, preferenceMaxAge, themeCookie, type Mode, type Theme } from "./preferences";

const cookieName = "sentinel_session";
// Tells the API that this browser signed in to this account before. It opens nothing: a password is still needed.
const deviceCookie = "nazar_device";

/** The visitor's address, only where a proxy that overwrites X-Forwarded-For stands in front (compose service `https`). */
async function visitor(): Promise<Record<string, string>> {
  const key = process.env.WEB_PROXY_KEY;
  if (!key) return {};
  const chain = process.env.TRUST_PROXY === "true" ? (await headers()).get("x-forwarded-for") ?? "" : "";
  return { "X-Nazar-Proxy-Key": key, "X-Nazar-Client": (chain.split(",").pop() ?? "").trim().slice(0, 45) };
}

function request(path: string, options: RequestInit = {}) {
  const api = process.env.SENTINEL_API_URL ?? "http://127.0.0.1:8000";
  return fetch(api + "/auth/" + path, {
    ...options,
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  }).catch(() => null);
}

/** Calls the API as the signed-in person. Null: nobody is signed in. Throws when the API cannot be reached in time. */
export async function inventoryFetch(path: string, options: RequestInit = {}, timeout = 5000): Promise<Response | null> {
  const token = (await cookies()).get(cookieName)?.value;
  if (!token) return null;
  const api = process.env.SENTINEL_API_URL ?? "http://127.0.0.1:8000";
  return fetch(api + path, {
    ...options,
    headers: { ...options.headers, ...authorization(token) },
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(timeout),
  });
}

export async function inventoryRequest(path: string, options: RequestInit = {}, timeout = 5000) {
  const response = await inventoryFetch(path, options, timeout).catch(() => null);
  // The browser keeps visited pages for some seconds (next.config.ts). After a write every kept page may be wrong.
  if (options.method && options.method !== "GET") {
    try { revalidatePath("/", "layout"); } catch { /* called while a page renders: nothing to drop */ }
  }
  return response;
}

function authorization(token: string) {
  return { Authorization: "Bearer " + token };
}

export async function requestOrigin(): Promise<URL | null> {
  const requestHeaders = await headers();
  return trustedAuthOrigin(
    requestHeaders.get("origin"),
    requestHeaders.get("host"),
    process.env.SESSION_COOKIE_SECURE === "true",
  );
}

export async function hasSessionCookie() {
  return Boolean((await cookies()).get(cookieName)?.value);
}

/**
 * Opaque mark of the current session: 16 hex characters of a labelled SHA-256 of the session token, or null
 * without a session. Pages that keep data on screen between refreshes compare it to notice that the browser is
 * now signed in as someone else. It is one-way and truncated, so it identifies nothing and authorizes nothing.
 */
export async function sessionScope(): Promise<string | null> {
  const token = (await cookies()).get(cookieName)?.value;
  if (!token) return null;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("nazar.session.scope\n" + token));
  return Array.from(new Uint8Array(digest).slice(0, 8), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export type SessionAccount = {
  username?: string; unavailable?: boolean; mode?: string; platform_operator?: boolean; password_change_required?: boolean;
  mfa_setup_required?: boolean;
};

export const currentSession = cache(async (): Promise<SessionAccount | null> => {
  const token = (await cookies()).get(cookieName)?.value;
  if (!token) return null;
  const response = await request("me", { headers: authorization(token) });
  if (response?.status === 401) return null;
  if (!response?.ok) return { unavailable: true };
  const account = await response.json().catch(() => null);
  if (!account || typeof account.username !== "string" || !account.username.trim()
      || (account.mode !== undefined && typeof account.mode !== "string")
      || (account.platform_operator !== undefined && typeof account.platform_operator !== "boolean")
      || (account.password_change_required !== undefined && typeof account.password_change_required !== "boolean")) {
    return { unavailable: true };
  }
  return account;
});

/** PUT /preferences with a token that is not in the cookie yet (used during sign-in). Best effort. */
async function savePreferencesWith(token: string, change: { mode?: Mode; theme?: Theme }) {
  const api = process.env.SENTINEL_API_URL ?? "http://127.0.0.1:8000";
  await fetch(api + "/preferences", {
    method: "PUT",
    headers: { "Content-Type": "application/json", ...authorization(token) },
    body: JSON.stringify(change),
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  }).catch(() => null);
}

export async function signIn(locale: Locale, form: FormData) {
  "use server";
  const origin = await requestOrigin();
  if (!origin) redirect(`/${locale}/sign-in?error=unavailable`);

  const username = form.get("username");
  const password = form.get("password");
  const code = form.get("code");
  if (typeof username !== "string" || typeof password !== "string"
      || !username.trim() || username.length > 64 || !password || password.length > 256) {
    redirect(`/${locale}/sign-in?error=invalid`);
  }
  const known = (await cookies()).get(deviceCookie)?.value;
  const response = await request("login", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...await visitor() },
    body: JSON.stringify({ username: username.trim(), password, ...(known && /^[\w-]{43}$/.test(known) ? { device: known } : {}), ...(typeof code === "string" && code.trim() ? { code: code.trim().slice(0, 20) } : {}) }),
  });
  if (!response?.ok) {
    const status = response?.status;
    const detail = status === 401 ? (await response?.json().catch(() => null))?.detail?.code : null;
    if (detail === "mfa_required" || detail === "mfa_wrong") redirect(`/${locale}/sign-in?error=${detail}`);
    const error = status === 401 || status === 422 ? "invalid" : status === 429 ? "limited" : "unavailable";
    redirect(`/${locale}/sign-in?error=${error}`);
  }

  const { access_token, expires_in, mode, mode_saved, theme, password_change_required, mfa_setup_required, device } = await response.json();
  const store = await cookies();
  // The account is the source of truth: what it has saved replaces whatever this browser cached. Where the
  // account has nothing saved yet but this browser does (a choice made before preferences moved to the
  // server, or a save that failed), the browser's choice is kept and uploaded once.
  const preference = { sameSite: "lax" as const, secure: origin.protocol === "https:", path: "/", maxAge: preferenceMaxAge };
  const cachedMode = store.get(modeCookie)?.value;
  const cachedTheme = store.get(themeCookie)?.value;
  const upload: { mode?: Mode; theme?: Theme } = {};
  if (!mode_saved && isMode(cachedMode) && cachedMode !== mode) upload.mode = cachedMode;
  else if (isMode(mode)) store.set(modeCookie, mode, preference);
  if (isTheme(theme)) store.set(themeCookie, theme, preference);
  else if (isTheme(cachedTheme)) upload.theme = cachedTheme;
  if (!password_change_required && !mfa_setup_required && (upload.mode || upload.theme)) {
    await savePreferencesWith(access_token, upload);
  }
  store.set(cookieName, access_token, {
    httpOnly: true,
    sameSite: "lax",
    secure: origin.protocol === "https:",
    path: "/",
    maxAge: expires_in,
  });
  if (typeof device === "string") {
    store.set(deviceCookie, device, { httpOnly: true, sameSite: "strict", secure: origin.protocol === "https:", path: "/", maxAge: 180 * 86400 });
  }
  // A one-time password, or a missing second factor, opens only the account page.
  redirect(password_change_required || mfa_setup_required ? `/${locale}/account/password` : `/${locale}`);
}

export type PasswordState = { code?: string; done?: boolean };

export async function changePassword(locale: Locale, _state: PasswordState, form: FormData): Promise<PasswordState> {
  "use server";
  if (!(await requestOrigin())) return { code: "error" };
  const current = form.get("current_password");
  const next = form.get("new_password");
  const confirm = form.get("confirm_password");
  if (typeof current !== "string" || typeof next !== "string" || typeof confirm !== "string") return { code: "invalid" };
  if (next !== confirm) return { code: "mismatch" };
  if (next.length < 12 || next.length > 256 || !current || current.length > 256) return { code: "invalid" };
  const token = (await cookies()).get(cookieName)?.value;
  if (!token) redirect(`/${locale}/sign-in`);
  const response = await request("password", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authorization(token) },
    body: JSON.stringify({ current_password: current, new_password: next }),
  });
  if (response?.status === 204) return { done: true };
  if (response?.status === 401) redirect(`/${locale}/sign-in`);
  if (response?.status === 429) return { code: "limited" };
  if (response?.status === 409) return { code: "directory_account" };
  if (response?.status === 422 || response?.status === 403) {
    try {
      const code = (await response.json())?.detail?.code;
      if (code === "wrong_password" || code === "same_password") return { code };
    } catch { /* fall through */ }
    return { code: "invalid" };
  }
  return { code: "error" };
}

export async function signOut(locale: Locale) {
  "use server";
  if (!(await requestOrigin())) redirect(`/${locale}?error=unavailable`);

  const store = await cookies();
  const token = store.get(cookieName)?.value;
  if (token) {
    const response = await request("logout", { method: "POST", headers: authorization(token) });
    if (!response?.ok && response?.status !== 401) {
      redirect(`/${locale}?error=unavailable`);
    }
  }
  store.delete(cookieName);
  // The next person to sign in on this browser gets their own account's mode and theme.
  store.delete(modeCookie);
  store.delete(themeCookie);
  redirect(`/${locale}`);
}
