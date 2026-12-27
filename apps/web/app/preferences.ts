// Pure, dependency-free module: imported by server components, client components and node tests.
export const modes = ["easy", "professional", "expert"] as const;
export type Mode = (typeof modes)[number];

export const themes = [
  "nazar", "cyber-dark", "cyber-blue", "cyber-green", "cyber-purple",
  "graphite", "enterprise-light", "oled-black", "command-center", "cyberpunk",
] as const;
export type Theme = (typeof themes)[number];

export const defaultMode: Mode = "professional";
export const defaultTheme: Theme = "nazar";
export const modeCookie = "sentinel_mode";
export const themeCookie = "sentinel_theme";
export const preferenceMaxAge = 60 * 60 * 24 * 365;

export function parseMode(value: unknown): Mode {
  return modes.find((mode) => mode === value) ?? defaultMode;
}

export function parseTheme(value: unknown): Theme {
  return themes.find((theme) => theme === value) ?? defaultTheme;
}

export function isMode(value: unknown): value is Mode {
  return modes.some((mode) => mode === value);
}

export function isTheme(value: unknown): value is Theme {
  return themes.some((theme) => theme === value);
}

/** Light themes need the browser to render native controls with a light scheme. */
export function colorScheme(theme: Theme): "light" | "dark" {
  return theme === "enterprise-light" ? "light" : "dark";
}

/** Browser-side write of a (non-secret) preference cookie. Synchronous, so rapid changes can never be reordered. */
export function rememberPreference(name: typeof modeCookie | typeof themeCookie | "nazar_ws", value: string) {
  if (typeof document === "undefined") return;
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${name}=${value}; Path=/; Max-Age=${preferenceMaxAge}; SameSite=Lax${secure}`;
}
