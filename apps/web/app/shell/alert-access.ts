import type { AlertItem } from "../monitoring/model";

// The shell's notification menu lists open alerts that the server rendered for one session. A page that keeps
// polling can learn earlier than the shell that those alerts may no longer be shown: the browser is signed in
// as someone else, or the API now refuses the alert list. It says so here, and the menu hides its items at once
// (names and identifiers included) until the server renders the shell again. Successful same-session refreshes replace the list.

const SESSION = "nazar:session-changed";

export function announceSessionChanged() {
  window.dispatchEvent(new Event(SESSION));
  announceAlertsRevoked();
}

export function onSessionChanged(listener: () => void) {
  window.addEventListener(SESSION, listener);
  return () => window.removeEventListener(SESSION, listener);
}

const EVENT = "nazar:alerts-revoked";

/** Called by a page when the alerts in the notification menu may no longer be shown to this session. */
export function announceAlertsRevoked() {
  if (typeof window !== "undefined") window.dispatchEvent(new Event(EVENT));
}

/** Subscribes the notification menu. Returns the unsubscribe function. */
export function onAlertsRevoked(listener: () => void): () => void {
  window.addEventListener(EVENT, listener);
  return () => window.removeEventListener(EVENT, listener);
}

type AlertUpdate = { references?: Record<string, string>; alerts: AlertItem[]; at: number };
const UPDATED = "nazar:alerts-updated";

export function announceAlertsUpdated(detail: AlertUpdate) {
  window.dispatchEvent(new CustomEvent(UPDATED, { detail }));
}

export function onAlertsUpdated(listener: (detail: AlertUpdate) => void) {
  const receive = (event: Event) => listener((event as CustomEvent<AlertUpdate>).detail);
  window.addEventListener(UPDATED, receive);
  return () => window.removeEventListener(UPDATED, receive);
}

export type ShellAlerts = { now: number; count: number; alerts: { id: string; reference?: string; name: string; acknowledged: boolean; opened_at: string }[] };
const SHELL = "nazar:shell-alerts";
/** The shell's own refresh of its notification list. */
export const announceShellAlerts = (detail: ShellAlerts) => { window.dispatchEvent(new CustomEvent(SHELL, { detail })); };
export function onShellAlerts(listener: (detail: ShellAlerts) => void) {
  const receive = (event: Event) => listener((event as CustomEvent<ShellAlerts>).detail);
  window.addEventListener(SHELL, receive);
  return () => window.removeEventListener(SHELL, receive);
}
