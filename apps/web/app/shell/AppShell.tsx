import { openAlerts } from "../alert-rows";
import type { ReactNode } from "react";
import { cookies } from "next/headers";
import { isOk, loadAccess, loadAlerts, platformHealth } from "../api";
import { formatDuration } from "../metrics";
import type { Locale } from "../messages";
import { modeCookie, parseMode, parseTheme, themeCookie } from "../preferences";
import { references } from "../monitoring/navigation";
import { currentSession, sessionScope, signOut } from "../session";
import { copy } from "../ui-copy";
import { navModule, roleName } from "./main-nav";
import { navEntries } from "./nav";
import { loadMe } from "../boards/load";
import { ShellClient, type ShellMenu, type ShellNavItem } from "./ShellClient";
import { visibleIn } from "../zones";
import { loadLive } from "../live-data";
import { isWorkspace, menus, say, workspaceCookie, workspaceIds, wsHref, type MenuItem, type WorkspaceId } from "../workspaces";

/** Server half of the application shell: resolves identity, preferences and live status, then hands plain data to the client shell. */
export async function AppShell({ locale, children }: { locale: Locale; children: ReactNode }) {
  const t = copy[locale];
  const store = await cookies();
  const mode = parseMode(store.get(modeCookie)?.value);
  const theme = parseTheme(store.get(themeCookie)?.value);
  const scope = await sessionScope() ?? "anonymous";
  const [account, health, access, alerts, features, me] = await Promise.all([
    currentSession(), platformHealth(), loadAccess(), loadAlerts(), loadLive<{ disabled: string[] }>("/features"), loadMe(),
  ]);
  // Modules an administrator has switched off are hidden from the navigation (opt-out; default all on).
  const disabled = new Set(features?.disabled ?? []);
  // Hiding is only a courtesy: the API refuses the data behind a section the role does not include.
  const shown = ({ nav, module }: MenuItem) => {
    if (nav && (disabled.has(nav) || !visibleIn(mode, nav, Boolean(navEntries[nav].planned)))) return false;
    const need = nav ? navModule[nav] : module;
    return !need || !me || Boolean(me.permissions[need]?.includes("view"));
  };
  // Guests keep the demo. A signed-in session needs confirmed workspace membership.
  const allowed = me ? me.workspaces.filter(isWorkspace) : account?.username ? [] : workspaceIds;
  const menuOf = (id: WorkspaceId): ShellMenu => {
    const item = (entry: MenuItem): ShellNavItem => ({ id: `${id}.${entry.id}`, icon: entry.icon, label: say(entry.label, locale), href: wsHref(locale, id, entry.href), planned: Boolean(entry.nav && navEntries[entry.nav].planned) });
    const list = (entries: MenuItem[]) => entries.filter(shown).map(item);
    return { top: list(menus[id].top), bottom: list(menus[id].bottom), groups: menus[id].groups.map((group) => ({ id: `${id}.${group.id}`, label: say(group.label, locale), items: list(group.items) })).filter((group) => group.items.length) };
  };
  const saved = store.get(workspaceCookie)?.value;

  const now = isOk(alerts) ? alerts.at : health.at;
  const open = isOk(alerts) ? openAlerts(alerts.data) : null;
  const links = await references("monitoring", open?.slice(0, 8).map((row) => row.id) ?? []);
  const detail = health.api === "up" ? t.shell.healthDetailUp
    : Object.entries(health.checks).filter(([, value]) => value === "down").map(([name]) => name).join(", ") || t.shell.healthDetailDown;

  return (
    <ShellClient key={scope} scope={scope} locale={locale} mode={mode} theme={theme}
      menus={Object.fromEntries(allowed.map((id) => [id, menuOf(id)]))} remembered={isWorkspace(saved) && allowed.includes(saved) ? saved : null}
      person={me && {
        name: [me.first_name, me.last_name].filter(Boolean).join(" ") || me.username, role: me.role_name ?? roleName(locale, me.role_key ?? "viewer"),
        position: me.position, organization: me.organization, minutes: me.session_minutes, expires: me.expires_at, branch: me.scope === "units", simulated: me.simulated,
      }}
      account={account} role={isOk(access) ? access.data.role : null}
      health={{ api: health.api, detail }}
      notifications={open === null ? null : open.slice(0, 8).map((alert) => ({
        id: alert.id, reference: links[alert.id], name: alert.device_name, acknowledged: Boolean(alert.acknowledged_at),
        age: t.dash.ago.replace("{age}", formatDuration(now - Date.parse(alert.opened_at), t.units)),
      }))}
      notificationCount={open?.length ?? 0}
      signOut={signOut.bind(null, locale)}
    >
      {children}
    </ShellClient>
  );
}
