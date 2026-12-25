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
import { roadmapModules } from "../modules-copy";
import { navLabels } from "./labels";
import { navEntries, type NavId } from "./nav";
import { ShellClient, type ShellNavGroup, type ShellNavItem, type ShellZone } from "./ShellClient";
import { operatorOnlyItems, settingsItems, visibleIn, zoneIds, zones } from "../zones";
import { zonesCopy } from "../zones-copy";
import { loadLive } from "../live-data";

/** Server half of the application shell: resolves identity, preferences and live status, then hands plain data to the client shell. */
export async function AppShell({ locale, children }: { locale: Locale; children: ReactNode }) {
  const t = copy[locale];
  const store = await cookies();
  const mode = parseMode(store.get(modeCookie)?.value);
  const theme = parseTheme(store.get(themeCookie)?.value);
  const scope = await sessionScope() ?? "anonymous";
  const [account, health, access, alerts, features] = await Promise.all([
    currentSession(), platformHealth(), loadAccess(), loadAlerts(), loadLive<{ disabled: string[] }>("/features"),
  ]);
  // Modules an administrator has switched off are hidden from the navigation (opt-out; default all on).
  const disabled = new Set(features?.disabled ?? []);

  const labels = navLabels(locale, mode);
  const operator = Boolean(account && "platform_operator" in account && account.platform_operator);
  const z = zonesCopy[locale];
  const item = (id: NavId, label = labels[id]): ShellNavItem => {
    const entry = navEntries[id];
    // A planned entry links to its roadmap page once one exists; until then it stays an inert placeholder.
    const href = entry.planned && !(roadmapModules as readonly NavId[]).includes(id) ? undefined : `/${locale}${entry.path}`;
    return { id, icon: entry.icon, label, planned: entry.planned, href };
  };
  const shown = (id: NavId) => visibleIn(mode, id, Boolean(navEntries[id].planned)) && !disabled.has(id);
  const zoneNav: ShellZone[] = zoneIds.map((id) => ({
    id, label: z.zones[id].title, icon: zones[id].icon, href: `/${locale}${zones[id].path}`,
    groups: zones[id].groups.map((group) => ({
      id: `${id}-${group.id}`, label: z.groups[group.id],
      items: group.items.filter(shown).map((nav) => item(nav, nav === zones[id].hub ? z.overview : labels[nav])),
    })).filter((group) => group.items.length),
  }));
  const settings: ShellNavGroup = {
    id: "settings", label: z.settings,
    items: settingsItems.filter((id) => operator || !operatorOnlyItems.includes(id)).map((id) => item(id)),
  };
  // Every reachable page, for the command palette and breadcrumbs.
  const groups: ShellNavGroup[] = [...zoneNav.flatMap((zone) => zone.groups), settings];

  const now = isOk(alerts) ? alerts.at : health.at;
  const open = isOk(alerts) ? openAlerts(alerts.data) : null;
  const links = await references("monitoring", open?.slice(0, 8).map((row) => row.id) ?? []);
  const detail = health.api === "up" ? t.shell.healthDetailUp
    : Object.entries(health.checks).filter(([, value]) => value === "down").map(([name]) => name).join(", ") || t.shell.healthDetailDown;

  return (
    <ShellClient key={scope} scope={scope}
      locale={locale} mode={mode} theme={theme} groups={groups} zones={zoneNav} settings={settings}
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
