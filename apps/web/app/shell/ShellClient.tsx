"use client";

import Link, { useLinkStatus } from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState, useTransition, type ReactNode } from "react";
import { LanguageSwitch, NazarMark } from "../chrome";
import { homeCopy } from "../home-copy";
import { zoneOfPath, type ZoneId } from "../zones";
import type { Locale } from "../messages";
import { colorScheme, modeCookie, modes, rememberPreference, themeCookie, themes, type Mode, type Theme } from "../preferences";
import { savePreferences } from "../preferences-actions";
import { Submit } from "../submit";
import { copy } from "../ui-copy";
import { boardCopy } from "../boards/copy";
import { nz } from "../nz";
import { formatDuration } from "../metrics";
import { ScopedLink } from "../monitoring/ScopedLink";
import { announceShellAlerts, onShellAlerts, onAlertsUpdated, onAlertsRevoked, onSessionChanged } from "./alert-access";
import { Icon, type IconName } from "./Icon";
import type { NavId } from "./nav";

export type ShellNavItem = { id: NavId; icon: IconName; label: string; href?: string; planned?: boolean };
export type ShellNavGroup = { id: string; label: string; items: ShellNavItem[] };
export type ShellZone = { id: ZoneId; label: string; icon: IconName; href: string; groups: ShellNavGroup[] };
export type ShellNotification = { reference?: string; id: string; name: string; age: string; acknowledged: boolean };
export type ShellProps = {
  scope: string;
  main: (ShellNavItem & { zone?: ZoneId })[];
  person: { name: string; role: string; position: string; organization: string; minutes: number | null; expires: string | null; branch: boolean } | null;
  locale: Locale; mode: Mode; theme: Theme; groups: ShellNavGroup[]; zones: ShellZone[]; settings: ShellNavGroup;
  account: { username?: string; unavailable?: boolean; platform_operator?: boolean; password_change_required?: boolean } | null;
  role: "admin" | "viewer" | null;
  health: { api: "up" | "degraded" | "down"; detail: string };
  notifications: ShellNotification[] | null; notificationCount: number;
  signOut: () => Promise<void>; children: ReactNode;
};

const store = {
  read<T>(key: string, fallback: T): T {
    try { const raw = window.localStorage.getItem(key); return raw ? (JSON.parse(raw) as T) : fallback; } catch { return fallback; }
  },
  write(key: string, value: unknown) {
    try { window.localStorage.setItem(key, JSON.stringify(value)); } catch { /* storage unavailable: preference simply isn't kept */ }
  },
};

function applyRootAttributes(attributes: Record<string, string>, scheme?: string) {
  for (const [name, value] of Object.entries(attributes)) document.documentElement.setAttribute(name, value);
  if (scheme) document.documentElement.style.setProperty("color-scheme", scheme);
}

function useOutsideClose(open: boolean, close: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onPointer = (event: MouseEvent) => { if (ref.current && !ref.current.contains(event.target as Node)) close(); };
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") close(); };
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("mousedown", onPointer); document.removeEventListener("keydown", onKey); };
  }, [open, close]);
  return ref;
}

export function ShellClient(props: ShellProps) {
  const { locale, mode, theme, groups, zones, settings, account, role, health: rendered, notifications, notificationCount, children, main, person, scope } = props;
  const t = copy[locale];
  const pathname = usePathname();
  const router = useRouter();
  const [, startTransition] = useTransition();
  const [drawer, setDrawer] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [copilot, setCopilot] = useState(false);
  const [palette, setPalette] = useState(false);
  const [filter, setFilter] = useState("");
  const [favorites, setFavorites] = useState<string[]>([]);
  const [recent, setRecent] = useState<string[]>([]);
  const [fullscreen, setFullscreen] = useState(false);
  const [canFullscreen, setCanFullscreen] = useState(false);

  // The shell outlives the pages, so its live facts are refreshed here and not by navigation.
  const [health, setHealth] = useState(rendered);
  useEffect(() => {
    if (!account?.username) return;
    const timer = window.setInterval(async () => {
      if (document.hidden) return;
      try {
        const response = await fetch("/api/shell", { headers: { "X-Session-Scope": scope }, cache: "no-store" });
        // The browser is signed in as someone else now: start over instead of mixing two people's screens.
        if (response.status === 409) { window.location.reload(); return; }
        if (!response.ok) throw new Error();
        const got = await response.json();
        setHealth({ api: got.api, detail: got.down.join(", ") || copy[locale].shell.healthDetailUp });
        if (got.alerts) announceShellAlerts({ now: got.now, count: got.count, alerts: got.alerts });
      } catch { setHealth({ api: "down", detail: copy[locale].shell.healthDetailDown }); }
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [account?.username, scope, locale]);

  // A one-time password only opens the password form; the API refuses every other request until it is changed.
  const [previousAccount, setPreviousAccount] = useState<ShellProps["account"]>(null);
  useEffect(() => onSessionChanged(() => { setPalette(false); setPreviousAccount(account); }), [account]);
  const sessionChanging = account !== null && previousAccount === account;
  const mustChange = Boolean(account?.password_change_required);
  useEffect(() => {
    if (mustChange && !pathname.endsWith("/account/password")) router.replace(`/${locale}/account/password`);
  }, [mustChange, pathname, router, locale]);

  // Client-only preferences are read after mount so server and client markup match on first render.
  useEffect(() => {
    /* eslint-disable react-hooks/set-state-in-effect */
    setCollapsed(store.read("sentinel.sidebar.collapsed", false));
    setFavorites(store.read<string[]>("sentinel.favorites", []));
    setRecent(store.read<string[]>("sentinel.recent", []));
    setCopilot(store.read("sentinel.copilot", false));
    setCanFullscreen(Boolean(document.documentElement.requestFullscreen));
    /* eslint-enable react-hooks/set-state-in-effect */
  }, []);

  const items = useMemo(() => groups.flatMap((group) => group.items), [groups]);
  const byHref = (item: ShellNavItem) => item.href?.split("#")[0];
  const active = items.find((item) => item.href && !item.href.includes("#") && byHref(item) === pathname)?.id;

  useEffect(() => {
    if (!active) return;
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setRecent((current) => {
      const next = [active, ...current.filter((id) => id !== active)].slice(0, 5);
      store.write("sentinel.recent", next);
      return next;
    });
  }, [active]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") { event.preventDefault(); setPalette(true); }
    };
    const onFullscreen = () => setFullscreen(Boolean(document.fullscreenElement));
    window.addEventListener("keydown", onKey);
    document.addEventListener("fullscreenchange", onFullscreen);
    return () => { window.removeEventListener("keydown", onKey); document.removeEventListener("fullscreenchange", onFullscreen); };
  }, []);

  const toggleFavorite = (id: string) => setFavorites((current) => {
    const next = current.includes(id) ? current.filter((entry) => entry !== id) : [...current, id];
    store.write("sentinel.favorites", next);
    return next;
  });
  const toggleCollapsed = () => setCollapsed((value) => { store.write("sentinel.sidebar.collapsed", !value); return !value; });
  const toggleCopilot = useCallback(() => setCopilot((value) => { store.write("sentinel.copilot", !value); return !value; }), []);
  const toggleFullscreen = () => {
    if (document.fullscreenElement) void document.exitFullscreen();
    else void document.documentElement.requestFullscreen().catch(() => undefined);
  };

  // Signed in, the choice is also saved on the account so it follows the person to other browsers.
  // The cookie is the local cache: it applies at once even if the API is slow or unreachable. A failed
  // save is deliberately quiet: this browser keeps the choice, and the next sign-in here uploads it again
  // (see signIn in session.ts) while the account still has nothing saved.
  const signedIn = !sessionChanging && Boolean(account?.username) && !mustChange;
  const remember = (change: { theme: Theme }) => {
    if (signedIn) void savePreferences(change).catch(() => false);
  };
  // Only the public demo page lets a visitor try the three modes. For an account the administrator assigns it.
  const chooseMode = (next: Mode) => {
    if (next === mode || account?.username) return;
    applyRootAttributes({ "data-mode": next });
    rememberPreference(modeCookie, next);
    startTransition(() => router.refresh());
  };
  const chooseTheme = (next: Theme) => {
    applyRootAttributes({ "data-theme": next }, colorScheme(next)); // instant; the cookie makes it stick across reloads
    rememberPreference(themeCookie, next);
    remember({ theme: next });
  };

  const visibleGroups = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    const favoriteItems = items.filter((item) => item.href && favorites.includes(item.id));
    // The module sections unfold under their entry in the main list; a search looks through every module.
    const source = (needle ? groups : [{ ...settings, items: settings.items.filter((item) => !main.some((entry) => entry.id === item.id)) }]).filter((group) => group.items.length);
    const groupsOut = source.map((group) => ({
      ...group,
      items: group.items.filter((item) => !needle || item.label.toLowerCase().includes(needle))
        .filter((item) => !(item.href && favorites.includes(item.id) && !needle)),
    })).filter((group) => group.items.length);
    return { favoriteItems: needle ? [] : favoriteItems, groups: groupsOut };
  }, [groups, settings, main, items, favorites, filter]);

  const recentItems = recent.map((id) => items.find((item) => item.id === id && item.href)).filter(Boolean) as ShellNavItem[];

  const renderItem = (item: ShellNavItem) => {
    const starred = favorites.includes(item.id);
    if (!item.href) {
      return (
        <li key={item.id} className="nav-item planned">
          <span className="nav-link" aria-disabled="true"><Icon name={item.icon} /><span className="nav-label">{item.label}</span>
            <span className="chip planned">{t.states.kind.planned}</span></span>
        </li>
      );
    }
    return (
      <li key={item.id} className="nav-item">
        <Link className={`nav-link${item.planned ? " roadmap-link" : ""}`} href={item.href} aria-current={active === item.id ? "page" : undefined}
          title={collapsed || item.planned ? `${item.label}${item.planned ? ` · ${t.states.kind.planned}` : ""}` : undefined}>
          <Icon name={item.icon} /><span className="nav-label">{item.label}</span>
        </Link>
        <button className={`star ${starred ? "on" : ""}`} type="button" aria-pressed={starred}
          aria-label={`${starred ? t.shell.unfavorite : t.shell.favorite}: ${item.label}`} onClick={() => toggleFavorite(item.id)}>
          <Icon name="star" size={14} />
        </button>
      </li>
    );
  };

  return (
    <div className={`app ${collapsed ? "is-collapsed" : ""} ${drawer ? "drawer-open" : ""} ${copilot ? "copilot-open" : ""}`}
      data-zone={zoneOfPath(pathname) ?? undefined}>
      <a className="skip" href="#main">{t.shell.skip}</a>
      <aside className="sidebar" aria-label={t.shell.sidebar}
        onClick={(event) => { if ((event.target as HTMLElement).closest("a")) setDrawer(false); }}>
        <div className="sidebar-head">
          <Link href={`/${locale}`} className="brand" aria-label="Nazar">
            <span className="mark" aria-hidden="true"><NazarMark /></span><span className="brand-name">Nazar</span>
          </Link>
          <button className="icon-btn only-mobile" type="button" onClick={() => setDrawer(false)} aria-label={t.shell.closeMenu}><Icon name="close" /></button>
        </div>
        <label className="nav-search">
          <Icon name="search" size={15} />
          <span className="sr-only">{t.shell.filterNav}</span>
          <input type="search" value={filter} onChange={(event) => setFilter(event.target.value)} placeholder={t.shell.filterNav} autoComplete="off" />
        </label>
        <nav aria-label={t.shell.nav}>
          {!filter.trim() && <ul className="nav-main" role="list">{main.map((item) => {
            const zone = zoneOfPath(pathname), direct = item.href === pathname || (item.id !== "overview" && pathname.startsWith(item.href + "/"));
            // An entry of its own (Assets, SOC) wins over the module it also belongs to.
            const own = main.some((other) => !other.zone && other.href === pathname);
            const on = direct || (Boolean(item.zone) && item.zone === zone && !own);
            const inside = item.zone && zone === item.zone ? zones.find((entry) => entry.id === zone)?.groups ?? [] : [];
            return <li key={item.id}><Link className={`nav-link${item.zone ? ` zone-tab zone-${item.zone}` : ""}`} href={item.href!} aria-current={direct ? "page" : on ? "true" : undefined} title={item.label}>
              <Icon name={item.icon} /><span className="nav-label">{item.label}</span><Pending /></Link>
              {inside.length > 0 && !collapsed && <div className="nav-inside">{inside.map((group) => <div className="nav-group" key={group.id}><p className="nav-title">{group.label}</p>
                <ul role="list">{group.items.filter((entry) => entry.href !== item.href).map(renderItem)}</ul></div>)}</div>}</li>;
          })}</ul>}
          {visibleGroups.favoriteItems.length > 0 && (
            <div className="nav-group">
              <p className="nav-title">{t.shell.favorites}</p>
              <ul role="list">{visibleGroups.favoriteItems.map(renderItem)}</ul>
            </div>
          )}
          {visibleGroups.groups.map((group) => (
            <div className="nav-group" key={group.id}>
              <p className="nav-title">{group.label}</p>
              <ul role="list">{group.items.map(renderItem)}</ul>
            </div>
          ))}
          {visibleGroups.groups.length === 0 && visibleGroups.favoriteItems.length === 0 && <p className="muted small nav-empty">{t.shell.noMatches}</p>}
        </nav>
        {recentItems.length > 0 && (
          <details className="nav-recent">
            <summary>{t.shell.recent}</summary>
            <ul role="list">
              {recentItems.map((item) => (
                <li key={item.id}><Link className="nav-link" href={item.href as string}><Icon name={item.icon} /><span className="nav-label">{item.label}</span></Link></li>
              ))}
            </ul>
          </details>
        )}
        <button className="collapse-btn" type="button" onClick={toggleCollapsed} aria-pressed={collapsed}
          aria-label={collapsed ? t.shell.expand : t.shell.collapse}>
          <Icon name={collapsed ? "right" : "left"} /><span className="nav-label">{collapsed ? t.shell.expand : t.shell.collapse}</span>
        </button>
      </aside>
      {drawer && <button className="scrim" type="button" aria-label={t.shell.closeMenu} onClick={() => setDrawer(false)} />}

      <div className="workspace">
        <header className={`topbar ${account?.username ? "" : "signed-out"}`} role="banner">
          <button className="icon-btn only-mobile" type="button" onClick={() => setDrawer(true)} aria-label={t.shell.openMenu}><Icon name="menu" /></button>
          <button className="search-trigger" type="button" onClick={() => setPalette(true)} aria-haspopup="dialog" aria-keyshortcuts="Control+K Meta+K">
            <Icon name="search" size={16} /><span className="search-text">{t.shell.search}</span><kbd>Ctrl K</kbd>
          </button>
          <div className="topbar-spacer" />
          {!account?.username && <div className="prefs">
            <ModeSwitch locale={locale} mode={mode} onMode={chooseMode} />
            <LanguageSwitch locale={locale} path={pathname.replace(/^\/[a-z]{2}(?=\/|$)/, "")} />
          </div>}
          <div className="topbar-actions">
            <span className={`health ${health.api}`} role="status" title={health.detail}>
              <i aria-hidden="true" /><span className="health-text">{t.shell.health[health.api]}</span>
            </span>
            <NotificationCenter locale={locale} items={notifications} count={notificationCount} signedIn={Boolean(account?.username)} />
            <button className={`icon-btn ${copilot ? "on" : ""}`} type="button" aria-pressed={copilot} onClick={toggleCopilot}
              aria-label={t.copilot.title} title={t.copilot.title}><Icon name="bot" /></button>
            {canFullscreen && (
              <button className="icon-btn hide-small" type="button" aria-pressed={fullscreen} onClick={toggleFullscreen}
                aria-label={t.shell.fullscreen} title={t.shell.fullscreen}><Icon name="maximize" /></button>
            )}
            {!sessionChanging && <AccountMenu locale={locale} mode={mode} theme={theme} account={account} role={role} person={person} signOut={props.signOut}
              onTheme={chooseTheme} path={pathname.replace(/^\/[a-z]{2}(?=\/|$)/, "")} />}
          </div>
        </header>
        <div className="workspace-body">
          <main id="main" tabIndex={-1} className={`content mode-${mode}${zoneOfPath(pathname) ? ` in-zone zone-${zoneOfPath(pathname)}` : ""}`}>
            <Crumbs locale={locale} pathname={pathname} groups={groups} zones={zones} />
            {children}
          </main>
          {copilot && <CopilotPanel locale={locale} onClose={toggleCopilot} />}
        </div>
      </div>
      {palette && !sessionChanging && <CommandPalette scope={props.scope} locale={locale} mode={mode} theme={theme} items={items} onClose={() => setPalette(false)}
        onMode={account?.username ? undefined : chooseMode} onTheme={chooseTheme} onCopilot={() => { if (!copilot) toggleCopilot(); }} onFullscreen={canFullscreen ? toggleFullscreen : undefined} />}
    </div>
  );
}

function ModeSwitch({ locale, mode, onMode }: { locale: Locale; mode: Mode; onMode: (value: Mode) => void }) {
  const t = copy[locale];
  return (
    <div className="segmented" role="radiogroup" aria-label={t.shell.mode}>
      {modes.map((value) => (
        <button key={value} type="button" role="radio" aria-checked={mode === value} title={t.modes[value].hint} onClick={() => onMode(value)}>
          {t.modes[value].name}
        </button>
      ))}
    </div>
  );
}

const personCopy: Record<Locale, Record<"login" | "role" | "position" | "organization" | "branch" | "session" | "minutes" | "assigned", string>> = {
  uz: { login: "Login", role: "Rol", position: "Lavozim", organization: "Tashkilot", branch: "filial doirasida", session: "Sessiya", minutes: "{n} daqiqa", assigned: "Rol va interfeys rejimini administrator belgilaydi." },
  ru: { login: "Логин", role: "Роль", position: "Должность", organization: "Организация", branch: "в рамках филиала", session: "Сессия", minutes: "{n} минут", assigned: "Роль и режим интерфейса назначает администратор." },
  en: { login: "Username", role: "Role", position: "Position", organization: "Organization", branch: "branch scope", session: "Session", minutes: "{n} minutes", assigned: "The administrator assigns the role and the interface mode." },
};

/** The old page stays until the new one is ready; this thin line says the click was heard. */
function Pending() {
  const { pending } = useLinkStatus();
  return pending ? <span className="nav-pending" aria-hidden="true" /> : null;
}

/** One menu for everything about the person and the display: theme always, and on small screens also mode,
 * language and sign-out, so the top bar stays a single row on every screen. */
function AccountMenu({ locale, mode, theme, account, role, person, signOut, onTheme, path }: {
  locale: Locale; mode: Mode; theme: Theme; account: ShellProps["account"]; role: ShellProps["role"];
  person: ShellProps["person"]; signOut: ShellProps["signOut"]; onTheme: (value: Theme) => void; path: string;
}) {
  const t = copy[locale], p = personCopy[locale];
  const [open, setOpen] = useState(false);
  const close = useCallback(() => setOpen(false), []);
  const ref = useOutsideClose(open, close);
  if (!account?.username) return <Link className="btn primary" href={`/${locale}/sign-in`}>{t.shell.signIn}</Link>;
  return (
    <div className="popover-host account-host" ref={ref}>
      <button className="account-btn" type="button" aria-expanded={open} aria-haspopup="true" onClick={() => setOpen((value) => !value)}
        aria-label={`${t.shell.account}: ${account.username}`}>
        <span className="avatar" aria-hidden="true">{(person?.name ?? account.username).slice(0, 1).toUpperCase()}</span>
        <span className="who"><span className="username">{person?.name ?? account.username}</span>
          <small>{person ? `${person.role} · ${t.modes[mode].name}` : role ? t.shell.roles[role] : ""}</small></span>
        <Icon name="down" size={14} />
      </button>
      {open && (
        <div className="popover account-menu" role="dialog" aria-label={t.shell.account}>
          <p className="popover-title">{person?.name ?? account.username}</p>
          <dl className="who-card">
            <dt>{p.login}</dt><dd>{account.username}</dd>
            {person && <><dt>{p.role}</dt><dd>{person.role}</dd>{person.position && <><dt>{p.position}</dt><dd>{person.position}</dd></>}
              <dt>{p.organization}</dt><dd>{person.organization}{person.branch ? ` (${p.branch})` : ""}</dd></>}
            <dt>{t.shell.mode}</dt><dd title={t.modes[mode].hint}>{t.modes[mode].name}</dd>
            <dt>{p.session}</dt><dd>{p.minutes.replace("{n}", String(person?.minutes ?? 480))}</dd>
          </dl>
          <p className="muted small">{p.assigned}</p>
          <div className="menu-row"><span>{t.shell.language}</span><LanguageSwitch locale={locale} path={path} /></div>
          <label className="menu-row"><span>{t.shell.theme}</span>
            <select value={theme} onChange={(event) => onTheme(event.target.value as Theme)}>
              {themes.map((value) => <option key={value} value={value}>{t.themes[value]}</option>)}
            </select>
          </label>
          <Link className="menu-link" href={`/${locale}/account/password`}>{t.shell.changePassword}</Link>
          <Link className="menu-link" href={`/${locale}/account/telegram`}>Telegram</Link>
          <form action={signOut} className="menu-signout">
            <Submit label={t.shell.signOut} pending={t.shell.pending} className="btn" />
          </form>
        </div>
      )}
    </div>
  );
}

function NotificationCenter({ locale, items: rendered, count: renderedCount, signedIn }: {
  locale: Locale; items: ShellNotification[] | null; count: number; signedIn: boolean;
}) {
  const t = copy[locale].shell;
  const [open, setOpen] = useState(false);
  const close = useCallback(() => setOpen(false), []);
  const ref = useOutsideClose(open, close);
  // The list the server rendered, kept in step with the session and with the right to read alerts. When a page
  // announces that these alerts may no longer be shown (another session, or the alert list is refused), this
  // very list is hidden, names, identifiers and count alike. It stays hidden until the server sends a new one,
  // which is then the truth of the current session (null when the alert list cannot be read).
  const [revoked, setRevoked] = useState<{ list: ShellNotification[] | null } | null>(null);
  const [update, setUpdate] = useState<{ original: ShellNotification[] | null; items: ShellNotification[]; count: number } | null>(null);
  useEffect(() => onAlertsRevoked(() => {
    setRevoked({ list: rendered });
    setUpdate(null);
  }), [rendered]);
  useEffect(() => onAlertsUpdated(({ alerts, at, references }) => {
    const open = alerts.filter((row) => !row.resolvedAt);
    setRevoked(null);
    setUpdate({
      original: rendered, count: open.length,
      items: open.slice(0, 8).map((row) => ({
        id: row.id, reference: references?.[row.id], name: row.deviceName ?? "—", acknowledged: !!row.acknowledgedAt,
        age: row.openedAt ? copy[locale].dash.ago.replace("{age}", formatDuration(at - Date.parse(row.openedAt), copy[locale].units)) : "—",
      })),
    });
  }), [locale, rendered]);
  useEffect(() => onShellAlerts(({ now, count, alerts }) => {
    setRevoked(null);
    setUpdate({ original: rendered, count, items: alerts.map((row) => ({ id: row.id, reference: row.reference, name: row.name, acknowledged: row.acknowledged,
      age: copy[locale].dash.ago.replace("{age}", formatDuration(now - Date.parse(row.opened_at), copy[locale].units)) })) });
  }), [locale, rendered]);
  const hidden = revoked !== null && revoked.list === rendered;
  const current = update?.original === rendered ? update : null;
  const items = hidden ? null : current?.items ?? rendered;
  const count = hidden ? 0 : current?.count ?? renderedCount;
  return (
    <div className="popover-host" ref={ref} data-testid="notifications" data-revoked={hidden}>
      <button className="icon-btn" type="button" aria-expanded={open} aria-haspopup="true" onClick={() => setOpen((value) => !value)}
        aria-label={count ? `${t.notifications}: ${count}` : t.notifications} title={t.notifications}>
        <Icon name="bell" />{count > 0 && <span className="badge" aria-hidden="true">{count > 99 ? "99+" : count}</span>}
      </button>
      {open && (
        <div className="popover" role="dialog" aria-label={t.notifications}>
          <p className="popover-title">{t.notifications}</p>
          {items === null ? <p className="muted small" data-testid="notifications-unavailable">{signedIn ? t.notificationsUnavailable : t.notificationsSignedOut}</p>
            : items.length === 0 ? <p className="muted small">{t.notificationsEmpty}</p>
            : <ul role="list">{items.map((item) => (
              <li key={item.id}>
                <ScopedLink locale={locale} target="monitoring" reference={item.reference} alertId={item.id}>
                  <strong>{item.name}</strong>
                  <span className="muted small">{item.age}{item.acknowledged ? ` · ${t.acknowledged}` : ""}</span>
                </ScopedLink>
              </li>))}</ul>}
          <p className="muted small">{t.notificationsNote}</p>
        </div>
      )}
    </div>
  );
}

function CopilotPanel({ locale, onClose }: { locale: Locale; onClose: () => void }) {
  const t = copy[locale].copilot;
  return (
    <aside className="copilot" aria-label={t.title}>
      <header>
        <h2><Icon name="bot" /> {t.title}</h2>
        <span className="chip planned">{copy[locale].states.kind.planned}</span>
        <button className="icon-btn" type="button" onClick={onClose} aria-label={t.close}><Icon name="close" /></button>
      </header>
      <p>{t.status}</p>
      <h3>{t.providers}</h3>
      <ul className="kv" role="list">
        <li><span>{t.local}</span><b>{t.notConfigured}</b></li>
        <li><span>{t.external}</span><b>{t.disabled}</b></li>
        <li><span>{t.hybrid}</span><b>{t.planned}</b></li>
      </ul>
      <h3>{t.principles}</h3>
      <ul className="principles">
        {t.rules.map((rule) => <li key={rule}>{rule}</li>)}
      </ul>
      <h3>{t.labels}</h3>
      <dl className="labels">
        <dt>{t.observation}</dt><dd>{t.observationText}</dd>
        <dt>{t.hypothesis}</dt><dd>{t.hypothesisText}</dd>
        <dt>{t.recommendation}</dt><dd>{t.recommendationText}</dd>
      </dl>
    </aside>
  );
}

const discoverTitle: Record<Locale, string> = { uz: "Ma’lumotlar (30 kun)", ru: "Данные (30 дней)", en: "Data (30 days)" };
type Command = { id: string; group: string; label: string; hint?: string; run: () => void };

function CommandPalette({ scope, locale, mode, theme, items, onClose, onMode, onTheme, onCopilot, onFullscreen }: {
  scope: string; locale: Locale; mode: Mode; theme: Theme; items: ShellNavItem[]; onClose: () => void;
  onMode?: (mode: Mode) => void; onTheme: (theme: Theme) => void; onCopilot: () => void; onFullscreen?: () => void;
}) {
  const t = copy[locale];
  const router = useRouter();
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const [assets, setAssets] = useState<{ id: string; name: string; address: string }[]>([]);
  const [searching, setSearching] = useState(false);

  useEffect(() => { dialog.current?.showModal(); }, []);

  // Debounced, cancellable asset search through the same-origin proxy (the session cookie is httpOnly).
  useEffect(() => {
    const text = query.trim();
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (text.length < 2) { setAssets([]); setSearching(false); return; }
    const controller = new AbortController();
    setSearching(true);
    const timer = window.setTimeout(async () => {
      try {
        const response = await fetch(`/api/search?q=${encodeURIComponent(text)}`, {
          headers: { "X-Session-Scope": scope }, signal: controller.signal, cache: "no-store",
        });
        if (controller.signal.aborted) return;
        const received = response.headers.get("X-Session-Scope");
        if (response.status === 409 || (received && received !== scope)) {
          dialog.current?.close();
          document.body.hidden = true;
          window.location.replace(window.location.pathname);
          return;
        }
        const results = response.ok && received === scope ? await response.json() : [];
        if (!controller.signal.aborted) setAssets(results);
      } catch { /* aborted or offline: keep the last result */ }
      if (!controller.signal.aborted) setSearching(false);
    }, 220);
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [query, scope]);

  const [found, setFound] = useState<{ dataset: string; total: number | null }[]>([]);
  useEffect(() => {
    const text = query.trim();
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (text.length < 2) { setFound([]); return; }
    const stop = new AbortController();
    const timer = window.setTimeout(() => nz<{ groups: { dataset: string; total: number | null }[] }>(`/discover/universal?q=${encodeURIComponent(text)}`, { signal: stop.signal })
      .then((r) => setFound(r.groups.filter((g) => g.total)), () => undefined), 300);
    return () => { stop.abort(); window.clearTimeout(timer); };
  }, [query]);

  const go = useCallback((href: string) => { onClose(); router.push(href); }, [onClose, router]);
  const commands = useMemo<Command[]>(() => {
    const list: Command[] = [];
    for (const item of items) if (item.href) list.push({ id: `nav-${item.id}`, group: t.palette.pages, label: item.label, run: () => go(item.href as string) });
    if (onMode) for (const value of modes) if (value !== mode) list.push({ id: `mode-${value}`, group: t.palette.actions, label: `${t.palette.switchMode}: ${t.modes[value].name}`, run: () => { onMode(value); onClose(); } });
    for (const value of themes) if (value !== theme) list.push({ id: `theme-${value}`, group: t.palette.actions, label: `${t.palette.switchTheme}: ${t.themes[value]}`, run: () => { onTheme(value); onClose(); } });
    list.push({ id: "copilot", group: t.palette.actions, label: t.palette.openCopilot, run: () => { onCopilot(); onClose(); } });
    if (onFullscreen) list.push({ id: "fullscreen", group: t.palette.actions, label: t.shell.fullscreen, run: () => { onFullscreen(); onClose(); } });
    for (const asset of assets) list.push({ id: `asset-${asset.id}`, group: t.palette.devices, label: asset.name, hint: asset.address, run: () => go(`/${locale}/assets?asset=${asset.id}`) });
    for (const group of found) list.push({
      id: `found-${group.dataset}`, group: discoverTitle[locale], label: boardCopy[locale].datasets[group.dataset] ?? group.dataset, hint: String(group.total),
      run: () => go(group.dataset === "users" ? `/${locale}/settings/access` : group.dataset === "dashboards" ? `/${locale}/dashboards` : `/${locale}/discover?ds=${group.dataset}&t=30d&q=${encodeURIComponent(query.trim())}`),
    });
    return list;
  }, [items, found, query, assets, mode, theme, t, locale, go, onMode, onTheme, onCopilot, onFullscreen, onClose]);

  const needle = query.trim().toLowerCase();
  const shown = commands.filter((command) => command.group === t.palette.devices || command.group === discoverTitle[locale] || !needle || command.label.toLowerCase().includes(needle));
  const index = Math.min(cursor, Math.max(shown.length - 1, 0));

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (event.key === "ArrowDown") { event.preventDefault(); setCursor((index + 1) % Math.max(shown.length, 1)); }
    else if (event.key === "ArrowUp") { event.preventDefault(); setCursor((index - 1 + shown.length) % Math.max(shown.length, 1)); }
    else if (event.key === "Enter") { event.preventDefault(); shown[index]?.run(); }
  };

  let lastGroup = "";
  return (
    <dialog ref={dialog} className="palette" aria-label={t.palette.title} onClose={onClose} onCancel={onClose}
      onClick={(event) => { if (event.target === dialog.current) dialog.current?.close(); }}>
      <div className="palette-box" onKeyDown={onKeyDown}>
        <div className="palette-input">
          <Icon name="search" size={16} />
          <input autoFocus role="combobox" aria-expanded="true" aria-controls="palette-list" aria-autocomplete="list"
            aria-activedescendant={shown[index] ? `palette-${shown[index].id}` : undefined}
            aria-label={t.palette.title} placeholder={t.palette.placeholder} value={query}
            onChange={(event) => { setQuery(event.target.value); setCursor(0); }} />
          <kbd>Esc</kbd>
        </div>
        <ul id="palette-list" role="listbox" aria-label={t.palette.title}>
          {shown.map((command, position) => {
            const heading = command.group !== lastGroup ? command.group : null;
            lastGroup = command.group;
            return (
              <li key={command.id} role="presentation">
                {heading && <p className="palette-group" aria-hidden="true">{heading}</p>}
                <div id={`palette-${command.id}`} role="option" aria-selected={position === index} className={position === index ? "active" : ""}
                  onMouseMove={() => setCursor(position)} onClick={command.run}>
                  <span>{command.label}</span>{command.hint && <code>{command.hint}</code>}
                </div>
              </li>
            );
          })}
          {shown.length === 0 && <li role="presentation" className="muted small palette-empty">{searching ? t.palette.searching : t.palette.empty}</li>}
        </ul>
        <p className="palette-foot muted small">{t.palette.footer}</p>
      </div>
    </dialog>
  );
}

/** Where am I: Home › zone › page. Shown on every inner page, with one click back home. */
function Crumbs({ locale, pathname, groups, zones }: { locale: Locale; pathname: string; groups: ShellNavGroup[]; zones: ShellZone[] }) {
  const h = homeCopy[locale];
  const segment = pathname.split("/")[2] ?? "";
  if (!segment) return null;
  const zone = zones.find((entry) => entry.id === zoneOfPath(pathname));
  const hub = zone && zone.href === `/${locale}/${segment}`;
  const label = groups.flatMap((group) => group.items).find((item) => item.href === `/${locale}/${segment}`)?.label;
  return (
    <nav className="crumbs" aria-label={h.home}>
      <Link href={`/${locale}`} className="crumb-home"><Icon name="home" /> {h.home}</Link>
      {zone && <><span aria-hidden="true">›</span>
        {hub ? <span aria-current="page">{zone.label}</span> : <Link href={zone.href} className={`crumb-zone zone-${zone.id}`}>{zone.label}</Link>}</>}
      {!hub && label && <><span aria-hidden="true">›</span><span aria-current="page">{label}</span></>}
    </nav>
  );
}
