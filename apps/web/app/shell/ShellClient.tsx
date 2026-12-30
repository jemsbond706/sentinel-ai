"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState, useTransition, type ReactNode } from "react";
import { LanguageSwitch, NazarMark } from "../chrome";
import { boardWorkspace, places, say, workspaceCookie, workspaceOf, wsHref, type PlaceId } from "../workspaces";
import { activeItem, shellWords, Sidebar } from "./Sidebar";
import { personalKey, WorkspaceContext } from "./workspace-context";
import { worst, type SearchFailure } from "./search-state";
import { useSearch } from "./use-search";
import { WorkspaceBell } from "./WorkspaceBell";
import type { Locale } from "../messages";
import { colorScheme, modeCookie, modes, rememberPreference, themeCookie, themes, type Mode, type Theme } from "../preferences";
import { savePreferences } from "../preferences-actions";
import { Submit } from "../submit";
import { copy } from "../ui-copy";
import { boardCopy } from "../boards/copy";
import { formatDuration } from "../metrics";
import { ScopedLink } from "../monitoring/ScopedLink";
import { announceShellAlerts, onShellAlerts, onAlertsUpdated, onAlertsRevoked, onSessionChanged } from "./alert-access";
import { Icon, type IconName } from "./Icon";

export type ShellNavItem = { id: string; icon: IconName; label: string; href?: string; planned?: boolean };
export type ShellNavGroup = { id: string; label: string; items: ShellNavItem[] };
export type ShellMenu = { top: ShellNavItem[]; groups: ShellNavGroup[]; bottom: ShellNavItem[] };
export type ShellNotification = { reference?: string; id: string; name: string; age: string; acknowledged: boolean };
export type ShellProps = {
  scope: string;
  menus: Partial<Record<PlaceId, ShellMenu>>; remembered: PlaceId | null;
  person: { name: string; role: string; position: string; organization: string; minutes: number | null; expires: string | null; branch: boolean; simulated: boolean } | null;
  locale: Locale; mode: Mode; theme: Theme;
  account: { username?: string; unavailable?: boolean; platform_operator?: boolean; password_change_required?: boolean; mfa_setup_required?: boolean } | null;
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
  const { locale, mode, theme, menus, remembered, account, role, health: rendered, notifications, notificationCount, children, person, scope } = props;
  const t = copy[locale];
  const pathname = usePathname();
  const query = useSearchParams();
  const router = useRouter();
  // The workspace a person is in: the address decides, otherwise the last one used. Adjusted while rendering, so
  // no frame shows the menu of one workspace around a page of another.
  const [last, setLast] = useState<PlaceId | null>(remembered);
  const located = workspaceOf(pathname, query.get("ws"), last);
  const choosing = pathname === `/${locale}` && query.get("view") !== "zones" && Boolean(account?.username) && Object.keys(menus).length > 0;
  const refused = located !== null && !menus[located];
  const ws = located ?? (Object.keys(menus)[0] as PlaceId | undefined) ?? null;
  if (located && located !== last && !refused) setLast(located);
  const context = useMemo(() => ({ id: choosing ? null : ws, user: account?.username ?? "", simulated: Boolean(person?.simulated) }), [choosing, ws, account?.username, person?.simulated]);
  const menu = ws ? menus[ws] : undefined;
  // The command center has no dashboards: its id never reaches the bell or the search of a dashboard workspace.
  const board = boardWorkspace(ws);
  const [, startTransition] = useTransition();
  const [drawer, setDrawer] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [copilot, setCopilot] = useState(false);
  const [palette, setPalette] = useState(false);
  const [fullscreen, setFullscreen] = useState(false);
  const [canFullscreen, setCanFullscreen] = useState(false);

  // A signed-in person comes back to the dashboard they last had open in this workspace (used by the selection page).
  useEffect(() => {
    if (choosing || refused || !ws) return;
    if (ws !== "command") rememberPreference(workspaceCookie, ws); // the cookie names one of the four workspaces only
    const board = decodeURIComponent(pathname).match(/\/dashboards\/(tpl:[a-z-]+|[0-9a-f-]{36})$/);
    if (board) store.write(personalKey("last", context), `/dashboards/${board[1]}`);
    else if (pathname === `/${locale}${places[ws].path}`) store.write(personalKey("last", context), null);
  }, [choosing, refused, ws, pathname, locale, context]);

  const [previousAccount, setPreviousAccount] = useState<ShellProps["account"]>(null);
  // The shell outlives the pages, so its live facts are refreshed here and not by navigation.
  const [health, setHealth] = useState(rendered);
  useEffect(() => {
    if (!account?.username) return;
    const timer = window.setInterval(async () => {
      if (document.hidden) return;
      try {
        const response = await fetch("/api/shell", { headers: { "X-Session-Scope": scope }, cache: "no-store" });
        // The browser is signed in as someone else now: start over instead of mixing two people's screens.
        // The monitoring centre does this itself, block by block, and refreshes the shell with it.
        if (response.status === 409) {
          setPalette(false); setPreviousAccount(account);
          if (!document.querySelector('[data-testid="mon-center"]')) window.location.reload();
          return;
        }
        if (!response.ok) throw new Error();
        const got = await response.json();
        setHealth({ api: got.api, detail: got.down.join(", ") || copy[locale].shell.healthDetailUp });
        if (got.alerts) announceShellAlerts({ now: got.now, count: got.count, alerts: got.alerts });
      } catch { setHealth({ api: "down", detail: copy[locale].shell.healthDetailDown }); }
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [account, scope, locale]);

  // A one-time password, or a missing second factor where the policy asks for one, only opens the account page; the API refuses every other request until it is changed.
  useEffect(() => onSessionChanged(() => { setPalette(false); setPreviousAccount(account); }), [account]);
  const sessionChanging = account !== null && previousAccount === account;
  const mustChange = Boolean(account?.password_change_required || account?.mfa_setup_required);
  useEffect(() => {
    if (mustChange && !pathname.endsWith("/account/password")) router.replace(`/${locale}/account/password`);
  }, [mustChange, pathname, router, locale]);

  // Client-only preferences are read after mount so server and client markup match on first render.
  useEffect(() => {
    /* eslint-disable react-hooks/set-state-in-effect */
    setCopilot(store.read("sentinel.copilot", false));
    setCanFullscreen(Boolean(document.documentElement.requestFullscreen));
    /* eslint-enable react-hooks/set-state-in-effect */
  }, []);

  const sidebarKey = personalKey("sidebar", context);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setCollapsed(store.read(sidebarKey, false));
  }, [sidebarKey]);
  const items = useMemo(() => (menu ? [...menu.top, ...menu.groups.flatMap((group) => group.items), ...menu.bottom] : []), [menu]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") { event.preventDefault(); setPalette(true); }
    };
    const onFullscreen = () => setFullscreen(Boolean(document.fullscreenElement));
    window.addEventListener("keydown", onKey);
    document.addEventListener("fullscreenchange", onFullscreen);
    return () => { window.removeEventListener("keydown", onKey); document.removeEventListener("fullscreenchange", onFullscreen); };
  }, []);

  // Favourites and recent pages belong to one person in one workspace; ids of entries the role lost are ignored.
  const starsKey = personalKey("stars", context), recentKey = personalKey("recent", context);
  const [personal, setPersonal] = useState<{ starred: string[]; recent: string[] }>({ starred: [], recent: [] });
  const active = activeItem(items, pathname, query);
  useEffect(() => {
    if (choosing) return;
    const before = store.read<string[]>(recentKey, []);
    const recent = active ? [active, ...before.filter((id) => id !== active)].slice(0, 5) : before;
    if (active) store.write(recentKey, recent);
    // eslint-disable-next-line react-hooks/set-state-in-effect -- browser-only preference of the workspace just entered
    setPersonal({ starred: store.read(starsKey, []), recent });
  }, [active, choosing, recentKey, starsKey]);
  const star = (id: string) => setPersonal((current) => {
    const starred = current.starred.includes(id) ? current.starred.filter((entry) => entry !== id) : [...current.starred, id];
    store.write(starsKey, starred);
    return { ...current, starred };
  });
  const toggleCollapsed = () => setCollapsed((value) => { store.write(sidebarKey, !value); return !value; });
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

  const w = shellWords[locale];
  const signed = Boolean(account?.username);
  const live = <span className={`health ${health.api}`} role="status" title={health.detail}><i aria-hidden="true" /><span className="health-text">{choosing ? w[health.api === "up" ? "active" : health.api] : t.shell.health[health.api]}</span></span>;
  const accountMenu = !sessionChanging && <AccountMenu locale={locale} mode={mode} theme={theme} account={account} role={role} person={person} signOut={props.signOut}
    onTheme={chooseTheme} path={pathname.replace(/^\/[a-z]{2}(?=\/|$)/, "")} />;
  return (
    <WorkspaceContext value={context}>
    <div className={`app ${choosing ? "is-choosing" : ""} ${collapsed ? "is-collapsed" : ""} ${drawer ? "drawer-open" : ""} ${copilot && !choosing ? "copilot-open" : ""}`}
      data-zone={context.id ?? undefined}>
      <a className="skip" href="#main">{t.shell.skip}</a>
      <header className={`topbar ${signed ? "" : "signed-out"}`} role="banner">
        {!choosing && <button className="icon-btn only-mobile" type="button" onClick={() => setDrawer(true)} aria-label={t.shell.openMenu}><Icon name="menu" /></button>}
        <Link href={`/${locale}`} className="brand" aria-label="NAZAR"><span className="mark" aria-hidden="true"><NazarMark /></span><span className="brand-name">NAZAR</span></Link>
        {!choosing && <button className="search-trigger" type="button" onClick={() => setPalette(true)} aria-haspopup="dialog" aria-keyshortcuts="Control+K Meta+K">
          <Icon name="search" size={18} /><span className="search-text">{w.search}</span><kbd>Ctrl K</kbd>
        </button>}
        <div className="topbar-spacer" />
        {!signed && <div className="prefs">
          <ModeSwitch locale={locale} mode={mode} onMode={chooseMode} />
          <LanguageSwitch locale={locale} path={pathname.replace(/^\/[a-z]{2}(?=\/|$)/, "")} />
        </div>}
        <div className="topbar-actions">
          {live}
          {!choosing && (ws === "system" || !signed ? <NotificationCenter locale={locale} items={notifications} count={notificationCount} signedIn={signed} />
            : board && <WorkspaceBell key={board} locale={locale} id={board} />)}
          {!choosing && (ws === "ai" || !signed) && <button className={`icon-btn ${copilot ? "on" : ""}`} type="button" aria-pressed={copilot} onClick={toggleCopilot}
            aria-label={t.copilot.title} title={t.copilot.title}><Icon name="bot" /></button>}
          {!choosing && canFullscreen && (
            <button className="icon-btn hide-small" type="button" aria-pressed={fullscreen} onClick={toggleFullscreen}
              aria-label={t.shell.fullscreen} title={t.shell.fullscreen}><Icon name="maximize" /></button>
          )}
          {accountMenu}
        </div>
      </header>
      {!choosing && ws && menu && <Sidebar locale={locale} id={ws} menu={menu} starred={personal.starred} recent={personal.recent} onStar={star} collapsed={collapsed} onCollapse={toggleCollapsed} onClose={() => setDrawer(false)} />}
      {drawer && <button className="scrim" type="button" aria-label={t.shell.closeMenu} onClick={() => setDrawer(false)} />}
      <div className="workspace-body">
        <main id="main" tabIndex={-1} className={`content mode-${mode}${choosing ? " choosing" : ws ? ` in-zone zone-${ws}` : ""}`}>
          {!choosing && ws && <Crumbs locale={locale} id={ws} pathname={pathname} query={query} items={items} />}
          {refused ? <div className="nz-state" role="alert"><Icon name="shield" size={22} /><h1 className="nz-title">{w.noAccess}</h1><p>{w.noAccessText}</p><Link className="btn" href={`/${locale}`}>{w.back}</Link></div> : children}
        </main>
        {copilot && !choosing && (ws === "ai" || !signed) && <CopilotPanel locale={locale} onClose={toggleCopilot} />}
      </div>
      {palette && !sessionChanging && <CommandPalette marked={personal.starred} recent={personal.recent} scope={props.scope} locale={locale} ws={ws} mode={mode} theme={theme} items={items} onClose={() => setPalette(false)}
        onMode={signed ? undefined : chooseMode} onTheme={chooseTheme} onCopilot={ws === "ai" || !signed ? () => { if (!copilot) toggleCopilot(); } : undefined} onFullscreen={canFullscreen ? toggleFullscreen : undefined} />}
    </div>
    </WorkspaceContext>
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

const platformWord: Record<Locale, string> = { uz: "Platforma boshqaruvi", ru: "Управление платформой", en: "Platform administration" };
const initials = (name: string) => name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((part) => part[0]).join("").toUpperCase();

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
        <span className="avatar" aria-hidden="true">{initials(person?.name ?? account.username)}</span>
        <span className="who"><span className="username">{person?.name ?? account.username}</span>
          <small>{person ? person.role : role ? t.shell.roles[role] : ""}</small></span>
        <Icon name="down" size={14} />
      </button>
      {open && (
        <div className="popover account-menu" role="dialog" aria-label={t.shell.account} onClick={(event) => { if ((event.target as HTMLElement).closest("a")) close(); }}>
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
          {account.platform_operator && <Link className="menu-link" href={`/${locale}/platform`}>{platformWord[locale]}</Link>}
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

const searchWords: Record<Locale, Record<SearchFailure | "retry", string>> = {
  uz: { network: "Server bilan aloqa yo‘q. Internetni tekshiring.", timeout: "Javob kechikdi.", signed_out: "Sessiya tugagan. Qayta kiring.", forbidden: "Bu qidiruvga ruxsatingiz yo‘q.", unavailable: "Qidiruv xizmati hozir ishlamayapti.", invalid: "Qidiruvdan noto‘g‘ri javob keldi.", retry: "Qayta urinish" },
  ru: { network: "Нет связи с сервером. Проверьте интернет.", timeout: "Ответ не пришёл вовремя.", signed_out: "Сессия завершена. Войдите снова.", forbidden: "У вас нет прав на этот поиск.", unavailable: "Служба поиска сейчас недоступна.", invalid: "Поиск вернул некорректный ответ.", retry: "Повторить" },
  en: { network: "No connection to the server. Check your network.", timeout: "The answer took too long.", signed_out: "Your session has ended. Sign in again.", forbidden: "You are not allowed to run this search.", unavailable: "The search service is not available right now.", invalid: "The search returned an unusable answer.", retry: "Retry" },
};
const discoverTitle: Record<Locale, string> = { uz: "Ma’lumotlar (30 kun)", ru: "Данные (30 дней)", en: "Data (30 days)" };
type Command = { id: string; group: string; label: string; hint?: string; run: () => void };

function CommandPalette({ marked, recent, scope, locale, ws, mode, theme, items, onClose, onMode, onTheme, onCopilot, onFullscreen }: {
  marked: string[]; recent: string[]; scope: string; locale: Locale; ws: PlaceId | null; mode: Mode; theme: Theme; items: ShellNavItem[]; onClose: () => void;
  onMode?: (mode: Mode) => void; onTheme: (theme: Theme) => void; onCopilot?: () => void; onFullscreen?: () => void;
}) {
  const t = copy[locale];
  const router = useRouter();
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  useEffect(() => { dialog.current?.showModal(); }, []);

  // The browser is signed in as someone else now: close at once and start over with nothing of the old screen.
  const leave = useCallback(() => {
    dialog.current?.close();
    document.body.hidden = true;
    window.location.replace(window.location.pathname);
  }, []);
  const search = useSearch(scope, boardWorkspace(ws), query, leave);
  const assets = search.assets.rows, found = search.data.rows;
  const searching = search.assets.status === "searching" || search.data.status === "searching";
  const failure = worst([search.assets, search.data]);

  const go = useCallback((href: string) => { onClose(); router.push(href); }, [onClose, router]);
  const commands = useMemo<Command[]>(() => {
    const at = (href: string) => (ws ? wsHref(locale, ws, href) : `/${locale}${href}`);
    const list: Command[] = [];
    // Before anything is typed: this person's favourites and recent pages of this workspace.
    if (!query.trim()) for (const [key, title, chosen] of [["star", t.shell.favorites, marked], ["last", t.shell.recent, recent]] as const) for (const id of chosen) {
      const item = items.find((entry) => entry.id === id);
      if (item?.href) list.push({ id: `${key}-${id}`, group: title, label: item.label, run: () => go(item.href as string) });
    }
    for (const item of items) if (item.href) list.push({ id: `nav-${item.id}`, group: t.palette.pages, label: item.label, run: () => go(item.href as string) });
    if (onMode) for (const value of modes) if (value !== mode) list.push({ id: `mode-${value}`, group: t.palette.actions, label: `${t.palette.switchMode}: ${t.modes[value].name}`, run: () => { onMode(value); onClose(); } });
    for (const value of themes) if (value !== theme) list.push({ id: `theme-${value}`, group: t.palette.actions, label: `${t.palette.switchTheme}: ${t.themes[value]}`, run: () => { onTheme(value); onClose(); } });
    if (onCopilot) list.push({ id: "copilot", group: t.palette.actions, label: t.palette.openCopilot, run: () => { onCopilot(); onClose(); } });
    if (onFullscreen) list.push({ id: "fullscreen", group: t.palette.actions, label: t.shell.fullscreen, run: () => { onFullscreen(); onClose(); } });
    for (const asset of assets) list.push({ id: `asset-${asset.id}`, group: t.palette.devices, label: asset.name, hint: asset.address, run: () => go(at(`/assets?asset=${asset.id}`)) });
    for (const group of found) list.push({
      id: `found-${group.dataset}`, group: discoverTitle[locale], label: boardCopy[locale].datasets[group.dataset] ?? group.dataset, hint: String(group.total),
      run: () => go(at(group.dataset === "users" ? "/settings/access" : group.dataset === "dashboards" ? "/dashboards" : `/discover?ds=${group.dataset}&t=30d&q=${encodeURIComponent(query.trim())}`)),
    });
    return list;
  }, [marked, recent, ws, items, found, query, assets, mode, theme, t, locale, go, onMode, onTheme, onCopilot, onFullscreen, onClose]);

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
          {shown.length === 0 && !searching && !failure && <li role="presentation" className="muted small palette-empty">{t.palette.empty}</li>}
        </ul>
        {(searching || failure) && <div className={`palette-state${failure && !searching ? " failed" : ""}`} role="status" data-state={searching ? "searching" : failure}>
          <span>{searching ? t.palette.searching : searchWords[locale][failure!]}</span>
          {!searching && failure === "signed_out" && <Link href={`/${locale}/sign-in`}>{t.shell.signIn}</Link>}
          {!searching && failure !== "signed_out" && failure !== "forbidden" && <button type="button" className="btn small" onClick={search.retry}>{searchWords[locale].retry}</button>}
        </div>}
        <p className="palette-foot muted small">{t.palette.footer}</p>
      </div>
    </dialog>
  );
}

/** Where am I inside this workspace: workspace › page. */
function Crumbs({ locale, id, pathname, query, items }: { locale: Locale; id: PlaceId; pathname: string; query: URLSearchParams; items: ShellNavItem[] }) {
  if (!pathname.split("/")[2]) return null;
  const workspaces = places, home = `/${locale}${workspaces[id].path}`;
  const label = items.find((item) => item.id === activeItem(items, pathname, query))?.label;
  return (
    <nav className="crumbs" aria-label={say(workspaces[id].name, locale)}>
      <Link href={home} className="crumb-zone"><Icon name={workspaces[id].icon} /> {say(workspaces[id].name, locale)}</Link>
      {label && <><span aria-hidden="true">/</span><span aria-current="page">{label}</span></>}
    </nav>
  );
}
