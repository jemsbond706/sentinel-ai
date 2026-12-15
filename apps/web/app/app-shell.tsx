import Link from "next/link";
import type { ReactNode } from "react";
import { Brand, LanguageSwitch } from "./chrome";
import { nav } from "./live-copy";
import { messages, type Locale } from "./messages";
import { currentSession, signOut } from "./session";
import { Submit } from "./submit";

export type Area =
  | "overview" | "assets" | "topology" | "monitoring" | "logs" | "connect" | "integrations";

const paths: Record<Area, string> = {
  overview: "", assets: "/assets", topology: "/topology", monitoring: "/monitoring",
  logs: "/logs", connect: "/connect", integrations: "/integrations",
};

const icons: Record<Area, ReactNode> = {
  overview: <path d="M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z" />,
  assets: <path d="M4 5h16v5H4zM4 14h16v5H4zM7 7.5h.01M7 16.5h.01" />,
  topology: <path d="M12 3v5M12 8l-6 6M12 8l6 6M4 14h4v4H4zM16 14h4v4h-4zM10 3h4v4h-4z" />,
  monitoring: <path d="M3 12h4l2-6 4 12 2-6h6" />,
  logs: <path d="M5 4h14v16H5zM8 8h8M8 12h8M8 16h5" />,
  connect: <path d="M9 7V3M15 7V3M7 7h10v4a5 5 0 0 1-10 0zM12 16v5" />,
  integrations: <path d="M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM17 14v6M14 17h6" />,
};

function Icon({ area }: { area: Area }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className="nav-icon" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">{icons[area]}</svg>
  );
}

export async function AppShell({ locale, area, title, intro, actions, children }: {
  locale: Locale; area: Area; title: string; intro?: ReactNode; actions?: ReactNode; children: ReactNode;
}) {
  const t = nav[locale];
  const m = messages[locale];
  const account = await currentSession();
  const groups: [string, Area[]][] = [
    [t.section, ["overview", "assets", "topology", "monitoring", "logs"]],
    [t.setup, ["connect", "integrations"]],
  ];
  return (
    <div className="shell">
      <a className="skip" href="#main">{m.skip}</a>
      <aside className="rail">
        <Link href={`/${locale}`} className="rail-brand"><Brand /></Link>
        <nav aria-label={m.nav}>
          {groups.map(([label, areas]) => (
            <div className="nav-group" key={label}>
              <span className="nav-label">{label}</span>
              {areas.map((item) => (
                <Link key={item} href={`/${locale}${paths[item]}`} aria-current={item === area ? "page" : undefined}>
                  <Icon area={item} />{t[item]}
                </Link>
              ))}
            </div>
          ))}
        </nav>
      </aside>
      <main id="main" tabIndex={-1}>
        <div className="toolbar">
          <LanguageSwitch locale={locale} path={paths[area]} />
          {account?.username ? (
            <form action={signOut.bind(null, locale)} className="account">
              <span className="avatar" aria-hidden="true">{account.username.slice(0, 1).toUpperCase()}</span>
              <span className="username">{account.username}</span>
              <Submit label={t.signOut} pending={m.pending} />
            </form>
          ) : <Link className="button" href={`/${locale}/sign-in`}>{t.signIn}</Link>}
        </div>
        {account?.unavailable && <p className="error" role="alert">{m.unavailable}</p>}
        <header className="page-head" id="overview">
          <div>
            <h1>{title}</h1>
            {intro && <p>{intro}</p>}
          </div>
          {actions && <div className="page-actions">{actions}</div>}
        </header>
        {children}
      </main>
    </div>
  );
}
