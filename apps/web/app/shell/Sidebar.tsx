"use client";

import Link, { useLinkStatus } from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import type { Locale } from "../messages";
import { copy } from "../ui-copy";
import { say, workspaces, type WorkspaceId } from "../workspaces";
import { Icon } from "./Icon";
import { personalKey, useWorkspace } from "./workspace-context";
import type { ShellMenu, ShellNavItem } from "./ShellClient";

export const shellWords: Record<Locale, Record<"back" | "choose" | "chooseText" | "active" | "degraded" | "down" | "noAccess" | "noAccessText" | "none" | "search", string>> = {
  uz: { back: "Yo‘nalishlarga qaytish", choose: "Yo‘nalishni tanlang", chooseText: "Har bir bo‘lim o‘z menyusi va dashboardiga ega.", active: "Tizim faol", degraded: "Qisman ishlayapti", down: "Tizim javob bermayapti", noAccess: "Bu yo‘nalishga ruxsatingiz yo‘q", noAccessText: "Kerak bo‘lsa, administratorga murojaat qiling.", none: "Sizga hali birorta yo‘nalish ochilmagan. Administratorga murojaat qiling.", search: "IP, log yoki incidentni qidiring" },
  ru: { back: "К выбору направления", choose: "Выберите направление", chooseText: "У каждого раздела своё меню и свои дашборды.", active: "Система работает", degraded: "Работает частично", down: "Система не отвечает", noAccess: "Нет доступа к этому направлению", noAccessText: "При необходимости обратитесь к администратору.", none: "Вам пока не открыто ни одного направления. Обратитесь к администратору.", search: "Поиск по IP, журналам и инцидентам" },
  en: { back: "Back to workspaces", choose: "Choose a workspace", chooseText: "Each one has its own menu and dashboards.", active: "System is up", degraded: "Partly working", down: "System does not answer", noAccess: "You have no access to this workspace", noAccessText: "Ask an administrator if you need it.", none: "No workspace is open to you yet. Ask an administrator.", search: "Search an IP, log or incident" },
};

function Pending() {
  const { pending } = useLinkStatus();
  return pending ? <span className="nav-pending" aria-hidden="true" /> : null;
}

/** The most specific entry that the address matches; a prepared question counts only with the same question. */
export function activeItem(items: ShellNavItem[], pathname: string, query: URLSearchParams): string | null {
  let best: { id: string; score: number } | null = null;
  for (const item of items) {
    if (!item.href || item.href.includes("#")) continue;
    const [path, search] = decodeURIComponent(item.href).split("?");
    const here = decodeURIComponent(pathname);
    const wanted = [...new URLSearchParams(search)].filter(([key]) => key !== "ws");
    if (!wanted.every(([key, value]) => query.get(key) === value)) continue;
    const score = path === here ? 1000 + wanted.length : here.startsWith(path + "/") ? path.length : 0;
    if (score && (!best || score > best.score)) best = { id: item.id, score };
  }
  return best?.id ?? null;
}

/** Menu of one workspace only. Other workspaces are reached through the selection page. */
export function Sidebar({ locale, id, menu, collapsed, starred, recent, onStar, onCollapse, onClose }: { locale: Locale; id: WorkspaceId; menu: ShellMenu; collapsed: boolean; starred: string[]; recent: string[]; onStar: (id: string) => void; onCollapse: () => void; onClose: () => void }) {
  const t = copy[locale].shell, w = shellWords[locale], ws = workspaces[id];
  const pathname = usePathname(), query = useSearchParams();
  const context = useWorkspace(), key = personalKey("groups", context);
  const [open, setOpen] = useState<string[]>([]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- browser-only preference, read after hydration
    try { setOpen(JSON.parse(window.localStorage.getItem(key) ?? "[]")); } catch { setOpen([]); }
  }, [key]);
  const every = [...menu.top, ...menu.groups.flatMap((g) => g.items), ...menu.bottom];
  const active = activeItem(every, pathname, query);
  const pick = (list: string[]) => list.flatMap((entry) => every.find((item) => item.id === entry) ?? []);
  const toggle = (group: string, on: boolean) => {
    const next = on ? [...new Set([...open, group])] : open.filter((g) => g !== group);
    setOpen(next);
    try { window.localStorage.setItem(key, JSON.stringify(next)); } catch { /* not kept */ }
  };
  const item = (entry: ShellNavItem) => <li key={entry.id} className="nav-item"><Link className="nav-link" href={entry.href!} aria-current={active === entry.id ? "page" : undefined} title={collapsed ? entry.label : undefined}>
    <Icon name={entry.icon} size={20} /><span className="nav-label">{entry.label}</span>{entry.planned && <span className="chip planned">{copy[locale].states.kind.planned}</span>}<Pending /></Link>
    <button className={`star ${starred.includes(entry.id) ? "on" : ""}`} type="button" aria-pressed={starred.includes(entry.id)} aria-label={`${starred.includes(entry.id) ? t.unfavorite : t.favorite}: ${entry.label}`} onClick={() => onStar(entry.id)}><Icon name="star" size={14} /></button></li>;
  // Copies of entries above: marked with a different key and never announced as the current page twice.
  const short = (entry: ShellNavItem) => <li key={entry.id}><Link className="nav-link" href={entry.href!}><Icon name={entry.icon} size={16} /><span className="nav-label">{entry.label}</span></Link></li>;
  return <aside className="sidebar" aria-label={t.sidebar} onClick={(event) => { if ((event.target as HTMLElement).closest("a")) onClose(); }}>
    <Link className="nav-back" href={`/${locale}`} title={w.back}><Icon name="back" size={18} /><span className="nav-label">{w.back}</span></Link>
    <p className="ws-name" title={say(ws.name, locale)}><Icon name={ws.icon} size={28} /><span className="nav-label">{say(ws.name, locale)}</span></p>
    <nav aria-label={t.nav}>
      <ul role="list">{menu.top.map(item)}</ul>
      <ul role="list">{menu.bottom.map(item)}</ul>
      {([["starred", t.favorites, pick(starred)], ["recent", t.recent, pick(recent)]] as const).map(([group, label, list]) => list.length > 0 && <details key={group} className="nav-fold" data-fold={group} open={open.includes(group)}>
        <summary onClick={(event) => { event.preventDefault(); toggle(group, !open.includes(group)); }}><span className="nav-label">{label}</span><Icon name="down" size={14} /></summary><ul role="list">{list.map(short)}</ul></details>)}
      {menu.groups.map((group) => {
        const inside = group.items.some((entry) => entry.id === active), shown = open.includes(group.id) || inside;
        return <details key={group.id} className="nav-fold" open={shown}><summary onClick={(event) => { event.preventDefault(); toggle(group.id, !shown); }}><span className="nav-label">{group.label}</span><Icon name="down" size={14} /></summary>
          <ul role="list">{group.items.map(item)}</ul></details>;
      })}
    </nav>
    <button className="collapse-btn" type="button" onClick={onCollapse} aria-pressed={collapsed} aria-label={collapsed ? t.expand : t.collapse}><Icon name={collapsed ? "right" : "left"} /><span className="nav-label">{collapsed ? t.expand : t.collapse}</span></button>
  </aside>;
}
