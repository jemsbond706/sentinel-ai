"use client";

import Link from "next/link";
import { WorkspaceArt } from "./illustrations";
import type { Locale } from "./messages";
import { rememberPreference } from "./preferences";
import { shellWords } from "./shell/Sidebar";
import { say, workspaceCookie, workspaces, wsHref, type WorkspaceId } from "./workspaces";
import { useRouter } from "next/navigation";

/** First page after sign-in: up to four large cards. The whole card is the link; there is nothing else to read. */
export function WorkspaceSelect({ locale, ids, user, home }: { locale: Locale; ids: WorkspaceId[]; user: string; home: { id: string; board: string } | null }) {
  const w = shellWords[locale], router = useRouter();
  const enter = (event: React.MouseEvent, id: WorkspaceId) => {
    rememberPreference(workspaceCookie, id);
    if (event.metaKey || event.ctrlKey || event.shiftKey) return;
    // Back to the dashboard this person last had open here; a dashboard that is gone opens the main one instead.
    let last: string | null = home?.id === id ? `/dashboards/${home.board}` : null;
    try { const kept = window.localStorage.getItem(`nazar.last.${user}.${id}`); if (kept !== null) last = JSON.parse(kept); } catch { /* first visit */ }
    if (typeof last === "string" && /^\/dashboards\/(tpl:[a-z-]+|[0-9a-f-]{36})$/.test(last)) { event.preventDefault(); router.push(wsHref(locale, id, last)); }
  };
  return <div className="ws-select">
    <header><h1>{w.choose}</h1><p>{ids.length ? w.chooseText : w.none}</p></header>
    <ul role="list">{ids.map((id) => <li key={id}><Link href={`/${locale}${workspaces[id].path}`} className={`ws-card ws-${id}`} onClick={(event) => enter(event, id)}>
      <span className="ws-text"><strong>{say(workspaces[id].name, locale)}</strong><span>{say(workspaces[id].text, locale)}</span></span><WorkspaceArt id={id} /></Link></li>)}</ul>
  </div>;
}
