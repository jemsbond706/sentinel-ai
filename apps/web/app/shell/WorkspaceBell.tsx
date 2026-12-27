"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { boardCopy, reasonText } from "../boards/copy";
import { words, type Attention } from "../boards/types";
import type { Locale } from "../messages";
import { nz } from "../nz";
import { copy } from "../ui-copy";
import { wsHref, type WorkspaceId } from "../workspaces";
import { Icon } from "./Icon";

/** The bell of one workspace: its own ranked problems, never those of another workspace. */
export function WorkspaceBell({ locale, id }: { locale: Locale; id: WorkspaceId }) {
  const t = copy[locale].shell, c = boardCopy[locale];
  const [data, setData] = useState<Attention | null>(null);
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const stop = new AbortController();
    const load = () => { if (!document.hidden) void nz<Attention>(`/dashboards/attention?workspace=${id}`, { signal: stop.signal }).then(setData, () => undefined); };
    load();
    const timer = window.setInterval(load, 60_000);
    return () => { stop.abort(); window.clearInterval(timer); };
  }, [id]);
  useEffect(() => {
    if (!open) return;
    const close = (event: Event) => { if (event instanceof KeyboardEvent ? event.key === "Escape" : !root.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener("pointerdown", close); document.addEventListener("keydown", close);
    return () => { document.removeEventListener("pointerdown", close); document.removeEventListener("keydown", close); };
  }, [open]);
  const count = data?.items.length ?? 0;
  return <div className="popover-host" ref={root} data-testid="notifications">
    <button className="icon-btn" type="button" aria-expanded={open} aria-haspopup="true" onClick={() => setOpen(!open)} aria-label={count ? `${t.notifications}: ${count}` : t.notifications} title={t.notifications}>
      <Icon name="bell" />{count > 0 && <span className="badge" aria-hidden="true">{count}</span>}</button>
    {open && <div className="popover" role="dialog" aria-label={t.notifications}>
      <p className="popover-title">{t.notifications}</p>
      {!data ? <p className="muted small">{t.notificationsUnavailable}</p> : !count ? <p className="muted small">{c.attention.calm}</p>
        : <ul role="list">{data.items.map((item) => <li key={item.id}><Link href={wsHref(locale, id, `/dashboards/${item.id}`)} onClick={() => setOpen(false)}><strong>{words(item.name, locale)}</strong><span className="muted small">{reasonText(item.reasons[0], locale)}</span></Link></li>)}</ul>}
    </div>}
  </div>;
}
