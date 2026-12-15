"use client";

import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { logCategories, logLevels, logsCopy, type LogEvent, type LogLevel, type LogStats } from "./logs-copy";
import type { Locale } from "./messages";

const POLL_MS = 3000;
const DEFAULT_LEVELS: LogLevel[] = ["info", "warning", "error", "security"];

function size(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function LiveLog({ locale, initial, initialStats }: { locale: Locale; initial: LogEvent[]; initialStats: LogStats | null }) {
  const t = logsCopy[locale];
  const router = useRouter();
  const [events, setEvents] = useState(initial);
  const [stats, setStats] = useState(initialStats);
  const [live, setLive] = useState(true);
  const [debug, setDebug] = useState(false);
  const [level, setLevel] = useState<LogLevel | "">("");
  const [category, setCategory] = useState("");
  const [query, setQuery] = useState("");
  const [failed, setFailed] = useState(false);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const seen = useRef(new Set(initial.map((e) => e.id)));
  const format = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "medium" });

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = async () => {
      const params = new URLSearchParams();
      for (const value of level ? [level] : debug ? [...DEFAULT_LEVELS, "debug"] : DEFAULT_LEVELS) params.append("level", value);
      if (category) params.set("category", category);
      if (query.trim()) params.set("q", query.trim());
      try {
        const response = await fetch(`/api/activity?${params}`, { cache: "no-store" });
        if (response.status === 401) { router.push(`/${locale}/sign-in`); return; }
        if (!response.ok) throw new Error(String(response.status));
        const body = (await response.json()) as { events: LogEvent[]; stats: LogStats };
        if (cancelled) return;
        const added = body.events.filter((e) => !seen.current.has(e.id)).map((e) => e.id);
        for (const id of added) seen.current.add(id);
        setFresh(new Set(added));
        setEvents(body.events);
        setStats(body.stats);
        setFailed(false);
      } catch {
        if (!cancelled) setFailed(true);
      }
      if (!cancelled && live) timer = setTimeout(load, POLL_MS);
    };
    const debounce = setTimeout(load, 250);
    return () => { cancelled = true; clearTimeout(debounce); if (timer) clearTimeout(timer); };
  }, [live, debug, level, category, query, locale, router]);

  return (
    <section className="panel inventory-panel log-panel" aria-labelledby="log-title">
      <div className="log-toolbar">
        <h2 id="log-title">
          <span className={`log-live ${live ? "on" : ""}`} aria-hidden="true" />
          {live ? t.live : t.paused}
        </h2>
        <button type="button" className="button" onClick={() => setLive((v) => !v)} aria-pressed={!live}>
          {live ? t.pause : t.resume}
        </button>
        <label className="log-search">{t.search}
          <input type="search" value={query} maxLength={120} placeholder={t.searchPlaceholder} onChange={(e) => setQuery(e.target.value)} />
        </label>
        <label>{t.level}
          <select value={level} onChange={(e) => setLevel(e.target.value as LogLevel | "")}>
            <option value="">{t.all}</option>
            {logLevels.map((value) => <option key={value} value={value}>{t.levels[value]}</option>)}
          </select>
        </label>
        <label>{t.category}
          <select value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">{t.all}</option>
            {logCategories.map((value) => <option key={value} value={value}>{t.categories[value]}</option>)}
          </select>
        </label>
        <label className="log-check"><input type="checkbox" checked={debug} disabled={Boolean(level)} onChange={(e) => setDebug(e.target.checked)} />{t.showDebug}</label>
      </div>

      {stats && <dl className="log-stats">
        <div><dt>{t.file}</dt><dd><code>{stats.exists ? stats.file : "—"}</code></dd></div>
        <div><dt>{t.size}</dt><dd>{size(stats.bytes)}</dd></div>
        <div><dt>{t.limit}</dt><dd>{size(stats.max_bytes)}</dd></div>
        {stats.rotated && <div><dt>{t.rotated}</dt><dd>✓</dd></div>}
        <div><dt>{t.count}</dt><dd aria-live="polite">{events.length}</dd></div>
      </dl>}

      {failed && <p className="error" role="alert">{t.unavailable}</p>}
      {stats && !stats.exists && <p className="log-missing" role="status">{t.missing}</p>}
      {!events.length ? (stats?.exists ? <p className="muted">{t.empty}</p> : null) :
        <ol className="log-stream">
          {events.map((event) => (
            <li key={event.id} className={`log-row level-${event.level}${fresh.has(event.id) ? " fresh" : ""}`}>
              <time dateTime={event.ts}>{format.format(new Date(event.ts))}</time>
              <span className={`log-level level-${event.level}`}>{t.levels[event.level] ?? event.level}</span>
              <span className="log-cat">{t.categories[event.category as keyof typeof t.categories] ?? event.category}</span>
              <span className="log-msg">{event.message}</span>
              <span className="log-actor" title={t.actor}>{event.actor}</span>
              {Object.keys(event.details).length > 0 && <details className="log-details">
                <summary><code>{event.action}</code></summary>
                <dl>{Object.entries(event.details).map(([key, value]) => <div key={key}><dt>{key}</dt><dd><code>{String(value)}</code></dd></div>)}</dl>
              </details>}
            </li>
          ))}
        </ol>}
    </section>
  );
}
