"use client";

import { Icon } from "../shell/Icon";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import type { Locale } from "../messages";
import type { MonitoringCopy } from "../monitoring-copy";
import type { Mode } from "../preferences";
import {
  ALERT_LIMIT, IMPORTANT_ROWS, LATEST_PAGE, SIGNAL_FILTERS, alertOrigin, fill, filterSignals, formatUtc,
  type Severity, type Signal, type SignalFilter, type SignalStatus, type Snapshot,
} from "./model";
import styles from "./monitoring.module.css";

export type FeedTab = "important" | "latest";
export type SeverityLabels = Record<Severity, string>;

const SEVERITY_CLASS: Record<Severity, string> = { critical: "sev-critical", high: "sev-high", medium: "sev-medium", low: "sev-low", information: "sev-info" };
const SEVERITY_SIGN: Record<Severity, string> = { critical: "▲", high: "▲", medium: "◆", low: "●", information: "○" };
const STATUS_CLASS: Record<SignalStatus, string> = { open: "sev-medium", acknowledged: "", resolved: "sev-muted" };
const STATUS_SIGN: Record<SignalStatus, string> = { open: "●", acknowledged: "✓", resolved: "○" };

/** Level of a SIEM signal or state of a monitoring alert, always as sign + words. An alert gets no made-up level. */
export function SignalBadge({ t, signal, severityLabels }: { t: MonitoringCopy; signal: Signal; severityLabels: SeverityLabels }) {
  if (signal.source === "alert" && signal.status) {
    const label = signal.status === "open" ? t.open : signal.status === "acknowledged" ? t.acknowledged : t.resolved;
    return <span className={`chip sev ${STATUS_CLASS[signal.status]}`} data-status={signal.status}><span aria-hidden="true">{STATUS_SIGN[signal.status]} </span>{label}</span>;
  }
  if (signal.severity) {
    return <span className={`chip sev ${SEVERITY_CLASS[signal.severity]}`} data-severity={signal.severity}><span aria-hidden="true">{SEVERITY_SIGN[signal.severity]} </span>{severityLabels[signal.severity]}</span>;
  }
  return <span className="chip sev sev-muted" data-severity="none"><span aria-hidden="true">○ </span>{t.center.feed.noSeverity}</span>;
}

/** A closed alert is history, not a device that "is not answering": its title says so. */
export const signalTitle = (t: MonitoringCopy, signal: Signal): string =>
  signal.source === "alert"
    ? fill(signal.status === "resolved" ? t.center.feed.alertTitleClosed : t.center.feed.alertTitle, { device: signal.device ?? "—" })
    : signal.title ?? t.center.feed.unnamed;

const endpoint = (ip: string | null, port: number | null) => (port !== null ? `${ip ?? "—"}:${port}` : ip ?? null);

/** Critical and newest signals in one list. Filters and search work on the loaded rows only. */
export function SignalFeed({ fresh, initialPages, t, locale, mode, snapshot, important, latest, tab, onTab, onSelect, severityLabels }: {
  t: MonitoringCopy; locale: Locale; mode: Mode; snapshot: Snapshot; important: Signal[]; latest: Signal[];
  fresh: string[]; initialPages: number; tab: FeedTab; onTab: (tab: FeedTab) => void; onSelect: (signal: Signal) => void; severityLabels: SeverityLabels;
}) {
  const c = t.center;
  const f = c.feed;
  const [filter, setFilter] = useState<SignalFilter>("all");
  const [query, setQuery] = useState("");
  const [pages, setPages] = useState(initialPages);
  const firstFresh = useRef<HTMLButtonElement>(null);
  // The parent remounts this list only when the user requests new signals
  // or the session changes. A background refresh must never steal focus.
  useEffect(() => {
    firstFresh.current?.focus({ preventScroll: true });
    firstFresh.current?.scrollIntoView({ block: "center" });
  }, []);
  const technical = mode !== "easy";
  const events = snapshot.events.data;
  const alerts = snapshot.alerts.data;

  const pool = tab === "important" ? important : latest;
  const matching = filterSignals(pool, filter, query);
  const rows = matching.slice(0, tab === "important" ? IMPORTANT_ROWS : pages * LATEST_PAGE);
  const first = rows.find((row) => fresh.includes(row.key));
  const filtered = filter !== "all" || query.trim() !== "";
  const reset = () => { setFilter("all"); setQuery(""); setPages(1); };

  return (
    <section className={`panel inventory-panel ${styles.feed}`} aria-labelledby="mon-signals" data-block="signals">
      <div className={styles.feedHead}>
        <h2 id="mon-signals" tabIndex={-1}><Icon name="activity" size={19} /> {f.title}</h2>
        <div className={styles.segment} role="group" aria-label={f.title}>
          {(["important", "latest"] as const).map((id) => (
            <button key={id} type="button" className={styles.segmentButton} aria-pressed={tab === id} data-tab={id}
              onClick={() => { onTab(id); setPages(1); }}>
              {id === "important" ? f.important : f.latest} <span className={styles.segmentCount}>{id === "important" ? important.length : latest.length}</span>
            </button>
          ))}
        </div>
        <span className={styles.feedLinks}>
          <Link href={`/${locale}/siem?family=attack`}>{f.openSiem}</Link>
          <Link href={`/${locale}/alerts`}>{f.openAlerts}</Link>
        </span>
      </div>

      <div className={styles.filters}>
        <div className={styles.segment} role="group" aria-label={f.filter}>
          {SIGNAL_FILTERS.map((id) => (
            <button key={id} type="button" className={styles.segmentButton} aria-pressed={filter === id} data-filter={id}
              onClick={() => { setFilter(id); setPages(1); }}>{f[id]}</button>
          ))}
        </div>
        <div className={styles.search}><Icon name="search" size={16} />
          <input type="search" value={query} maxLength={100} aria-label={f.search} placeholder={f.search}
          title={f.searchHint} onChange={(event) => { setQuery(event.target.value); setPages(1); }} />
        </div>
        <button type="button" className="btn small" onClick={reset} disabled={!filtered}>{f.clear}</button>
      </div>

      {!events && <p className={`small ${styles.sourceNote}`} role="status" data-source="events">{f.partialSiem} {c.state[snapshot.events.state]}</p>}
      {!alerts && <p className={`small ${styles.sourceNote}`} role="status" data-source="alerts">{f.partialAlerts} {c.state[snapshot.alerts.state]}</p>}

      {rows.length === 0 ? (
        <p className="muted" role="status" data-testid="mon-feed-empty">
          {/* "No signals" is a confirmation, and it needs both sources: with either one missing the list is unknown. */}
          {filtered ? f.noMatch : !events || !alerts ? c.noData : tab === "important" ? f.emptyImportant : f.empty}
        </p>
      ) : (
        <ul className={styles.rows} role="list" data-testid="mon-feed">
          {rows.map((signal) => {
            const e = signal.event;
            const from = e ? endpoint(e.srcIp, e.srcPort) : null;
            const to = e ? endpoint(e.dstIp, e.dstPort) : null;
            const tech = e && technical ? [from && to ? `${from} → ${to}` : from ?? to, e.action, e.repeats ? `×${e.repeats}` : null].filter(Boolean).join(" · ") : "";
            return (
              <li key={signal.key}>
                <button type="button" ref={signal === first ? firstFresh : undefined} className={styles.row} aria-haspopup="dialog" data-key={signal.key} onClick={() => onSelect(signal)}>
                  <span className={styles.rowBadge}>
                    <SignalBadge t={t} signal={signal} severityLabels={severityLabels} />
                    {fresh.includes(signal.key) && <span className={styles.newBadge} data-testid="mon-fresh-row">{c.fresh}</span>}
                  </span>
                  <span className={styles.rowMain}>
                    <strong className={styles.rowTitle} title={signalTitle(t, signal)}>{signalTitle(t, signal)}</strong>
                    <span className={`muted small ${styles.rowMeta}`}>
                      {signal.source === "siem" ? f.siem : f.alert}
                      {signal.source === "alert" ? " · " + c[alertOrigin(snapshot, signal.alert)] : ""}
                      {signal.source === "siem" && signal.device ? ` · ${signal.device}` : ""}
                      {tech ? ` · ${tech}` : ""}
                    </span>
                  </span>
                  <time className={`muted small ${styles.rowTime}`} dateTime={signal.at === null ? undefined : new Date(signal.at).toISOString()}>{formatUtc(signal.at)}</time>
                  <span className={styles.rowArrow}><Icon name="right" size={16} /></span>
                </button>
              </li>
            );
          })}
        </ul>
      )}

      {tab === "latest" && matching.length > rows.length && (
        <p><button type="button" className="btn small" onClick={() => setPages(pages + 1)}>{c.more}</button></p>
      )}
      <p className={`muted small ${styles.scope}`} data-testid="mon-feed-scope">
        {matching.length > 0 ? <span>{fill(f.shown, { shown: rows.length, total: matching.length })} </span> : null}
        {events ? <span>{fill(snapshot.events.data?.more ? c.scope.events : c.scope.eventsAll, { n: events.events.length })} </span> : null}
        {alerts && (snapshot.alertsCapped || alerts.length >= ALERT_LIMIT) ? <span>{fill(c.scope.alerts, { n: ALERT_LIMIT })} </span> : null}
        <span>{c.scope.signalsNote}</span>
      </p>
    </section>
  );
}
