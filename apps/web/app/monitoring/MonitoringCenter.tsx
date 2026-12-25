"use client";

import { ScopedLink } from "./ScopedLink";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useMounted } from "../live-hooks";
import type { Locale } from "../messages";
import { CollectorPanel } from "../collector-panel";
import { acknowledgeAlert, scheduleMonitoring } from "../monitoring-actions";
import type { MonitoringCopy } from "../monitoring-copy";
import { MonitoringRefresh, useRefreshSeconds } from "../monitoring-refresh";
import type { Mode } from "../preferences";
import { announceAlertsUpdated, announceAlertsRevoked, announceSessionChanged } from "../shell/alert-access";
import { Submit } from "../submit";
import { HourlyChart, type Series } from "../viz/Timeline";
import { Overview } from "./Overview";
import { SignalDetails } from "./SignalDetails";
import { SignalBadge, SignalFeed, type FeedTab, type SeverityLabels } from "./SignalFeed";
import {
  SOURCE_KEYS, LATEST_PAGE, alertStatus, auditedAlert, alertOrigin, alertOrigins, assetState, reconcileAudit, collectorEditable, collectorVersion, scheduleVersion, activityBuckets, advanceCenter, affectedDevice, alertMark, auditStateOf, toUtcMs, blankCenter, bodyScope, buildSignals,
  failureGroups, fill, formatUtc, formatUtcText, importantSignals, isDenied, latestSignals, markSeen, offlineSnapshot,
  parseAuditBody, readSnapshot, signalKey, startCenter,
  type AuditState, type DeviceState, type Signal, type Snapshot, type Source, type SourceKey,
} from "./model";
import styles from "./monitoring.module.css";

const REQUEST_TIMEOUT_MS = 15_000;
const ALERT_PAGE = 20;
const ATTENTION_ROWS = 8;
const DEVICE_SIGN: Record<DeviceState, string> = { up: "✓", down: "▲", stale: "!", unknown: "○" };
const ATTENTION_ORDER: Record<DeviceState, number> = { down: 0, stale: 1, unknown: 2, up: 3 };

export type ResultNotice = "saved" | "acknowledged" | "error" | null;

/** Keep the panel location valid for this account without publishing an alert ID. */
function syncUrl(reference: string | null, keepResult = false) {
  const url = new URL(window.location.href);
  url.searchParams.delete("alert");
  if (!keepResult) url.searchParams.delete("result");
  if (reference) url.searchParams.set("ref", reference);
  else url.searchParams.delete("ref");
  window.history.replaceState(null, "", url.pathname + url.search + url.hash);
}

function SourceNote({ t, item, name }: { t: MonitoringCopy; item: Source<unknown>; name: string }) {
  if (item.state === "ok") return null;
  return (
    <p className={`small ${styles.sourceNote}`} role="status" data-state={item.state} data-stale={item.stale}>
      {name}: {t.center.state[item.state]}{item.stale ? ` ${t.center.outdated} · ${formatUtc(item.okAt)}` : ""}
    </p>
  );
}

// Remount pristine inputs on configuration changes. Preserve a local draft on conflict, but prevent
// submission until the user explicitly reloads the server settings. Observations do not change the version.
function SettingsGuard({ children, version, locale, locked }: {
  children: ReactNode; version: string; locale: Locale; locked: boolean;
}) {
  const [draft, setDraft] = useState<{ version: string; fields: ReactNode } | null>(null);
  const conflict = draft && draft.version !== version;
  const labels = {
    en: ["Settings changed elsewhere. Saving is blocked.", "Load current settings"],
    uz: ["Sozlamalar boshqa oynada o‘zgardi. Saqlash to‘xtatildi.", "Joriy sozlamalarni yuklash"],
    ru: ["Настройки изменились в другом окне. Сохранение заблокировано.", "Загрузить текущие настройки"],
  }[locale];
  return (
    <>
      {conflict && <p role="alert">{labels[0]} <button type="button" className="btn" onClick={() => setDraft(null)}>{labels[1]}</button></p>}
      <fieldset key={draft?.version ?? version} className={styles.settings} disabled={locked || !!conflict}
        onChange={() => setDraft((previous) => previous ?? { version, fields: children })}
        onSubmitCapture={(event) => {
          if (locked || conflict) event.preventDefault();
          else setDraft(null);
        }}>
        {conflict ? draft.fields : children}
      </fieldset>
    </>
  );
}

/**
 * Client half of the Monitoring page. The server hands it one snapshot; afterwards it refreshes through the
 * same-origin feed, keeps the last good answer of every source, and never writes monitoring data to storage.
 */
export function MonitoringCenter({ t, locale, mode, initial, initialAlert, initialAudit, invalidAlert, result, severityLabels }: {
  t: MonitoringCopy; locale: Locale; mode: Mode; initial: Snapshot; initialAlert: string | null; initialAudit: AuditState | null;
  invalidAlert: boolean; result: ResultNotice; severityLabels: SeverityLabels;
}) {
  const c = t.center;
  const router = useRouter();
  // False on the server and during hydration: the page is interactive once this turns true.
  const ready = useMounted();
  const [seconds, setSeconds] = useRefreshSeconds();
  const [center, setCenter] = useState(() => startCenter(reconcileAudit(initial, initialAudit)));
  const [busy, setBusy] = useState(false);
  // True between noticing that the session changed and the first answer of the new session.
  const [switching, setSwitching] = useState(false);
  const switchingRef = useRef(false);
  // All write actions redirect to a new server snapshot. Pause both refresh paths
  // from the accepted form submission through the commit of that snapshot.
  const writing = useRef(false);
  // The running refresh, if any. `run` grows whenever a refresh starts or is cancelled, so an answer that comes
  // back for a cancelled run is recognized and thrown away.
  const request = useRef<{ run: number; controller: AbortController | null }>({ run: 0, controller: null });
  const [selected, setSelected] = useState<{ key: string; signal: Signal | null; eventRef?: string; assetRef?: string } | null>(
    initialAlert ? { key: signalKey("alert", initialAlert), signal: null } : null,
  );
  const [audit, setAudit] = useState<AuditState | null>(initialAudit);
  const auditRequest = useRef<{ token: number; controller: AbortController | null }>({ token: 0, controller: null });
  const [tab, setTab] = useState<FeedTab | null>(null);
  const [reveal, setReveal] = useState({ sequence: 0, pages: 1, fresh: [] as string[], at: 0, scope: initial.scope });
  const [alertRows, setAlertRows] = useState(ALERT_PAGE);
  // Suspend settings until the shell and the feed agree on the role and session.
  const initialRole = initial.overview.data?.role ?? null;
  const confirmedRole = useRef(initialRole);
  useEffect(() => { confirmedRole.current = initialRole; }, [initialRole, initial.scope]);
  // Session of the data on screen, and the key of the open panel, for code that runs after an await.
  const shownScope = useRef(initial.scope);
  const selectedKey = useRef<string | null>(initialAlert ? signalKey("alert", initialAlert) : null);
  // State of the open alert when its audit trail was last loaded (see `alertMark`); null: not known.
  const auditMark = useRef<string | null>(initialAlert && initial.alerts.data ? alertMark(initial.alerts.data, initialAlert) : null);
  const pendingMark = useRef<string | null>(null);
  const reloadAudit = useRef<((id: string, quiet: boolean, mark: string) => void) | null>(null);

  // The server rendered the page again for the same session (after a write, or after `router.refresh()`): its
  // snapshot is folded in like any other round, and an alert it was asked to open is opened with the audit
  // trail that came with it. Everything else on the page (filters, search, an edited form, the "seen" keys,
  // an open SIEM panel) stays as it is. A different session never gets here: the page gives this component
  // a new key, so it starts from nothing.
  const [syncedAt, setSyncedAt] = useState(initial.at);
  if (syncedAt !== initial.at) {
    setSyncedAt(initial.at);
    setBusy(false);
    setCenter((state) => (initial.at > state.snapshot.at ? advanceCenter(state, reconcileAudit(initial, initialAudit)) : state));
    setSwitching(false);
    if (initialAlert) {
      setSelected({ key: signalKey("alert", initialAlert), signal: null });
      setAudit(initialAudit);
    }
  }

  const cancelAudit = useCallback(() => {
    pendingMark.current = null;
    auditRequest.current.controller?.abort();
    auditRequest.current = { token: auditRequest.current.token + 1, controller: null };
  }, []);

  // Cancels the running refresh. Its answer, if it still arrives, is ignored.
  const cancelRefresh = useCallback(() => {
    request.current.controller?.abort();
    request.current = { run: request.current.run + 1, controller: null };
  }, []);

  // Legacy deep links are still accepted. Replace their raw identifier before a reload.
  useLayoutEffect(() => {
    if (initialAlert && new URL(window.location.href).searchParams.has("alert")) {
      syncUrl(initial.navigation?.alerts?.[initialAlert] ?? null, true);
    }
  }, [initial, initialAlert]);

  // A server action may have committed while a slow refresh was in flight.
  useLayoutEffect(() => { cancelRefresh(); switchingRef.current = false; writing.current = false; }, [initial.at, cancelRefresh]);

  useEffect(() => {
    if (!initialAlert) return;
    // The audit trail of this alert came with the page; a request for it that is still running is not needed.
    cancelAudit();
    selectedKey.current = signalKey("alert", initialAlert);
    auditMark.current = initial.alerts.data && initialAudit?.state !== "error" && initialAudit?.state !== "offline"
      ? alertMark(initial.alerts.data, initialAlert) : null;
  }, [initial, initialAlert, initialAudit?.state, cancelAudit]);

  // Nothing may arrive for a page that is gone (or for a session this component no longer shows).
  useEffect(() => () => { cancelRefresh(); cancelAudit(); }, [cancelRefresh, cancelAudit]);

  // Closes the panel and forgets its audit trail: used by the user, and whenever the data may no longer be shown.
  const dropSelection = useCallback(() => {
    cancelAudit();
    selectedKey.current = null;
    auditMark.current = null;
    setSelected(null);
    setAudit(null);
    syncUrl(null);
  }, [cancelAudit]);

  // The browser is signed in as someone else now (another account, possibly another organization), and this
  // was learnt outside a refresh. Nothing of the earlier session may stay, not even for the time a request
  // takes: the running refresh of the earlier session is cancelled (its late answer is ignored), the panel,
  // its audit trail and the list positions are dropped, and the page holds no data at all (so no write control
  // either) until the new session's own answer arrives. The shell's notification menu is told as well, and
  // the server is asked to render the page for the new session.
  const resetScope = useCallback((scope: string | null) => {
    cancelRefresh();
    setBusy(false);
    dropSelection();
    shownScope.current = scope;
    setTab(null);
    setAlertRows(ALERT_PAGE);
    setCenter(blankCenter(scope, Date.now()));
    switchingRef.current = true;
    setSwitching(true);
    announceSessionChanged();
    router.refresh();
  }, [cancelRefresh, dropSelection, router]);

  // One refresh at a time: a manual click or a timer tick while a request is running does nothing.
  const refresh = useCallback(async () => {
    if (request.current.controller || switchingRef.current || writing.current) return;
    const controller = new AbortController();
    const run = request.current.run + 1;
    request.current = { run, controller };
    setBusy(true);
    const timeout = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    let next: Snapshot | null = null;
    let signIn = false;
    try {
      const response = await fetch("/api/monitoring/overview", {
        cache: "no-store", headers: { Accept: "application/json", "X-Session-Scope": shownScope.current ?? "" }, signal: controller.signal,
      });
      if (response.status === 401) signIn = true;
      else if (response.ok || response.status === 409) {
        const body: unknown = await response.json();
        const scope = bodyScope(body);
        next = response.ok ? readSnapshot(body) : null;
        if (scope && scope !== shownScope.current && request.current.run === run) {
          window.clearTimeout(timeout);
          resetScope(scope);
          return;
        }
      }
    } catch {
      next = null;
    }
    window.clearTimeout(timeout);
    // Cancelled on purpose (the session changed, or the page is gone): this answer belongs to nobody now.
    if (request.current.run !== run) return;
    request.current = { run, controller: null };
    setBusy(false);
    setSwitching(false);
    if (signIn) {
      // The feed confirmed that the session itself ended (a 401 of a single source does not get here). The
      // server page sends a visitor without a session to the existing sign-in flow.
      resetScope(null);
      return;
    }
    const arrived = next ?? offlineSnapshot(Date.now());

    // The browser is signed in as someone else now (another account, possibly another organization). Nothing
    // of the earlier session may stay: `advanceCenter` starts from this answer alone, the panel, its audit
    // trail and the list positions are dropped here, and the server blocks are hidden until the page is
    // rendered again for the new session.
    const foreign = arrived.scope !== null && arrived.scope !== shownScope.current;
    // Access to the source of the open panel was refused: the panel shows data this session may not read.
    const key = selectedKey.current;
    const refused = key !== null && isDenied((key.startsWith("alert:") ? arrived.alerts : arrived.events).state);
    if (foreign || refused) dropSelection();
    if (foreign) {
      shownScope.current = arrived.scope;
      setTab(null);
      setAlertRows(ALERT_PAGE);
    }
    setCenter((state) => advanceCenter(state, arrived));

    // The open alert changed state (acknowledged, closed) or left the loaded list: the audit trail on screen
    // is behind, so it is loaded again. The trail shown stays until the new one arrives.
    if (!foreign && !refused && key !== null && key.startsWith("alert:") && arrived.alerts.state === "ok" && arrived.alerts.data) {
      const id = key.slice(6);
      const mark = alertMark(arrived.alerts.data, id);
      if ((pendingMark.current ?? auditMark.current) !== mark) reloadAudit.current?.(id, true, mark);
    }

    // The role is checked again on every answer. An outage says nothing about it; a refusal means "no role".
    const role = arrived.overview.state === "ok" ? arrived.overview.data?.role ?? null
      : isDenied(arrived.overview.state) ? null : initialRole;
    // The shell accepts the same-session result directly, including denials and recovery.
    const alertsDenied = isDenied(arrived.alerts.state);
    if (foreign) announceSessionChanged();
    else if (alertsDenied) announceAlertsRevoked();
    if (foreign || (arrived.overview.state === "ok" && confirmedRole.current !== null && role !== confirmedRole.current)) {
      router.refresh();
    } else if (arrived.overview.state === "ok") {
      confirmedRole.current = role;
    }
  }, [router, dropSelection, initialRole, resetScope]);

  // The only timer of the page. A hidden tab does not poll.
  useEffect(() => {
    if (!seconds) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void refresh();
    }, seconds * 1000);
    return () => window.clearInterval(timer);
  }, [seconds, refresh]);

  // The audit trail is requested only for a selected alert. A slower, older answer never replaces a newer one.
  // `quiet` reloads the trail of the alert that is already open without blanking what is shown.
  const loadAudit = useCallback((id: string, quiet: boolean, mark: string | null) => {
    cancelAudit();
    pendingMark.current = mark;
    const controller = new AbortController();
    const token = auditRequest.current.token;
    auditRequest.current = { token, controller };
    if (!quiet) setAudit({ id, state: "loading", events: [] });
    const timeout = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    fetch(`/api/monitoring/alerts/${encodeURIComponent(id)}/events`, {
      cache: "no-store", headers: { Accept: "application/json", "X-Session-Scope": shownScope.current ?? "" }, signal: controller.signal,
    }).then(async (response): Promise<{ value: AuditState; scope: string | null; ended?: boolean }> => {
      const state = auditStateOf(response.status);
      const body: unknown = await response.json().catch(() => null);
      const scope = bodyScope(body);
      if (state === "unauthorized" && body && typeof body === "object" && "sessionEnded" in body && body.sessionEnded === true) {
        return { value: { id, state, events: [] }, scope, ended: true };
      }
      if (state !== "ok") return { value: { id, state, events: [] }, scope };
      const events = scope ? parseAuditBody(body) : null;
      return { value: events ? { id, state: "ok", events } : { id, state: "error", events: [] }, scope };
    }).catch((): { value: AuditState; scope: string | null; ended?: boolean } => ({ value: { id, state: "offline", events: [] }, scope: null, ended: false })).then(({ value, scope, ended }) => {
      window.clearTimeout(timeout);
      if (auditRequest.current.token !== token) return;
      if (ended) { resetScope(null); return; }
      if (scope !== null && scope !== shownScope.current) {
        // Answered for another session than the one this page shows: not displayed. Everything of the earlier
        // session goes at once, a refresh of that session that is still running included, and the new
        // session's data is asked for.
        // The new server render already fetches all six sources for the new account.
        resetScope(scope);
        return;
      }
      // A temporary failure must not commit a new state marker: retry on the next successful round.
      pendingMark.current = null;
      // A detached alert can still be acknowledged or closed. Once a valid
      // closure arrives, further polling of its history is unnecessary.
      const unresolved = mark === "absent" && value.state === "ok" && !value.events.some((entry) =>
        (entry.kind === "retired" || entry.kind === "recovered") && toUtcMs(entry.occurredAt) !== null);
      auditMark.current = value.state === "error" || value.state === "offline" || unresolved ? null : mark;
      if (value.state === "ok") {
        setSelected((previous) => {
          const signal = previous?.signal;
          if (!signal?.alert || !previous || previous.key !== signalKey("alert", id)) return previous;
          const alert = auditedAlert(signal.alert, value);
          return alert === signal.alert ? previous : { ...previous, signal: { ...signal, alert, status: alertStatus(alert) } };
        });
        setCenter((state) => {
          if (state.snapshot.scope !== scope) return state;
          const snapshot = reconcileAudit(state.snapshot, value);
          return snapshot === state.snapshot ? state : { ...state, snapshot };
        });
      }
      setAudit(value);
    });
  }, [cancelAudit, resetScope]);
  useEffect(() => { reloadAudit.current = loadAudit; }, [loadAudit]);

  const { snapshot, seen } = center;
  const overview = snapshot.overview.data;
  const system = snapshot.system.data;
  const alerts = snapshot.alerts.data;
  // The bell consumes the same reconciled list as the KPI, including audit-only updates.
  useEffect(() => {
    if (ready && snapshot.scope && snapshot.scope === initial.scope && !isDenied(snapshot.alerts.state) && alerts) {
      announceAlertsUpdated({ alerts, at: snapshot.at, references: snapshot.navigation?.alerts });
    }
  }, [ready, alerts, snapshot.at, snapshot.alerts.state, snapshot.scope, initial.scope, snapshot.navigation]);
  const events = snapshot.events.data;
  const timeline = snapshot.summary.data?.timeline ?? null;

  // Selecting only reads: it opens the panel, mirrors an alert in the address and loads its audit trail.
  const select = (signal: Signal) => {
    selectedKey.current = signal.key;
    setSelected({ key: signal.key, signal });
    if (signal.source === "alert") {
      auditMark.current = null;
      syncUrl(snapshot.navigation?.alerts?.[signal.id] ?? null);
      loadAudit(signal.id, false, alerts ? alertMark(alerts, signal.id) : null);
    } else {
      auditMark.current = null;
      cancelAudit();
      setAudit(null);
      syncUrl(null);
    }
  };
  const close = dropSelection;

  // Display only; the API decides every write. Read from the latest answer, so a changed role shows at once.
  const hadAdmin = overview?.role === "admin";
  const admin = hadAdmin && snapshot.overview.state === "ok" && snapshot.collector?.data?.role !== "viewer";
  // Server-rendered blocks (schedule form, collector) belong to the session and role of the latest server render.
  const transient = initialRole === null;
  const serverBlocks = snapshot.scope === initial.scope && ((overview?.role ?? null) === initialRole || transient || isDenied(snapshot.overview.state));
  const collector = snapshot.collector;
  // A transient failure keeps a disabled draft. A refusal, incomplete config or lost role removes it.
  const keepCollectorInputs = hadAdmin && collector?.data?.role === "admin" && collector.data.complete;
  const origin = alertOrigins(snapshot);
  const technical = mode !== "easy";

  // Built once per answer, so a row is the same object until its source answers again.
  const signals = useMemo(() => buildSignals(events?.events ?? null, alerts), [events, alerts]);
  const byKey = useMemo(() => new Map(signals.map((signal) => [signal.key, signal])), [signals]);
  const important = importantSignals(signals);
  const latest = latestSignals(signals);
  const activeTab: FeedTab = tab ?? (important.length ? "important" : "latest");

  // Nothing of a refused source is shown, the open panel included.
  const shown = selected && !isDenied((selected.key.startsWith("alert:") ? snapshot.alerts : snapshot.events).state) ? selected : null;
  const current = shown ? byKey.get(shown.key) ?? null : null;
  // The panel remembers the LATEST copy the API confirmed, not the one it was opened with: an alert that was
  // acknowledged or closed and only then left the loaded list is never shown as open again.
  // Only retain references for the selected signal. They leave with the selection
  // on close, denial or a change of session, even when the source list rolls over.
  const ip = current?.event?.srcIp;
  const deviceId = current?.alert?.assetId;
  const eventRef = ip ? snapshot.navigation?.events?.[ip] : undefined;
  const assetRef = deviceId ? snapshot.navigation?.alertAssets?.[deviceId] : undefined;
  if (shown && current && (shown.signal !== current || shown.eventRef !== eventRef || shown.assetRef !== assetRef)) {
    setSelected({ key: shown.key, signal: current, eventRef, assetRef });
  }
  const remembered = shown?.signal;
  const audited = remembered?.alert ? auditedAlert(remembered.alert, audit) : null;
  const selectedSignal = shown ? current ?? (remembered && audited
    ? { ...remembered, alert: audited, status: alertStatus(audited) } : remembered ?? null) : null;
  // An alert that is no longer in the loaded list: the remembered copy is unconfirmed, so no write action.
  const detached = selectedSignal !== null && selectedSignal.source === "alert" && current === null;
  const orphanAlert = shown && !selectedSignal && shown.key.startsWith("alert:") ? shown.key.slice(6) : null;
  const failures = failureGroups(snapshot);
  const names = (keys: SourceKey[]) => keys.map((key) => c.sources[key]).join(", ");
  const attention = system
    ? system.devices.filter((device) => device.state !== "up").sort((a, b) => ATTENTION_ORDER[a.state] - ATTENTION_ORDER[b.state] || a.name.localeCompare(b.name))
    : [];
  const series: Series[] = [
    { key: "severe", label: c.chart.severe, tone: "critical" },
    { key: "other", label: c.chart.other, tone: "medium" },
    { key: "problems", label: c.chart.problems, tone: "info" },
  ];

  return (
    <div className={styles.center} onSubmit={(event) => {
      if (event.defaultPrevented) return;
      if (writing.current) { event.preventDefault(); return; }
      writing.current = true;
      cancelRefresh();
      setBusy(true);
    }} data-testid="mon-center" data-mode={mode} data-ready={ready}>
      <div className={styles.toolbar} data-block="toolbar">
        <p className={`muted small ${styles.updated}`}>
          {c.updated}: {center.goodAt === null ? <span data-testid="mon-updated">{c.never}</span>
            : <time data-testid="mon-updated" dateTime={new Date(center.goodAt).toISOString()}>{formatUtc(center.goodAt)}</time>}
        </p>
        <div className={styles.fresh} aria-live="polite">
          {seen.fresh.length > 0 && (
            <button type="button" className="btn small" data-testid="mon-new" title={c.newSignalsHint}
              onClick={() => {
                const fresh = new Set(seen.fresh);
                const lastIndex = latest.reduce((last, row, i) => fresh.has(row.key) ? i : last, 0);
                setReveal(({ sequence }) => ({ sequence: sequence + 1, pages: 1 + Math.floor(lastIndex / LATEST_PAGE), fresh: seen.fresh, at: snapshot.at, scope: snapshot.scope }));
                setCenter((state) => ({ ...state, seen: markSeen(state.seen) }));
                setTab("latest");
              }}>
              <span aria-hidden="true">● </span>{fill(c.newSignals, { n: seen.fresh.length })}
            </button>
          )}
        </div>
        <MonitoringRefresh label={t.refresh} pending={t.loading} autoLabel={c.auto} offLabel={c.off} everySeconds={c.everySeconds}
          everyMinutes={c.everyMinutes} busy={busy || switching} seconds={seconds} onRefresh={() => void refresh()} onSeconds={setSeconds} />
      </div>

      {result === "error" && <p className="error" role="alert">{t.error}</p>}
      {result === "saved" && <p className="panel" role="status">{t.saved}</p>}
      {result === "acknowledged" && <p className="panel" role="status">{t.acknowledged}</p>}
      {invalidAlert && <p className="error" role="alert" data-testid="mon-invalid-alert">{c.invalidAlert}</p>}
      {switching && <p className="banner stale" role="status" aria-busy="true" data-testid="mon-switching">{c.switching}</p>}
      {/* Three different things, said differently: old data that is still shown, no data at all, and refused access. */}
      {!switching && failures.stale.length > 0 && (
        <p className="banner stale" role="status" data-testid="mon-stale">{fill(c.staleNote, { sources: names(failures.stale) })}</p>
      )}
      {!switching && failures.failed.length > 0 && (
        <p className="banner stale" role="status" data-testid="mon-failed">{fill(c.failedNote, { sources: names(failures.failed) })}</p>
      )}
      {!switching && failures.denied.length > 0 && (
        <p className="banner stale" role="status" data-testid="mon-denied">{fill(c.deniedNote, { sources: names(failures.denied) })}</p>
      )}

      <Overview t={t} mode={mode} snapshot={snapshot} />

      {/* The key is the session: filter, search text and paging of one session never reach the next one. */}
      <SignalFeed key={`${snapshot.scope}:${reveal.sequence}`} initialPages={reveal.scope === snapshot.scope ? reveal.pages : 1}
        fresh={reveal.at === snapshot.at && reveal.scope === snapshot.scope ? reveal.fresh : seen.fresh} t={t} locale={locale} mode={mode} snapshot={snapshot} important={important} latest={latest}
        tab={activeTab} onTab={setTab} onSelect={select} severityLabels={severityLabels} />

      <div className={styles.grid} data-block="activity-devices">
        <section className="panel inventory-panel" aria-labelledby="mon-activity" data-block="activity">
          <h2 id="mon-activity">{c.chart.title}</h2>
          <p className="muted small">{c.chart.hint}</p>
          <SourceNote t={t} item={snapshot.summary} name={c.sources.summary} />
          {timeline ? (
            <HourlyChart buckets={activityBuckets(timeline, snapshot.summary.okAt ?? snapshot.at)} series={series} label={c.chart.title}
              empty={c.chart.empty} tableLabel={c.chart.table} hourHeader={c.chart.hour} totalLabel={c.chart.total} withDate />
          ) : <p className="muted" data-testid="mon-chart-empty">{c.noData}</p>}
        </section>

        <section className="panel inventory-panel" aria-labelledby="mon-devices" data-block="devices">
          <h2 id="mon-devices">{c.devices.title}</h2>
          <SourceNote t={t} item={snapshot.system} name={c.sources.system} />
          {!system ? <p className="muted">{c.noData}</p> : <>
            <ul className={styles.states} role="list">
              {(["up", "down", "stale", "unknown"] as const).map((state) => (
                <li key={state} className={styles[`state-${state}`]} data-state={state}>
                  <span aria-hidden="true">{DEVICE_SIGN[state]}</span> {c.devices[state]} <b>{system.totals[state]}</b>
                </li>
              ))}
            </ul>
            <h3>{c.devices.attention}</h3>
            {attention.length === 0 ? <p className="muted small">{c.devices.none}</p> : (
              <ul className="device-list" role="list">
                {attention.slice(0, ATTENTION_ROWS).map((device) => (
                  <li key={device.id} className={styles.deviceRow}>
                    <ScopedLink locale={locale} target="assets" reference={snapshot.navigation?.system?.[device.id] ?? snapshot.navigation?.overview?.[device.id]}>{device.name}</ScopedLink>
                    {device.simulated !== false && <span className="chip kind-chip kind-simulated">{device.simulated ? c.simulated : c.unknownOrigin}</span>}
                    {device.ip && <code>{device.ip}</code>}
                    <span className={`device-status ${device.state === "down" ? "down" : ""}`}><span aria-hidden="true">{DEVICE_SIGN[device.state]} </span>{c.devices[device.state]}</span>
                    {technical && <span className="muted small">{t.last} · {formatUtcText(device.observedAt)}</span>}
                  </li>
                ))}
              </ul>
            )}
            {(system.truncated || attention.length > ATTENTION_ROWS) && (
              <p className="muted small" data-testid="mon-truncated">
                {system.truncated ? fill(c.scope.list, { shown: system.devices.length, total: system.totals.devices }) + " " : ""}
                {attention.length > ATTENTION_ROWS ? fill(c.feed.shown, { shown: ATTENTION_ROWS, total: attention.length }) : ""}
              </p>
            )}
          </>}
        </section>
      </div>

      <section className="panel inventory-panel" data-block="synthetic-devices">
        <h2>{t.devices}</h2>
        <SourceNote t={t} item={snapshot.overview} name={c.sources.overview} />
        {overview && (!overview.assets.length ? <p>{t.emptyDevices}</p> : (
          <ul className="device-list" role="list">
            {overview.assets.map((asset) => {
              const state = assetState(asset, snapshot.receivedAt ?? snapshot.at);
              return <li key={asset.id} className={styles.deviceRow}>
                <ScopedLink locale={locale} target="assets" reference={snapshot.navigation?.system?.[asset.id] ?? snapshot.navigation?.overview?.[asset.id]}>{asset.name}</ScopedLink>
                {asset.address && <code>{asset.address}</code>}
                <span className={`device-status ${state}`}>
                  <span aria-hidden="true">{DEVICE_SIGN[state]} </span>
                  {c.devices[state]}
                </span>
                <span>{asset.latencyMs === null ? "—" : `${asset.latencyMs} ms`}</span>
              </li>;
            })}
          </ul>
        ))}
      </section>

      <section className="panel inventory-panel" data-block="alerts">
        <h2>{t.alerts}</h2>
        {origin && <p className="small"><span className="chip kind-chip">{c[origin]}</span></p>}
        <SourceNote t={t} item={snapshot.alerts} name={c.sources.alerts} />
        {alerts && (!alerts.length ? <p>{t.emptyAlerts}</p> : (
          <ul className="device-list" role="list">
            {alerts.slice(0, alertRows).map((alert) => {
              const signal = byKey.get(signalKey("alert", alert.id));
              return (
                <li key={alert.id} className={styles.deviceRow} data-alert={alert.id}>
                  <strong>{alert.deviceName ?? "—"} <small>· {c[alertOrigin(snapshot, alert)]}</small></strong>
                  <time dateTime={alert.openedAt ?? undefined}>{formatUtcText(alert.openedAt)}</time>
                  {signal && <span><SignalBadge t={t} signal={signal} severityLabels={severityLabels} /></span>}
                  <div className="monitoring-actions">
                    <ScopedLink locale={locale} target="monitoring" reference={snapshot.navigation?.alerts?.[alert.id]}
                      onSelect={signal ? () => select(signal) : undefined}>{t.events}</ScopedLink>
                    {admin && <ScopedLink locale={locale} target="incidents" reference={snapshot.navigation?.incidents?.[alert.id]}>{t.incident}</ScopedLink>}
                    {admin && !alert.acknowledgedAt && !alert.resolvedAt && (
                      <form action={acknowledgeAlert.bind(null, locale, snapshot.scope, alert.id)}>
                        <Submit label={t.ack} pending={t.loading} />
                      </form>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        ))}
        {alerts && alerts.length > alertRows && (
          <p><button type="button" className="btn small" onClick={() => setAlertRows(alertRows + ALERT_PAGE)}>{c.more}</button></p>
        )}
      </section>

      <section className="panel inventory-panel" data-block="schedule">
        <h2>{t.schedule}</h2>
        <SourceNote t={t} item={snapshot.overview} name={c.sources.overview} />
        {overview && <>
          <p>{overview.schedule?.enabled ? t.enabled : t.paused}</p>
          <p>{t.last} · {formatUtcText(overview.schedule?.lastRun)}</p>
          {overview.schedule?.enabled && <p>{t.next} · {formatUtcText(overview.schedule.nextRun)}</p>}
          {serverBlocks && hadAdmin && (
            <SettingsGuard locale={locale} version={scheduleVersion(overview)} locked={!admin}>
              <form className="inventory-form" action={scheduleMonitoring.bind(null, locale, snapshot.scope, scheduleVersion(overview))}>
                <label className="monitoring-toggle"><input type="checkbox" name="enabled" defaultChecked={overview.schedule?.enabled} /> {t.enabled}</label>
                <label>{t.interval}<input type="number" name="interval" min={5} max={3600} required defaultValue={overview.schedule?.intervalSeconds ?? 60} /></label>
                <Submit label={t.save} pending={t.loading} />
              </form>
            </SettingsGuard>
          )}
        </>}
      </section>
      <div data-block="collector" data-current={serverBlocks}>
        {!serverBlocks || !collector ? <p className="panel inventory-panel" role="status" aria-busy="true">{t.loading}</p>
          : collector.data ? (
            <SettingsGuard key={String(keepCollectorInputs)} locale={locale} version={collectorVersion(collector.data)}
              locked={!collectorEditable(snapshot.overview, collector)}>
              {collector.stale && <p role="status" data-state={collector.state}>{c.outdated} · {c.state[collector.state]}</p>}
              <CollectorPanel scope={snapshot.scope} locale={locale} collector={collector.data} time={formatUtcText}
                scheduled={Boolean(overview?.schedule?.enabled)} editable={!!keepCollectorInputs}
                partial={!collector.data.complete} />
            </SettingsGuard>
          ) : <p className="panel inventory-panel" role="status" data-state={collector.state}>Collector: {c.state[collector.state]}</p>}
      </div>

      {technical && (
        <ul className={`muted small ${styles.sources}`} role="list" aria-label={c.updated} data-testid="mon-sources">
          {SOURCE_KEYS.map((key) => (
            <li key={key} data-source={key} data-state={snapshot[key].state}>
              {c.sources[key]}: {snapshot[key].state === "ok" ? c.state.ok : c.state[snapshot[key].state]} · {formatUtc(snapshot[key].okAt)}
            </li>
          ))}
        </ul>
      )}

      <SignalDetails eventRef={current ? eventRef : shown?.eventRef} assetRef={current ? assetRef : shown?.assetRef} navigation={snapshot.navigation} scope={snapshot.scope} t={t} locale={locale} mode={mode} signal={selectedSignal} alertId={orphanAlert} audit={audit}
        device={selectedSignal ? affectedDevice(selectedSignal, system, overview, snapshot.receivedAt ?? snapshot.at, snapshot.system.stale, snapshot.overview.stale) : null} admin={admin} origin={alertOrigin(snapshot, selectedSignal?.alert)} detached={detached}
        severityLabels={severityLabels} onClose={close} />
    </div>
  );
}
