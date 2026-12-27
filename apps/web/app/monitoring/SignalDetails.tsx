"use client";

import Link from "next/link";
import { ScopedLink } from "./ScopedLink";
import { useEffect, useRef, type KeyboardEvent, type ReactNode } from "react";
import type { Locale } from "../messages";
import { acknowledgeAlert } from "../monitoring-actions";
import type { MonitoringCopy } from "../monitoring-copy";
import type { Mode } from "../preferences";
import { Icon } from "../shell/Icon";
import { Submit } from "../submit";
import { SignalBadge, signalTitle, type SeverityLabels } from "./SignalFeed";
import { formatUtc, formatUtcText, type AffectedDevice, type AlertOrigin, type Snapshot, type AuditState, type Signal } from "./model";
import styles from "./monitoring.module.css";

const dash = (value: string | number | null | undefined): string => (value === null || value === undefined || value === "" ? "—" : String(value));
const endpoint = (ip: string | null, port: number | null) => (port !== null ? `${ip ?? "—"}:${port}` : ip ?? "—");

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <div className={styles.field}><dt>{label}</dt><dd>{children}</dd></div>;
}

/**
 * Evidence of one signal: a side panel on wide screens, the whole screen on a phone. A native modal dialog keeps
 * focus inside, closes on Escape and hands focus back to the row that opened it. Opening it only reads data.
 */
const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';

/**
 * `detached` marks an alert that was selected from the list and is no longer in it (the list is limited): the
 * panel then shows the last copy the API confirmed, says so, and offers no write action, because the state on
 * screen may be behind (the alert may have been acknowledged or closed since).
 */
export function SignalDetails({ eventRef, assetRef, navigation, scope, t, locale, mode, signal, alertId, audit, device, admin, origin, detached, severityLabels, onClose }: {
  eventRef?: string; assetRef?: string; navigation: Snapshot["navigation"]; scope: string | null; t: MonitoringCopy; locale: Locale; mode: Mode; signal: Signal | null; alertId: string | null; audit: AuditState | null;
  device: AffectedDevice | null; admin: boolean; origin: AlertOrigin; detached: boolean; severityLabels: SeverityLabels; onClose: () => void;
}) {
  const c = t.center;
  const d = c.details;
  const ref = useRef<HTMLDialogElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const open = signal !== null || alertId !== null;

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      dialog.showModal();
    } else if (!open && dialog.open) dialog.close();
  }, [open]);

  // A native modal dialog makes the page behind it inert, but Tab can still step out of the document (to the
  // browser's own controls). The panel keeps the focus inside itself: Tab on the last control goes to the
  // first one, Shift+Tab on the first goes to the last.
  const keepFocus = (event: KeyboardEvent<HTMLDialogElement>) => {
    if (event.key !== "Tab") return;
    const dialog = event.currentTarget;
    const items = Array.from(dialog.querySelectorAll<HTMLElement>(FOCUSABLE));
    if (items.length === 0) { event.preventDefault(); return; }
    const first = items[0], last = items[items.length - 1];
    const active = document.activeElement;
    const outside = !(active instanceof HTMLElement) || !dialog.contains(active) || active === dialog;
    if (event.shiftKey ? outside || active === first : outside || active === last) {
      event.preventDefault();
      (event.shiftKey ? last : first).focus();
    }
  };

  const event = signal?.event ?? null;
  const alert = signal?.alert ?? null;
  const shownAlertId = alert?.id ?? alertId;
  const history = audit?.id === shownAlertId && audit?.state === "ok" ? audit.events : [];
  const audited = audit?.id === shownAlertId && audit?.state === "ok";
  const conflict = history.some(({ kind }) => ((kind === "retired" || kind === "recovered") && !alert?.resolvedAt)
    || (kind === "acknowledged" && !alert?.acknowledgedAt));
  const closedLabel = history.some((row) => row.kind === "retired") ? t.event.retired
    : history.some((row) => row.kind === "recovered") ? t.event.recovered : t.resolved;
  const deviceStateLabel = device?.state ? c.devices[device.state] : null;
  // An alert outside the loaded list has no name to show, so its identifier is the title.
  const title = signal ? signalTitle(t, signal) : audit?.state === "ok" ? alertId ?? "—" : t.events;

  return (
    <dialog ref={ref} className={styles.details} aria-labelledby="mon-details-title" data-testid="mon-details"
      data-detached={detached} onKeyDown={keepFocus}
      onClose={() => {
        onClose();
        const previous = opener.current;
        opener.current = null;
        if (previous && previous !== document.body && previous.isConnected) previous.focus({ preventScroll: true });
        if (detached || !previous?.isConnected || previous === document.body || document.activeElement !== previous) {
          // Wait for the modal's inert state and the URL update to finish before focusing the feed.
          window.requestAnimationFrame(() => {
            if (!ref.current || ref.current.open) return;
            document.querySelector<HTMLButtonElement>('[data-block="signals"] button[data-tab][aria-pressed="true"]')?.focus({ preventScroll: true });
          });
        }
      }} onClick={(e) => { if (e.target === e.currentTarget) e.currentTarget.close(); }}>
      {open && (
        <div className={styles.detailsBody}>
          <header className={styles.detailsHead}>
            <div className={styles.detailsHeadText}>
              <p className="eyebrow">{signal ? (signal.source === "siem" ? c.feed.siem : c.feed.alert) : c.feed.alert}{signal?.source !== "siem" ? " · " + c[origin] : ""}</p>
              <h2 id="mon-details-title" className={styles.detailsTitle}>{title}</h2>
            </div>
            <button type="button" className="icon-btn" aria-label={d.close} onClick={() => ref.current?.close()}><Icon name="close" /></button>
          </header>

          {!signal && <p className={`small ${styles.sourceNote}`} role="status">{d.unknownAlert}</p>}
          {signal && detached && <p className={`small ${styles.sourceNote}`} role="status" data-testid="mon-detached">{d.leftList}</p>}

          {signal && event && (
            <dl className={styles.fields}>
              <Field label={d.time}>{formatUtc(signal.at)}</Field>
              <Field label={d.severity}><SignalBadge t={t} signal={signal} severityLabels={severityLabels} /></Field>
              <Field label={d.category}>{dash(event.category)}</Field>
              <Field label={d.source}>{dash(event.source)}</Field>
              <Field label={d.vendor}>{dash(event.vendor)}</Field>
              <Field label={d.device}>{dash(event.device)}</Field>
              <Field label={d.srcIp}><code>{endpoint(event.srcIp, event.srcPort)}</code></Field>
              <Field label={d.dstIp}><code>{endpoint(event.dstIp, event.dstPort)}</code></Field>
              <Field label={d.action}>{dash(event.action)}</Field>
              <Field label={d.repeats}>{dash(event.repeats)}</Field>
              {mode === "expert" && <Field label={d.key}><code>{signal.key}</code></Field>}
            </dl>
          )}

          {signal && alert && (
            <dl className={styles.fields}>
              <Field label={d.status}><SignalBadge t={t} signal={signal} severityLabels={severityLabels} /></Field>
              <Field label={d.device}>{dash(alert.deviceName)}</Field>
              <Field label={d.address}>{device?.address ? <code>{device.address}</code> : "—"}</Field>
              <Field label={d.deviceState}>{dash(deviceStateLabel)}</Field>
              <Field label={d.opened}>{formatUtcText(alert.openedAt)}</Field>
              <Field label={d.acknowledgedAt}>{formatUtcText(alert.acknowledgedAt)}</Field>
              <Field label={closedLabel}>{formatUtcText(alert.resolvedAt)}</Field>
              {mode === "expert" && <Field label={d.key}><code>{signal.key}</code></Field>}
            </dl>
          )}

          {signal && event && device?.id && (
            <dl className={styles.fields}>
              <Field label={d.address}>{device.address ? <code>{device.address}</code> : "—"}</Field>
              <Field label={d.deviceState}>{dash(deviceStateLabel)}</Field>
            </dl>
          )}

          {shownAlertId && (
            <section aria-labelledby="mon-details-audit">
              <h3 id="mon-details-audit">{t.events}</h3>
              {!audit || audit.id !== shownAlertId || audit.state === "loading" ? <p className="muted small" role="status" aria-busy="true">{d.auditLoading}</p>
                : audit.state === "ok" && audit.events.length > 0 ? (
                  <ol className={styles.audit} data-testid="mon-audit">
                    {audit.events.map((item, index) => (
                      <li key={index}>
                        <span>{item.kind ? t.event[item.kind] : "—"}</span>
                        <time className="muted small" dateTime={item.occurredAt ?? undefined}>{formatUtcText(item.occurredAt)}</time>
                      </li>
                    ))}
                  </ol>
                ) : (
                  <p className={`small ${styles.sourceNote}`} role="status" data-audit={audit.state}>
                    {audit.state === "missing" || audit.state === "ok" ? d.auditMissing
                      : audit.state === "forbidden" ? d.auditForbidden
                      : audit.state === "unauthorized" ? c.state.unauthorized : d.auditError}
                  </p>
                )}
            </section>
          )}

          {event && <p className="muted small">{c.scope.signalsNote} {d.rawNote}</p>}

          <section aria-labelledby="mon-details-actions">
            <h3 id="mon-details-actions">{d.actions}</h3>
            <div className="monitoring-actions">
              {event && <ScopedLink locale={locale} target="siem" reference={eventRef} className="btn small">{d.toSiem}</ScopedLink>}
              {device?.id && <ScopedLink locale={locale} target="assets" reference={assetRef ?? navigation?.system?.[device.id] ?? navigation?.overview?.[device.id]} className="btn small">{d.toAsset}</ScopedLink>}
              {alert && admin && !detached && !conflict && <ScopedLink locale={locale} target="incidents" reference={navigation?.incidents?.[alert.id]} className="btn small">{t.incident}</ScopedLink>}
              {alert && admin && !detached && audited && !conflict && !alert.acknowledgedAt && !alert.resolvedAt && (
                <form action={acknowledgeAlert.bind(null, locale, scope, alert.id)}>
                  <Submit label={t.ack} pending={t.loading} />
                </form>
              )}
              {!event && !alert && <Link className="btn small" href={`/${locale}/alerts`}>{c.feed.openAlerts}</Link>}
            </div>
          </section>
        </div>
      )}
    </dialog>
  );
}
