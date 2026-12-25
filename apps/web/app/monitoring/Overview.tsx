import type { ReactNode } from "react";
import type { MonitoringCopy } from "../monitoring-copy";
import type { Mode } from "../preferences";
import { Icon, type IconName } from "../shell/Icon";
import {
  ALERT_LIMIT, DEVICE_COUNT_LIMIT, scheduledDown, alertOrigins, alertStats, centerStatus, fill, type Level, type Snapshot,
} from "./model";
import styles from "./monitoring.module.css";

type Tone = "critical" | "warning" | "ok" | "neutral";
const LEVEL_ICON: Record<Level, IconName> = { critical: "alert", warning: "bell", normal: "shield", unknown: "clock" };
// Colour is never the only carrier of meaning: each tone also has a sign, and the label says the rest.
const TONE_SIGN: Record<Tone, string> = { critical: "▲", warning: "!", ok: "✓", neutral: "○" };

function Kpi({ id, label, value, sub, tone, noData, chips }: {
  id: string; label: string; value: ReactNode | null; sub?: ReactNode; tone: Tone; noData: string; chips?: ReactNode;
}) {
  const shown = value === null ? "neutral" : tone;
  return (
    <div className={`${styles.kpi} ${styles[`tone-${shown}`]}`} data-kpi={id} data-tone={shown}>
      <dt>{label}{chips}</dt>
      <dd>
        {value === null ? <span className={styles.noData}>{noData}</span> : (
          <span className={styles.kpiValue}><span className={styles.sign} aria-hidden="true">{TONE_SIGN[shown]}</span>{value}</span>
        )}
        {value !== null && sub ? <span className={styles.kpiSub}>{sub}</span> : null}
      </dd>
    </div>
  );
}

/** The first screen: one verdict, a plain summary built only from confirmed figures, and the indicators. */
export function Overview({ t, mode, snapshot }: { t: MonitoringCopy; mode: Mode; snapshot: Snapshot }) {
  const c = t.center;
  const technical = mode !== "easy";
  const system = snapshot.system.data;
  const counts = snapshot.summary.data?.counts ?? null;
  const alerts = alertStats(snapshot.alerts.data);
  // The verdict looks at all five sources. Figures kept from an earlier round can still show a problem, but
  // they cannot confirm that all is well; neither can a round in which any source (the signal feed and
  // `/monitoring` included) failed, was refused or answered only in part.
  const { status, missing: missingKeys } = centerStatus(snapshot);
  const origin = alertOrigins(snapshot, true);
  const missing = missingKeys.map((key) => c.sources[key]);

  const lines: string[] = [];
  if (system) {
    const s = system.totals;
    lines.push(s.devices === 0 ? c.sum.noDevices : fill(c.sum.devices, { up: s.up, total: s.devices }));
    if (s.down > 0) lines.push(fill(c.sum.down, { n: s.down }));
    if (s.stale > 0) lines.push(fill(c.sum.stale, { n: s.stale }));
    if (s.unknown > 0) lines.push(fill(c.sum.unknown, { n: s.unknown }));
  }
  const missed = scheduledDown(snapshot);
  if (missed) lines.push(t.schedule + " · " + fill(c.sum.down, { n: missed }));
  if (counts) lines.push(fill(c.sum.signals, { n: counts.total, severe: counts.severe }));
  if (alerts) lines.push(fill(c.sum.alerts, { open: alerts.open, unack: alerts.unacknowledged }));

  const outdated = (stale: boolean) => (stale ? <span className={`chip sev-muted ${styles.chipGap}`}>{c.outdated}</span> : null);
  const totals = system?.totals ?? null;

  return (
    <section className={`panel ${styles.overview}`} aria-labelledby="mon-overview" data-block="overview" data-level={status.level}
      data-outdated={status.outdated} data-partial={status.partial} data-reasons={status.reasons.join(" ")}>
      <div className={`${styles.verdict} ${styles[`level-${status.level}`]}`}>
        <span className={styles.verdictIcon} aria-hidden="true"><Icon name={LEVEL_ICON[status.level]} size={22} /></span>
        <div className={styles.verdictText}>
          <h2 id="mon-overview" className={styles.verdictTitle}>
            <span className="muted">{c.overview}:</span> <span data-testid="mon-level">{c.level[status.level]}</span>
          </h2>
          <p className="muted small">{c.levelHint[status.level]}</p>
        </div>
      </div>
      {lines.length > 0 && <ul className={styles.summary} data-testid="mon-summary">{lines.map((line) => <li key={line}>{line}</li>)}</ul>}
      {missing.length > 0 && <p className={`small ${styles.partial}`} role="status" data-testid="mon-partial">{fill(c.partial, { sources: missing.join(", ") })}</p>}

      <dl className={styles.kpis}>
        <Kpi id="devices-up" label={c.kpi.devicesUp} noData={c.noData} chips={outdated(snapshot.system.stale)}
          value={totals ? totals.up : null} tone={totals && totals.devices > 0 && totals.up === totals.devices ? "ok" : "neutral"}
          sub={totals ? <>{fill(c.kpi.of, { total: totals.devices })}{technical ? <><br />{fill(c.kpi.staleUnknown, { stale: totals.stale, unknown: totals.unknown })}</> : null}</> : null} />
        <Kpi id="devices-down" label={c.kpi.devicesDown} noData={c.noData} chips={outdated(snapshot.system.stale)}
          value={totals ? totals.down : null} tone={totals && totals.down > 0 ? "critical" : "ok"} />
        <Kpi id="channels" label={c.kpi.channels} noData={c.noData} chips={outdated(snapshot.system.stale)}
          value={totals ? totals.channelsAlive : null} sub={totals ? fill(c.kpi.of, { total: totals.channels }) : null}
          tone={!totals || totals.channels === 0 ? "neutral" : totals.channelsAlive < totals.channels ? "warning" : "ok"} />
        <Kpi id="signals" label={c.kpi.signals} noData={c.noData} chips={outdated(snapshot.summary.stale)}
          value={counts ? counts.total : null} tone="neutral"
          sub={counts && technical ? fill(c.kpi.rest, { medium: counts.byLevel.medium, low: counts.byLevel.low, information: counts.byLevel.information }) : null} />
        <Kpi id="severe" label={c.kpi.severe} noData={c.noData} chips={outdated(snapshot.summary.stale)}
          value={counts ? counts.severe : null} tone={counts && counts.severe > 0 ? "critical" : "ok"}
          sub={counts && technical ? fill(c.kpi.levels, { critical: counts.byLevel.critical, high: counts.byLevel.high }) : null} />
        <Kpi id="open-alerts" label={c.kpi.openAlerts} noData={c.noData}
          chips={<>{origin ? <span className={[styles.chipGap, "chip kind-chip", origin === "simulated" ? "kind-simulated" : ""].join(" ")}>{c[origin]}</span> : null}{outdated(snapshot.alerts.stale)}</>}
          value={alerts ? alerts.open : null} tone={alerts && alerts.open > 0 ? "warning" : "ok"}
          sub={alerts ? fill(c.kpi.unack, { n: alerts.unacknowledged }) : null} />
      </dl>

      {(alerts?.capped || snapshot.alertsCapped || (technical && system)) && (
        <p className={`muted small ${styles.scope}`} data-testid="mon-scope">
          {(alerts?.capped || snapshot.alertsCapped) ? <span>{fill(c.scope.alerts, { n: ALERT_LIMIT })} </span> : null}
          {technical && system ? <span>{fill(c.scope.system, { limit: DEVICE_COUNT_LIMIT })}</span> : null}
        </p>
      )}
    </section>
  );
}
