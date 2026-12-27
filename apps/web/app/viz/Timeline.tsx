"use client";

import { useState } from "react";

/**
 * Hourly stacked columns for the last N hours: one glance shows when things happened and how bad.
 * Series use the reserved status colours (severity is a state) and always come with a legend and a table view.
 * Hover or focus a column for its exact figures; missing hours are drawn as zero, so gaps are real quiet.
 */
import type { Bucket, Series } from "./buckets";
export type { Bucket, Series } from "./buckets";

const timeOnly = (iso: string) => `${new Date(iso).toISOString().slice(11, 13)}:00`;
/** `YYYY-MM-DD HH:00` (UTC): needed when the window is longer than a day's worth of distinct hours. */
const dateAndTime = (iso: string) => `${new Date(iso).toISOString().slice(0, 10)} ${timeOnly(iso)}`;

/**
 * `withDate` is for a window in which the same clock hour appears twice (Monitoring's 25 columns: the first and
 * the last column are the same hour of two different days). Column names, the tooltip and the table then carry
 * the date, and a line under the axis names the first and the last hour in full. Without it nothing changes
 * for the other pages.
 */
export function HourlyChart({ buckets, series, label, empty, tableLabel, hourHeader, totalLabel, withDate = false }: {
  buckets: Bucket[]; series: Series[]; label: string; empty: string; tableLabel: string; hourHeader: string; totalLabel: string;
  withDate?: boolean;
}) {
  const hourLabel = withDate ? dateAndTime : timeOnly;
  const [active, setActive] = useState<number | null>(null);
  const totals = buckets.map((b) => series.reduce((sum, s) => sum + (b.values[s.key] ?? 0), 0));
  const max = Math.max(0, ...totals);
  const sums = series.map((s) => buckets.reduce((sum, b) => sum + (b.values[s.key] ?? 0), 0));
  const shown = active !== null && active < buckets.length ? active : null;
  return (
    <figure className="hourly" aria-label={label}>
      <ul className="hourly-legend" role="list">
        {series.map((s, i) => <li key={s.key}><i className={`sw tone-${s.tone}`} aria-hidden="true" />{s.label} <b>{sums[i]}</b></li>)}
      </ul>
      {max === 0 ? <p className="muted small" role="status">{empty}</p> : <>
        <div className="hourly-plot" onMouseLeave={() => setActive(null)}>
          <span className="hourly-max" aria-hidden="true">{max}</span>
          <div className="hourly-cols" role="list">
            {buckets.map((b, i) => (
              <button key={b.at} type="button" role="listitem" className={`hourly-col${shown === i ? " is-active" : ""}`} data-hour={b.at}
                aria-label={`${hourLabel(b.at)} UTC: ${series.map((s) => `${s.label} ${b.values[s.key] ?? 0}`).join(", ")}`}
                onMouseEnter={() => setActive(i)} onFocus={() => setActive(i)} onBlur={() => setActive(null)}>
                <span className="hourly-stack" style={{ height: `${(totals[i] / max) * 100}%` }}>
                  {series.map((s) => (b.values[s.key] ?? 0) > 0 && (
                    <span key={s.key} className={`seg tone-${s.tone}`} style={{ flexGrow: b.values[s.key] }} />
                  ))}
                </span>
              </button>
            ))}
          </div>
          {shown !== null && (
            <div className="hourly-tip" role="status" style={{ left: `clamp(min(50%, 7rem), ${((shown + 0.5) / buckets.length) * 100}%, max(50%, 100% - 7rem))` }}>
              <b>{hourLabel(buckets[shown].at)} UTC</b>
              {series.map((s) => <span key={s.key}><i className={`sw tone-${s.tone}`} aria-hidden="true" />{s.label}: <b>{buckets[shown].values[s.key] ?? 0}</b></span>)}
            </div>
          )}
        </div>
        <div className="hourly-axis" aria-hidden="true">
          {buckets.map((b, i) => <span key={b.at}>{i % 6 === 0 || i === buckets.length - 1 ? timeOnly(b.at) : ""}</span>)}
        </div>
        {withDate && buckets.length > 0 && (
          <div className="hourly-range" aria-hidden="true" data-testid="hourly-range">
            <span>{dateAndTime(buckets[0].at)}</span><span>{dateAndTime(buckets[buckets.length - 1].at)} UTC</span>
          </div>
        )}
      </>}
      <details className="hourly-table">
        <summary>{tableLabel}</summary>
        <div className="table-wrap"><table className="sec-table">
          <thead><tr><th scope="col">{hourHeader}</th>{series.map((s) => <th key={s.key} scope="col">{s.label}</th>)}<th scope="col">{totalLabel}</th></tr></thead>
          <tbody>{buckets.map((b, i) => totals[i] > 0 && (
            <tr key={b.at} data-hour={b.at}><td>{hourLabel(b.at)}</td>{series.map((s) => <td key={s.key}>{b.values[s.key] ?? 0}</td>)}<td><b>{totals[i]}</b></td></tr>
          ))}</tbody>
        </table></div>
      </details>
    </figure>
  );
}
