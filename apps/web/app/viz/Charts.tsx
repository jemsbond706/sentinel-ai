import type { CSSProperties } from "react";

// Dependency-free SVG charts. Server-renderable, theme-aware (colors come from CSS tokens),
// and each carries an accessible name plus a text alternative.

type Tone = "healthy" | "critical" | "high" | "medium" | "info" | "muted" | "accent";
const tone = (name: Tone) => `var(--c-${name})`;

export function Sparkline({ values, label, unit = "", width = 120, height = 28 }: {
  values: (number | null)[]; label: string; unit?: string; width?: number; height?: number;
}) {
  const points = values.flatMap((value, index) => (value === null ? [] : [{ value, index }]));
  if (points.length < 2) return <span className="spark-empty" role="img" aria-label={label}>—</span>;
  const max = Math.max(...points.map((p) => p.value));
  const min = Math.min(...points.map((p) => p.value));
  const span = Math.max(max - min, 1);
  const x = (index: number) => (index / Math.max(values.length - 1, 1)) * (width - 2) + 1;
  const y = (value: number) => height - 3 - ((value - min) / span) * (height - 6);
  const path = points.map((p, i) => `${i ? "L" : "M"}${x(p.index).toFixed(1)} ${y(p.value).toFixed(1)}`).join("");
  const last = points[points.length - 1];
  return (
    <svg className="spark" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`${label}: ${last.value}${unit}`}>
      <title>{`${label}: min ${min}${unit}, max ${max}${unit}`}</title>
      <path d={path} fill="none" stroke={tone("accent")} strokeWidth="1.5" strokeLinejoin="round" />
      <circle cx={x(last.index)} cy={y(last.value)} r="2" fill={tone("accent")} />
    </svg>
  );
}

export function Donut({ slices, label, center }: {
  slices: { key: string; label: string; value: number; tone: Tone }[]; label: string; center?: string;
}) {
  const total = slices.reduce((sum, slice) => sum + slice.value, 0);
  const radius = 15.915; // circumference 100
  let offset = 25;
  return (
    <div className="donut">
      <svg viewBox="0 0 42 42" role="img" aria-label={`${label}: ${slices.map((s) => `${s.label} ${s.value}`).join(", ")}`}>
        <circle cx="21" cy="21" r={radius} fill="none" stroke="var(--border)" strokeWidth="5" />
        {total > 0 && slices.filter((s) => s.value > 0).map((slice) => {
          const share = (slice.value / total) * 100;
          const node = (
            <circle key={slice.key} cx="21" cy="21" r={radius} fill="none" stroke={tone(slice.tone)} strokeWidth="5"
              strokeDasharray={`${share} ${100 - share}`} strokeDashoffset={offset} />
          );
          offset -= share;
          return node;
        })}
        <text x="21" y="22.5" textAnchor="middle" className="donut-center">{center ?? total}</text>
      </svg>
      <ul className="legend" role="list">
        {slices.map((slice) => (
          <li key={slice.key}><i style={{ background: tone(slice.tone) }} aria-hidden="true" />{slice.label}<b>{slice.value}</b></li>
        ))}
      </ul>
    </div>
  );
}

export function Gauge({ value, label, band, display }: {
  value: number | null; label: string; band: "healthy" | "attention" | "critical" | "unknown"; display: string;
}) {
  const colour = band === "healthy" ? tone("healthy") : band === "attention" ? tone("medium") : band === "critical" ? tone("critical") : tone("muted");
  const length = 94.25; // half circle, r=30
  const filled = value === null ? 0 : (Math.max(0, Math.min(100, value)) / 100) * length;
  return (
    <svg className="gauge" viewBox="0 0 80 48" role="img" aria-label={`${label}: ${display}`}>
      <path d="M10 40 A30 30 0 0 1 70 40" fill="none" stroke="var(--border)" strokeWidth="7" strokeLinecap="round" />
      {filled > 0 && <path d="M10 40 A30 30 0 0 1 70 40" fill="none" stroke={colour} strokeWidth="7" strokeLinecap="round"
        strokeDasharray={`${filled} ${length}`} />}
      <text x="40" y="38" textAnchor="middle" className="gauge-value">{display}</text>
    </svg>
  );
}

/** Column chart over time buckets (e.g. alerts opened per hour). `labels` marks first/last tick only. */
export function TimeBars({ values, label, first, last, empty }: {
  values: number[]; label: string; first: string; last: string; empty: string;
}) {
  const max = Math.max(...values, 0);
  if (max === 0) return <p className="muted small" role="status">{empty}</p>;
  const step = 100 / values.length;
  return (
    <figure className="timebars">
      <svg viewBox="0 0 100 40" preserveAspectRatio="none" role="img"
        aria-label={`${label}: ${values.reduce((a, b) => a + b, 0)}`}>
        {[0, 0.5, 1].map((line) => <line key={line} x1="0" x2="100" y1={38 - line * 36} y2={38 - line * 36} stroke="var(--border)" strokeWidth=".3" vectorEffect="non-scaling-stroke" />)}
        {values.map((value, index) => value > 0 && (
          <rect key={index} x={index * step + step * 0.12} width={step * 0.76}
            y={38 - (value / max) * 36} height={(value / max) * 36} fill={tone("high")} rx=".6" />
        ))}
      </svg>
      <figcaption><span>{first}</span><span>max {max}</span><span>{last}</span></figcaption>
    </figure>
  );
}

export function StatusGrid({ cells, label }: {
  cells: { key: string; label: string; state: "up" | "down" | "unknown" }[]; label: string;
}) {
  return (
    <ul className="status-grid" role="list" aria-label={label}>
      {cells.map((cell) => (
        <li key={cell.key} className={`cell ${cell.state}`} title={cell.label}>
          <span className="sr-only">{cell.label}</span>
        </li>
      ))}
    </ul>
  );
}

export function Bar({ value, max, tone: t = "accent", label }: { value: number; max: number; tone?: Tone; label: string }) {
  const style = { "--w": `${max ? Math.round((value / max) * 100) : 0}%`, "--c": tone(t) } as CSSProperties;
  return <span className="hbar" style={style} role="img" aria-label={label}><i /></span>;
}
