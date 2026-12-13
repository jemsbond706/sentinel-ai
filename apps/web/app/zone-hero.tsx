import Link from "next/link";
import type { ReactNode } from "react";
import type { Locale } from "./messages";
import type { Mode } from "./preferences";
import { Donut, Gauge } from "./viz/Charts";
import { zonesCopy } from "./zones-copy";

export type Step = { text: string; href: string };
type Tone = "calm" | "warn" | "critical";

/**
 * The first thing on a zone page: one plain sentence (the verdict), the one or two pictures that back it,
 * and what to do next. Simple mode also explains each picture in everyday words.
 */
export function ZoneHero({ locale, mode, verdict, tone, visuals, steps }: {
  locale: Locale; mode: Mode; verdict: string; tone: Tone;
  visuals: { title: string; hint: string; node: ReactNode }[]; steps: Step[];
}) {
  const z = zonesCopy[locale];
  return (
    <section className={`zone-hero hero-${tone}`} aria-label={verdict}>
      <p className="hero-verdict" role="status"><span className="hero-dot" aria-hidden="true" />{verdict}</p>
      <div className="hero-body">
        {visuals.map((v) => (
          <figure key={v.title} className="hero-visual">
            <figcaption>{v.title}</figcaption>
            {v.node}
            {mode === "easy" && <p className="hero-hint"><b>{z.hero.meaning}</b> {v.hint}</p>}
          </figure>
        ))}
        <div className="hero-steps">
          <h3>{z.hero.next}</h3>
          {steps.length ? (
            <ol>{steps.slice(0, 3).map((s) => <li key={s.text}><Link href={`/${locale}${s.href}`}>{s.text} <span aria-hidden="true">→</span></Link></li>)}</ol>
          ) : <p className="muted">{z.hero.nothing}</p>}
        </div>
      </div>
    </section>
  );
}

export const fill = (template: string, values: Record<string, string | number>) =>
  template.replace(/\{(\w+)\}/g, (_, key: string) => String(values[key] ?? ""));

/** Severity split as a donut. Severity is a state, so it uses the reserved status colours with a legend. */
export function SeverityDonut({ locale, label, counts }: {
  locale: Locale; label: string; counts: { critical: number; high: number; medium?: number; low?: number; other?: number };
}) {
  const s = zonesCopy[locale].hero.sev;
  const slices = [
    { key: "critical", label: s.critical, value: counts.critical, tone: "critical" as const },
    { key: "high", label: s.high, value: counts.high, tone: "high" as const },
    ...(counts.medium !== undefined ? [{ key: "medium", label: s.medium, value: counts.medium, tone: "medium" as const }] : []),
    ...(counts.low !== undefined ? [{ key: "low", label: s.low, value: counts.low, tone: "info" as const }] : []),
    ...(counts.other !== undefined ? [{ key: "other", label: s.other, value: counts.other, tone: "muted" as const }] : []),
  ];
  return <Donut slices={slices} label={label} />;
}

export function ScoreGauge({ value, label, band, display }: { value: number | null; label: string; band: "healthy" | "attention" | "critical" | "unknown"; display: string }) {
  return <Gauge value={value} band={band} label={label} display={display} />;
}
