import type { SiemAttacker, SiemHour, SiemProblem } from "./directions";
import { glanceCopy } from "./glance-copy";
import type { Locale } from "./messages";
import { formatWhen } from "./secops-ui";
import type { Incident } from "./secops-copy";
import { EventTimeline, type TimelineItem } from "./viz/EventTimeline";
import { lastHours, type Series } from "./viz/buckets";
import { HourlyChart } from "./viz/Timeline";
import { fill } from "./zone-hero";

const SEVERITY_TONE: Record<string, TimelineItem["tone"]> = { critical: "critical", high: "high", medium: "medium", low: "info", information: "muted" };

/** 24 hourly columns: dangerous attacks, other attacks, device problems. */
export function ActivityChart({ locale, timeline, kind = "security" }: { locale: Locale; timeline: SiemHour[]; kind?: "security" | "system" }) {
  const g = glanceCopy[locale];
  const series: Series[] = kind === "system" ? [{ key: "problems", label: g.problems, tone: "info" }] : [
    { key: "severe", label: g.severe, tone: "critical" },
    { key: "other", label: g.otherAttacks, tone: "medium" },
    { key: "problems", label: g.problems, tone: "info" },
  ];
  const title = kind === "system" ? g.problemsTitle : g.activity;
  const buckets = lastHours(timeline.map((h) => ({
    at: h.hour, values: { severe: h.severe ?? 0, other: Math.max(0, h.attacks - (h.severe ?? 0)), problems: h.problems },
  })), 24);
  return (
    <section className="panel inventory-panel" aria-labelledby="glance-activity">
      <h2 id="glance-activity">{title}</h2>
      <p className="muted small">{kind === "system" ? g.problemsHint : g.activityHint}</p>
      <HourlyChart buckets={buckets} series={series} label={title} empty={g.quiet} tableLabel={g.table} hourHeader={g.hour} totalLabel={g.total} />
    </section>
  );
}

/** Newest first: incidents, attacker addresses and device problems, at most `limit`. */
export function RecentEvents({ locale, incidents = [], attackers = [], problems = [], extra = [], limit = 8 }: {
  locale: Locale; incidents?: Incident[]; attackers?: SiemAttacker[]; problems?: SiemProblem[]; extra?: TimelineItem[]; limit?: number;
}) {
  const g = glanceCopy[locale];
  const items: TimelineItem[] = [
    ...incidents.map((i) => ({ at: i.created_at, tone: SEVERITY_TONE[i.severity] ?? "muted", tag: g.tags.incident, text: `${i.ref} ${i.title}`, href: `/${locale}/incidents/${i.id}` })),
    ...attackers.map((a) => ({
      at: a.last_seen, tone: (a.intel?.verdict === "malicious" ? "critical" : "high") as TimelineItem["tone"], tag: g.tags.attacker,
      text: fill(g.attackFrom, { ip: a.ip, cc: a.country ? ` (${a.country})` : "", n: a.events, names: a.attacks.filter(Boolean).slice(0, 2).join(", ") }),
      href: `/${locale}/siem?ip=${encodeURIComponent(a.ip)}`,
    })),
    ...problems.map((p) => ({ at: p.occurred_at, tone: SEVERITY_TONE[p.severity] ?? "medium", tag: g.tags.problem, text: [p.device ?? p.source, p.name, p.subject].filter(Boolean).join(" · "), href: `/${locale}/siem?family=system` })),
    ...extra,
  ].sort((a, b) => b.at.localeCompare(a.at)).slice(0, limit);
  return (
    <section className="panel inventory-panel" aria-labelledby="glance-recent">
      <h2 id="glance-recent">{g.recent}</h2>
      <EventTimeline items={items} empty={g.recentEmpty} when={formatWhen(locale)} />
    </section>
  );
}

/** One stacked bar: how much of the inventory is tested, waiting for a test, or outside any approved scope. */
export function SurfaceCoverage({ locale, totals }: { locale: Locale; totals: { assets: number; in_scope: number; out_of_scope: number; tested_90d: number } }) {
  const g = glanceCopy[locale];
  const parts = [
    { key: "tested", label: g.tested, value: totals.tested_90d, tone: "info" },
    { key: "untested", label: g.untested, value: Math.max(0, totals.in_scope - totals.tested_90d), tone: "medium" },
    { key: "out", label: g.outOfScope, value: totals.out_of_scope, tone: "muted" },
  ];
  const total = parts.reduce((a, p) => a + p.value, 0);
  return (
    <section className="panel inventory-panel" aria-labelledby="glance-surface">
      <h2 id="glance-surface">{g.surface}</h2>
      <p className="muted small">{g.surfaceHint}</p>
      <div className="hourly">
        <div className="coverage-bar" role="img" aria-label={`${g.surface}: ${parts.map((p) => `${p.label} ${p.value}`).join(", ")}`}>
          {total > 0 && parts.filter((p) => p.value > 0).map((p) => (
            <span key={p.key} className={`tone-${p.tone}`} style={{ flexGrow: p.value }} title={`${p.label}: ${p.value}`} />
          ))}
        </div>
        <ul className="hourly-legend coverage-legend" role="list">
          {parts.map((p) => <li key={p.key}><i className={`sw tone-${p.tone}`} aria-hidden="true" />{p.label} <b>{p.value}</b></li>)}
          <li>{totals.assets} {g.assetsWord}</li>
        </ul>
      </div>
    </section>
  );
}

type RiskTarget = { id: string; name: string; ip: string; findings: Record<string, number>; worst: string | null; days_since_test: number | null };
const WEIGHT: Record<string, number> = { critical: 40, high: 10, medium: 3, low: 1, info: 0 };

/** Top five targets by weighted open findings, as bars with the plain count and when they were last tested. */
export function RiskyTargets({ locale, targets }: { locale: Locale; targets: RiskTarget[] }) {
  const g = glanceCopy[locale];
  const scored = targets.map((t) => ({ t, score: Object.entries(t.findings).reduce((a, [k, n]) => a + (WEIGHT[k] ?? 0) * n, 0),
    open: Object.values(t.findings).reduce((a, n) => a + n, 0) }))
    .filter((x) => x.open > 0).sort((a, b) => b.score - a.score).slice(0, 5);
  const max = Math.max(1, ...scored.map((x) => x.score));
  return (
    <section className="panel inventory-panel" aria-labelledby="glance-risky">
      <h2 id="glance-risky">{g.risky}</h2>
      {!scored.length ? <p className="muted small">{g.riskyEmpty}</p> : (
        <ol className="risk-list">{scored.map(({ t, score, open }) => (
          <li key={t.id}>
            <span className="risk-name"><b>{t.name}</b> <code>{t.ip}</code></span>
            <span className={`risk-bar tone-${t.worst === "critical" ? "critical" : t.worst === "high" ? "high" : "medium"}`} style={{ width: `${(score / max) * 100}%` }} />
            <span className="muted small">{open} {g.findingsWord} · {t.days_since_test === null ? g.neverTested : fill(g.daysAgo, { n: t.days_since_test })}</span>
          </li>
        ))}</ol>
      )}
    </section>
  );
}
