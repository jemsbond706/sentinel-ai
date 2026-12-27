import Link from "next/link";
import { formatWhen } from "./secops-ui";
import { siemCopy } from "./siem-copy";
import { SevChip, type SiemEvent } from "./siem-ui";
import { soarCopy, type Action, type Trigger } from "./soar-copy";
import { socCopy } from "./soc-copy";
import { TimeBars } from "./viz/Charts";
import type { Locale } from "./messages";

type Sev = SiemEvent["severity"];
export type SocSummary = {
  counts: { attack: Partial<Record<Sev, number>>; system: Partial<Record<Sev, number>> };
  timeline: { hour: string; attacks: number; problems: number }[];
  attackers: { ip: string; events: number; last_seen: string; country: string | null; attacks: string[] }[];
  attacks: { name: string; vendor: string | null; events: number; sources: number }[];
  open_problems: SiemEvent[];
  analyzer: { online: boolean };
};
export type SocRule = { id: string; name: string; enabled: boolean; trigger: Trigger; actions: Action[]; fired: number; last_fired_at: string | null };
export type SocRun = { id: number; rule: string; subject: string; started_at: string; status: string; incident_seq: number | null };
export type SocSoar = {
  rules: SocRule[]; runs: SocRun[];
  waiting: Record<string, number>;
  stats: { runs_24h: number; enabled: number; rules: number };
};

const sum = (o: Partial<Record<string, number>>) => Object.values(o).reduce<number>((a, b) => a + (b ?? 0), 0);
const LEVEL_TONE: Record<number, string> = { 1: "critical", 2: "high", 3: "medium", 4: "info", 5: "healthy" };
const RUN_TONE: Record<string, string> = { done: "healthy", running: "info", failed: "critical", skipped: "muted" };

export function SocConsole({ locale, level, summary, events, soar, posture }: {
  locale: Locale; level: 1 | 2 | 3 | 4 | 5; summary: SocSummary; events: SiemEvent[];
  soar: SocSoar; posture: { score: number; grade: "good" | "fair" | "poor" } | null;
}) {
  const t = socCopy[locale];
  const ts = siemCopy[locale];
  const tz = soarCopy[locale];
  const when = formatWhen(locale);
  const attacks = sum(summary.counts.attack);
  const tone = LEVEL_TONE[level];
  const kpis = [
    { k: "attacks", v: attacks, tone: "high" },
    { k: "critical", v: summary.counts.attack.critical ?? 0, tone: "critical" },
    { k: "attackers", v: summary.attackers.length, tone: "medium" },
    { k: "problems", v: summary.open_problems.length, tone: "high" },
    { k: "automations", v: soar.stats.enabled, tone: "healthy" },
    { k: "runs24h", v: soar.stats.runs_24h, tone: "accent" },
  ] as const;
  const enabledRules = soar.rules.filter((r) => r.enabled);
  const queues = Object.entries(soar.waiting).filter(([, n]) => n > 0);

  return (
    <div className="soc">
      <div className={`soc-level tone-${tone}`}>
        <span className="soc-level-badge">{level}</span>
        <div>
          <span className="soc-level-label">{t.level}</span>
          <strong>{t.levels[level]}</strong>
        </div>
        <span className={`chip kind-chip ${summary.analyzer.online ? "kind-live" : "kind-planned"}`}>
          {summary.analyzer.online ? "● SIEM" : "○ SIEM"}
        </span>
        {posture && <span className="muted small soc-posture">{t.posture}: <strong>{posture.score}/100</strong></span>}
      </div>

      <dl className="soc-kpis">
        {kpis.map((kpi) => (
          <div key={kpi.k} className={`soc-kpi tone-${kpi.tone}`}>
            <dt>{t.kpi[kpi.k]}</dt>
            <dd>{kpi.v}</dd>
          </div>
        ))}
      </dl>

      <div className="soc-grid">
        {/* Live event stream — the SIEM tail */}
        <section className="soc-panel soc-stream-panel" aria-labelledby="soc-stream">
          <header className="soc-panel-head">
            <h2 id="soc-stream">{t.stream} <span className="muted small">· {t.streamHint}</span></h2>
            <Link className="small" href={`/${locale}/siem`}>{t.openSiem}</Link>
          </header>
          {!events.length ? <p className="muted">{t.noStream}</p> : (
            <ol className="soc-stream" role="list">
              {events.map((e) => (
                <li key={e.id} className={`soc-row sev-${e.severity}`}>
                  <time className="soc-row-time" title={when(e.occurred_at)}>{e.occurred_at.slice(11, 19)}</time>
                  <SevChip locale={locale} severity={e.severity} />
                  <span className="soc-row-name">
                    <strong>{e.family === "attack" ? e.name : ts.categories[e.category] ?? e.category}</strong>
                    {e.family === "system" && e.subject ? ` — ${e.subject}` : ""}
                  </span>
                  <span className="soc-row-src muted small">{[e.src_ip, e.source, e.device].filter(Boolean).join(" · ") || "—"}</span>
                </li>
              ))}
            </ol>
          )}
        </section>

        {/* Correlation */}
        <section className="soc-panel" aria-labelledby="soc-corr">
            <h2 id="soc-corr">{t.correlation}</h2>
            <h3 className="soc-sub">{t.attackers}</h3>
            {!summary.attackers.length ? <p className="muted small">{t.noAttackers}</p> : (
              <ul className="soc-list" role="list">
                {summary.attackers.slice(0, 6).map((a) => (
                  <li key={a.ip}>
                    <Link href={`/${locale}/hunting?q=${encodeURIComponent(a.ip)}`}><code>{a.ip}</code></Link>
                    {a.country ? <span className="muted small"> · {a.country}</span> : null}
                    <span className="soc-count">{a.events}</span>
                  </li>
                ))}
              </ul>
            )}
            {summary.attacks.length > 0 && <>
              <h3 className="soc-sub">{t.attacks}</h3>
              <ul className="soc-list" role="list">
                {summary.attacks.slice(0, 5).map((a) => (
                  <li key={`${a.name}-${a.vendor}`}><span className="soc-truncate">{a.name}</span><span className="soc-count">{a.events}</span></li>
                ))}
              </ul>
            </>}
            <h3 className="soc-sub">{t.timeline}</h3>
            <TimeBars values={summary.timeline.map((r) => r.attacks)} label={t.timeline}
              first={summary.timeline[0]?.hour?.slice(11, 16) ?? ""} last={summary.timeline.at(-1)?.hour?.slice(11, 16) ?? ""}
              empty={t.noStream} />
          </section>

          <section className="soc-panel" aria-labelledby="soc-soar">
            <header className="soc-panel-head">
              <h2 id="soc-soar">{t.automation}</h2>
              <Link className="small" href={`/${locale}/automation`}>{t.openSoar}</Link>
            </header>
            <h3 className="soc-sub">{t.rules} <span className="muted small">· {t.rulesHint}</span></h3>
            {!enabledRules.length ? <p className="muted small">{t.noRules}</p> : (
              <ul className="soc-rules" role="list">
                {enabledRules.slice(0, 6).map((r) => (
                  <li key={r.id}>
                    <span className="soc-rule-dot" aria-hidden="true" />
                    <span className="soc-rule-name"><strong>{r.name}</strong>
                      <span className="muted small"> · {tz.triggers[r.trigger]} → {r.actions.map((a) => tz.actions[a]).join(", ")}</span>
                    </span>
                    <span className="muted small soc-rule-fired">{r.fired} {t.fired}</span>
                  </li>
                ))}
              </ul>
            )}
            <h3 className="soc-sub">{t.runs}</h3>
            {!soar.runs.length ? <p className="muted small">{t.noRuns}</p> : (
              <ul className="soc-list" role="list">
                {soar.runs.slice(0, 5).map((run) => (
                  <li key={run.id}>
                    <span className={`chip sev sev-${RUN_TONE[run.status] ?? "muted"}`}>{run.status}</span>
                    <span className="soc-truncate"> {run.rule}{run.subject ? ` — ${run.subject}` : ""}
                      {run.incident_seq ? <Link className="small" href={`/${locale}/incidents`}> #{run.incident_seq}</Link> : null}
                    </span>
                    <span className="muted small soc-rule-fired">{when(run.started_at)}</span>
                  </li>
                ))}
              </ul>
            )}
            {queues.length > 0 && <>
              <h3 className="soc-sub">{t.queues}</h3>
              <ul className="soc-queues" role="list">
                {queues.map(([key, n]) => (
                  <li key={key}><span className="soc-truncate">{t.queueNames[key] ?? key}</span><span className="soc-count tone-high">{n}</span></li>
                ))}
              </ul>
            </>}
          </section>
      </div>
    </div>
  );
}
