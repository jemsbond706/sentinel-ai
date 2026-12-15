import Link from "next/link";
import { isOk, type Loaded } from "../api";
import { dashboardCopy, RESOURCE_TOPICS, SERVICE_TOPICS, type PostureFactor } from "../dashboard-copy";
import type { Locale } from "../messages";
import { formatDuration } from "../metrics";
import { copy } from "../ui-copy";
import { Gauge, TimeBars } from "../viz/Charts";
import type { Dashboard } from "./data";
import { hourly, type DeviceProblem, type SecuritySummary } from "./security-types";
import { Kpi, Widget, formatTime } from "./Widget";

type Span = 3 | 4 | 5 | 6 | 8 | 12;
const band = { good: "healthy", fair: "attention", poor: "critical" } as const;
const tone = { good: "healthy", fair: "medium", poor: "critical" } as const;

function stateOf<T>(loaded: Loaded<T> | null, empty?: (data: T) => boolean) {
  if (!loaded) return "error" as const;
  if (!isOk(loaded)) return loaded.state;
  return empty?.(loaded.data) ? ("empty" as const) : ("ok" as const);
}
const summary = (d: Dashboard): SecuritySummary | null => (isOk(d.security) ? d.security.data : null);

/** Posture, events per second and mean time to detect as KPI tiles (expert header). */
export function SecurityKpis({ locale, d }: { locale: Locale; d: Dashboard }) {
  const c = dashboardCopy[locale];
  const s = summary(d);
  const na = copy[locale].dash.na;
  return <>
    <Kpi label={c.posture} value={s ? s.posture.score : na} hint={s ? c.grades[s.posture.grade] : undefined}
      tone={s ? tone[s.posture.grade] : "muted"} />
    <Kpi label={c.eps} value={s ? s.events.per_second.toFixed(2) : na} hint={c.epsHint} />
    <Kpi label={c.mttd} value={s?.mttd.seconds != null ? formatDuration(s.mttd.seconds * 1000, copy[locale].units) : na}
      hint={s ? (s.mttd.incidents ? c.mttdHint.replace("{n}", String(s.mttd.incidents)) : c.mttdNone) : undefined} />
  </>;
}

export function PostureWidget({ locale, d, span = 4 }: { locale: Locale; d: Dashboard; span?: Span }) {
  const c = dashboardCopy[locale];
  const s = summary(d);
  const penalties = s ? s.posture.factors.filter((f) => f.penalty > 0) : [];
  return (
    <Widget locale={locale} id="posture" title={c.posture} kind="live" source={c.source} at={s?.generated_at} span={span}
      state={stateOf(d.security)} actions={<Link className="btn small" href={`/${locale}/vulnerabilities?active=1`}>{c.openVulns}</Link>}>
      {s && <>
        <div className="health-hero">
          <Gauge value={s.posture.score} band={band[s.posture.grade]} label={c.posture} display={String(s.posture.score)} />
          <div>
            <p className={`health-verdict band-${band[s.posture.grade]}`}>{c.grades[s.posture.grade]}</p>
            <p className="muted small">{c.postureHint}</p>
          </div>
        </div>
        {penalties.length === 0
          ? <p className="all-clear" role="status"><span aria-hidden="true">✓</span>{c.noPenalty}</p>
          : <ul className="kv" role="list" aria-label={c.postureWhy}>
            {penalties.map((f) => <li key={f.key}><span>{c.factors[f.key as PostureFactor] ?? f.key} · {f.count}</span><b>−{f.penalty}</b></li>)}
          </ul>}
      </>}
    </Widget>
  );
}

function Problems({ locale, topics, rows, ok }: {
  locale: Locale; topics: readonly string[]; rows: Record<string, DeviceProblem[]>; ok: string;
}) {
  const c = dashboardCopy[locale];
  const open = topics.filter((topic) => rows[topic]?.length);
  return <>
    <ul className="kv" role="list">
      {topics.map((topic) => {
        const list = rows[topic] ?? [];
        return <li key={topic}>
          <span>{c.topics[topic as keyof typeof c.topics]}</span>
          <b>{list.length
            ? <span className="pill open">{c.problems.replace("{n}", String(list.length))}</span>
            : <span className="pill res">{c.ok}</span>}</b>
        </li>;
      })}
    </ul>
    {open.length === 0
      ? <p className="muted small">{ok}</p>
      : <ul className="alert-list" role="list">
        {open.flatMap((topic) => rows[topic].map((p) => ({ ...p, topic }))).slice(0, 5).map((p, index) => <li key={index}>
          <span className={`chip sev-${p.severity}`}>{c.topics[p.topic as keyof typeof c.topics]}</span>
          <span>{[p.device, p.subject].filter(Boolean).join(" · ") || "—"}</span>
          <span className="muted small">{c.since} {formatTime(p.since, locale)}</span>
        </li>)}
      </ul>}
  </>;
}

export function ServicesWidget({ locale, d, span = 4 }: { locale: Locale; d: Dashboard; span?: Span }) {
  const c = dashboardCopy[locale];
  const s = summary(d);
  return (
    <Widget locale={locale} title={c.services} kind="live" source={c.source} at={s?.generated_at} span={span} state={stateOf(d.security)}
      note={s && !s.events.sources ? c.noSources : undefined}
      actions={<Link className="btn small" href={`/${locale}/siem`}>{c.openSiem}</Link>}>
      {s && <Problems locale={locale} topics={SERVICE_TOPICS} rows={s.services} ok={c.servicesOk} />}
    </Widget>
  );
}

export function ResourcesWidget({ locale, d, span = 6 }: { locale: Locale; d: Dashboard; span?: Span }) {
  const c = dashboardCopy[locale];
  const s = summary(d);
  return (
    <Widget locale={locale} title={c.resources} kind="live" source={c.source} at={s?.generated_at} span={span} state={stateOf(d.security)}
      note={s && !s.events.sources ? c.noSources : undefined}>
      {s && <Problems locale={locale} topics={RESOURCE_TOPICS} rows={s.resources} ok={c.resourcesOk} />}
    </Widget>
  );
}

export function InternetWidget({ locale, d, span = 4 }: { locale: Locale; d: Dashboard; span?: Span }) {
  const c = dashboardCopy[locale];
  const s = summary(d);
  const links = s?.services.link ?? [];
  return (
    <Widget locale={locale} title={c.internet} kind="live" source={c.source} at={s?.generated_at} span={span} state={stateOf(d.security)}
      note={s ? (s.events.sources ? c.internetSources.replace("{n}", String(s.events.sources)) : c.noSources) : undefined}>
      {s && (links.length === 0
        ? <p className="all-clear" role="status"><span aria-hidden="true">✓</span>{c.internetNone}</p>
        : <ul className="alert-list" role="list">
          {links.slice(0, 5).map((p, index) => <li key={index}>
            <span className="pill open">{p.device ?? "—"}</span>
            <span>{p.subject ?? p.name}</span>
            <span className="muted small">{c.since} {formatTime(p.since, locale)}</span>
          </li>)}
        </ul>)}
    </Widget>
  );
}

export function EventsWidget({ locale, d, span = 4, title }: { locale: Locale; d: Dashboard; span?: Span; title?: string }) {
  const c = dashboardCopy[locale];
  const t = copy[locale];
  const s = summary(d);
  return (
    <Widget locale={locale} title={title ?? c.events24} kind="live" source={c.source} at={s?.generated_at} span={span} state={stateOf(d.security)}
      note={s && !s.events.sources ? c.noSources : undefined}
      actions={<Link className="btn small" href={`/${locale}/siem`}>{c.openSiem}</Link>}>
      {s && <>
        <ul className="kv" role="list">
          <li><span>{c.eps} ({c.epsHint})</span><b>{s.events.per_second.toFixed(2)}</b></li>
          <li><span>{c.events24}</span><b>{s.events.last_24_hours}</b></li>
        </ul>
        <TimeBars values={hourly(s.events.by_hour, d.now)} label={c.events24}
          first={t.dash.hoursAgo.replace("{n}", "24")} last={t.dash.now} empty={c.noEvents} />
      </>}
    </Widget>
  );
}

export function WebsiteWidget({ locale, d, span = 4 }: { locale: Locale; d: Dashboard; span?: Span }) {
  const c = dashboardCopy[locale];
  const w = d.webscans && isOk(d.webscans) ? d.webscans.data : null;
  const latest = (id: string) => w?.scans.find((scan) => scan.system_id === id);
  return (
    <Widget locale={locale} title={c.website} kind="live" source={c.lastCheck} at={d.webscans && isOk(d.webscans) ? d.webscans.at : undefined} span={span}
      state={stateOf(d.webscans)} actions={<Link className="btn small" href={`/${locale}/webscan`}>{c.openWebscan}</Link>}>
      {w && (w.systems.length === 0 ? <p className="muted">{c.websiteNone}</p> : (
        <ul className="kv" role="list">
          {w.systems.slice(0, 6).map((system) => {
            const scan = latest(system.id);
            const high = scan?.counts?.high ?? 0;
            const medium = scan?.counts?.medium ?? 0;
            return <li key={system.id}>
              <span>{system.name}</span>
              <b>{!scan ? <span className="muted small">{c.never}</span>
                : scan.state !== "done" ? <span className="pill ack">{c.scanStates[scan.state] ?? scan.state}</span>
                : <span className={`pill ${high ? "open" : medium ? "ack" : "res"}`}>
                  {high || medium ? `${c.sev.high} ${high} · ${c.sev.medium} ${medium}` : c.ok}</span>}</b>
            </li>;
          })}
        </ul>
      ))}
    </Widget>
  );
}

export function MitreWidget({ locale, d, span = 4 }: { locale: Locale; d: Dashboard; span?: Span }) {
  const c = dashboardCopy[locale];
  const m = d.mitre && isOk(d.mitre) ? d.mitre.data : null;
  const used = m ? m.techniques.filter((t) => (t.incidents ?? 0) > 0).sort((a, b) => (b.incidents ?? 0) - (a.incidents ?? 0)) : [];
  return (
    <Widget locale={locale} title={c.mitre} kind="live" source="/mitre" at={d.mitre && isOk(d.mitre) ? d.mitre.at : undefined} span={span}
      state={stateOf(d.mitre)} actions={<Link className="btn small" href={`/${locale}/mitre`}>{c.openMitre}</Link>}>
      {m && <>
        <p className="muted small">{c.mitreLine.replace("{used}", String(used.length)).replace("{total}", String(m.techniques.length))
          .replace("{covered}", String(m.techniques.filter((t) => t.playbooks?.length).length))}</p>
        {used.length === 0 ? <p className="muted">{c.mitreNone}</p> : (
          <table className="data compact">
            <thead><tr><th>ATT&amp;CK</th><th className="num">{c.incidentsCol}</th><th className="num">{c.activeCol}</th></tr></thead>
            <tbody>{used.slice(0, 6).map((t) => <tr key={t.id}>
              <td><code>{t.id}</code> {t.name}</td><td className="num">{t.incidents}</td><td className="num">{t.active}</td>
            </tr>)}</tbody>
          </table>
        )}
      </>}
    </Widget>
  );
}

export function RiskWidget({ locale, d, span = 4 }: { locale: Locale; d: Dashboard; span?: Span }) {
  const c = dashboardCopy[locale];
  const s = summary(d);
  const sev = ["critical", "high", "medium", "low"] as const;
  return (
    <Widget locale={locale} title={c.risk} kind="live" source={c.source} at={s?.generated_at} span={span} state={stateOf(d.security)}
      note={s?.unassigned_vulns ? c.unassigned.replace("{n}", String(s.unassigned_vulns)) : undefined}
      actions={<Link className="btn small" href={`/${locale}/vulnerabilities?active=1`}>{c.openVulns}</Link>}>
      {s && (s.risk_matrix.length === 0 ? <p className="muted">{c.riskNone}</p> : (
        <table className="data compact risk-matrix">
          <thead><tr><th>{c.assetCol}</th>{sev.map((k) => <th key={k} className="num">{c.sev[k]}</th>)}</tr></thead>
          <tbody>{s.risk_matrix.map((row) => <tr key={row.asset_id}>
            <td><Link href={`/${locale}/assets?asset=${row.asset_id}`}>{row.name}</Link>{row.kev && <span className="chip sev-critical">KEV</span>}</td>
            {sev.map((k) => <td key={k} className={`num ${row[k] ? `risk-${k}` : "muted"}`}>{row[k]}</td>)}
          </tr>)}</tbody>
        </table>
      ))}
    </Widget>
  );
}

export function StreamWidget({ locale, d, span = 4 }: { locale: Locale; d: Dashboard; span?: Span }) {
  const c = dashboardCopy[locale];
  const s = summary(d);
  const rows = d.stream && isOk(d.stream) ? d.stream.data.events : [];
  return (
    <Widget locale={locale} title={c.stream} kind="live" source="SIEM" at={d.stream && isOk(d.stream) ? d.stream.at : undefined} span={span}
      state={stateOf(d.stream, (data) => data.events.length === 0)} note={s && !s.events.sources ? c.noSources : undefined}
      actions={<Link className="btn small" href={`/${locale}/siem`}>{c.openSiem}</Link>}>
      <ul className="alert-list" role="list">
        {rows.map((event) => <li key={event.id}>
          <span className={`chip sev-${event.severity}`}>{c.sev[event.severity]}</span>
          <span>{event.name}{event.src_ip ? ` · ${event.src_ip}` : event.device ? ` · ${event.device}` : ""}{event.repeats > 1 ? ` ×${event.repeats}` : ""}</span>
          <span className="muted small"><time dateTime={event.occurred_at}>{formatTime(event.occurred_at, locale)}</time></span>
        </li>)}
      </ul>
    </Widget>
  );
}

export function FindingsWidget({ locale, d, span = 4, title, withAi = false }: { locale: Locale; d: Dashboard; span?: Span; title?: string; withAi?: boolean }) {
  const c = dashboardCopy[locale];
  const a = d.agent && isOk(d.agent) ? d.agent.data : null;
  const ai = d.ai && isOk(d.ai) ? d.ai.data : null;
  const pending = a ? a.proposals.filter((p) => p.state === "pending") : [];
  return (
    <Widget locale={locale} title={title ?? c.findings} kind="live" source="AI agent" at={d.agent && isOk(d.agent) ? d.agent.at : undefined} span={span}
      state={stateOf(d.agent)} actions={<Link className="btn small" href={`/${locale}/agents`}>{c.openAgent}</Link>}>
      {a && <>
        <ul className="kv" role="list">
          <li><span>{a.analyzer.online ? c.analyzerOn : c.analyzerOff}</span>
            <b><span className={`pill ${a.analyzer.online ? "res" : "open"}`}>{a.analyzer.processed}</span></b></li>
          <li><span>{c.pending}</span><b>{pending.length}</b></li>
          {withAi && ai && <li><span>{c.aiProvider}</span>
            <b><span className={`pill ${ai.reachable ? "res" : "open"}`}>{ai.provider}{ai.reachable ? ` · ${ai.selected.chat}` : ` · ${ai.error ?? "—"}`}</span></b></li>}
        </ul>
        {a.incidents.length === 0 && a.proposals.length === 0 ? <p className="muted small">{c.findingsNone}</p> : (
          <ul className="alert-list" role="list">
            {pending.slice(0, 3).map((p) => <li key={p.id}>
              <span className="pill open">{c.states[p.state] ?? p.state}</span>
              <span>{c.proposalKinds[p.kind] ?? p.kind} <code>{p.target}</code></span>
              <span className="muted small">{formatTime(p.created_at, locale)}</span>
            </li>)}
            {a.incidents.slice(0, 4).map((i) => <li key={i.id}>
              <span className={`chip sev-${i.severity}`}>{i.ref}</span>
              <Link href={`/${locale}/incidents/${i.id}`}>{i.title}</Link>
              <span className="muted small">{formatTime(i.created_at, locale)}</span>
            </li>)}
          </ul>
        )}
      </>}
    </Widget>
  );
}
