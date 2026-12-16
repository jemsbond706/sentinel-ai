import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { addMobile, runAssessment } from "../../assessment-actions";
import { assessmentCopy, categories, isResult, severities, type Category, type Severity } from "../../assessment-copy";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";
import { EventTimeline, type TimelineItem } from "../../viz/EventTimeline";
import { MobileFields } from "./fact-select";

type Subject = { kind: string; key: string; name: string; category: Category; risk: number; profiled: boolean; first_assessed_at: string; open: number; critical: number; high: number };
type Change = { kind: string; key: string; name: string; code: string; severity: Severity; status: "open" | "resolved"; evidence: string; at: string };
type Overview = {
  state: { last_run_at: string } | null; subjects: Subject[]; matrix: { category: Category; severity: Severity; n: number }[];
  changes: Change[]; totals: { subjects: number; new_7d: number; assets: number; profiled: number; resolved_7d: number };
  interval_minutes: number; role: "admin" | "viewer";
};
const TONE: Record<Severity, TimelineItem["tone"]> = { critical: "critical", high: "high", medium: "medium", low: "info" };
const WEEK = 7 * 24 * 3600 * 1000;

export default async function Assessment({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = assessmentCopy[locale];
  const result = (await searchParams).result;
  const response = await inventoryRequest("/assessment");
  const data: Overview | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  const href = (path: string) => `/${locale}${path}`;
  if (!data) return <AppShell locale={locale}><div className="inventory"><h1>{t.title}</h1><p className="error" role="alert">{t.error}</p></div></AppShell>;

  const admin = data.role === "admin";
  const count = (c: Category, s: Severity) => Number(data.matrix.find((m) => m.category === c && m.severity === s)?.n ?? 0);
  const bySeverity = (s: Severity) => categories.reduce((sum, c) => sum + count(c, s), 0);
  const worst = severities.find((s) => bySeverity(s) > 0);
  const rows = categories.map((c) => ({ c, total: severities.reduce((sum, s) => sum + count(c, s), 0) })).filter((r) => r.total > 0);
  const max = Math.max(1, ...rows.map((r) => r.total));
  const now = new Date(data.state?.last_run_at ?? 0).getTime();
  const subjectHref = (s: { kind: string; key: string }) => href(`/assessment/${s.kind}/${s.key}`);
  const timeline: TimelineItem[] = data.changes.map((c) => ({
    at: c.at, tone: c.status === "resolved" ? "healthy" : TONE[c.severity], tag: c.status === "resolved" ? t.resolvedTag : `${t.opened} · ${t.severityName[c.severity]}`,
    text: `${c.kind === "org" ? t.orgName : c.name}: ${t.findings[c.code]?.title ?? c.code}`, href: subjectHref(c),
  }));

  return (
    <AppShell locale={locale}>
      <div className="inventory assessment-page">
        <header className="page-head">
          <div><h1>{t.title}</h1><p className="muted">{t.intro.replace("{min}", String(data.interval_minutes))}</p></div>
          {admin && <form action={runAssessment.bind(null, locale)}><Submit className="btn" label={t.runNow} pending={t.running} /></form>}
        </header>
        {isResult(result) && <p className={["saved", "added", "deleted", "ran"].includes(result) ? "banner" : "error"} role="status">{t.results[result]}</p>}

        <section className={`zone-hero hero-${worst === "critical" ? "critical" : worst === "high" || worst === "medium" ? "warn" : "calm"}`} aria-label={t.title}>
          <p className="hero-verdict" role="status"><span className="hero-dot" aria-hidden="true" />{t.verdict[worst ?? "none"]}</p>
          <p className="muted small">{t.lastRun}: {data.state ? when(data.state.last_run_at) : "—"} · {t.safety}{" "}
            <Link href={href("/scope")}>{t.scopeLink}</Link> · <Link href={href("/webscan")}>{t.webLink}</Link></p>
        </section>

        <dl className="sec-kpis">
          <div className="sec-kpi tone-low"><dt>{t.kpi.subjects}</dt><dd>{data.totals.subjects}</dd>{data.totals.new_7d > 0 && <span className="small muted">+{data.totals.new_7d} {t.kpi.newWeek}</span>}</div>
          <div className={`sec-kpi ${bySeverity("critical") ? "tone-critical" : "tone-muted"}`}><dt>{t.kpi.critical}</dt><dd>{bySeverity("critical")}</dd></div>
          <div className={`sec-kpi ${bySeverity("high") ? "tone-high" : "tone-muted"}`}><dt>{t.kpi.high}</dt><dd>{bySeverity("high")}</dd></div>
          <div className="sec-kpi tone-ok"><dt>{t.kpi.resolved}</dt><dd>{data.totals.resolved_7d}</dd></div>
          <div className="sec-kpi tone-low"><dt>{t.kpi.coverage}</dt><dd>{data.totals.profiled}/{data.totals.assets}</dd></div>
        </dl>

        <div className="glance-grid">
          <section className="panel inventory-panel" aria-labelledby="as-areas">
            <h2 id="as-areas">{t.byCategory}</h2>
            {!rows.length ? <p className="muted small">{t.verdict.none}</p> : <>
              <ul className="as-bars" role="list">{rows.map(({ c, total }) => (
                <li key={c}>
                  <span className="as-bar-label">{t.categoryName[c]}</span>
                  <span className="as-bar" style={{ width: `${(total / max) * 100}%` }} aria-hidden="true">
                    {severities.map((s) => count(c, s) > 0 && <i key={s} className={`sev-${s}`} style={{ flexGrow: count(c, s) }} title={`${t.severityName[s]}: ${count(c, s)}`} />)}
                  </span>
                  <span className="as-bar-total">{total}</span>
                </li>
              ))}</ul>
              <p className="as-legend small">{severities.map((s) => <span key={s}><i className={`sev-${s}`} aria-hidden="true" />{t.severityName[s]} {bySeverity(s)}</span>)}</p>
              <details className="small"><summary>{t.table}</summary>
                <div className="table-wrap"><table className="sec-table"><thead><tr><th scope="col">{t.cols.area}</th>{severities.map((s) => <th key={s} scope="col">{t.severityName[s]}</th>)}<th scope="col">{t.total}</th></tr></thead>
                  <tbody>{rows.map(({ c, total }) => <tr key={c}><th scope="row">{t.categoryName[c]}</th>{severities.map((s) => <td key={s}>{count(c, s)}</td>)}<td>{total}</td></tr>)}</tbody></table></div>
              </details>
            </>}
          </section>
          <section className="panel inventory-panel" aria-labelledby="as-changes">
            <h2 id="as-changes">{t.changes}</h2>
            <EventTimeline items={timeline.slice(0, 8)} empty={t.noChanges} when={when} />
          </section>
        </div>

        <section className="panel inventory-panel" aria-labelledby="as-systems">
          <h2 id="as-systems">{t.systems} <span className="count">{data.subjects.length}</span></h2>
          {!data.subjects.length ? <p className="muted">{t.none}</p> : (
            <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr><th scope="col">{t.cols.name}</th><th scope="col">{t.cols.area}</th><th scope="col">{t.cols.risk}</th><th scope="col">{t.cols.open}</th><th scope="col">{t.cols.since}</th></tr></thead>
              <tbody>{data.subjects.map((s) => (
                <tr key={`${s.kind}-${s.key}`}>
                  <td data-label={t.cols.name}><Link href={subjectHref(s)}><b>{s.kind === "org" ? t.orgName : s.name}</b></Link>
                    {now - new Date(s.first_assessed_at).getTime() < WEEK && <> <span className="chip tone-info">{t.newBadge}</span></>}
                    {s.kind === "asset" && !s.profiled && <> <span className="chip muted">{t.noReview}</span></>}</td>
                  <td data-label={t.cols.area}>{t.categoryName[s.category]}</td>
                  <td data-label={t.cols.risk}><span className={`as-risk${s.risk >= 40 ? " is-critical" : s.risk >= 15 ? " is-high" : ""}`} style={{ "--w": `${s.risk}%` } as React.CSSProperties}><i />{s.risk}</span></td>
                  <td data-label={t.cols.open}>{s.open}{s.critical > 0 && <> · <span className="sev-text-critical">{s.critical} {t.severityName.critical.toLowerCase()}</span></>}{s.high > 0 && <> · <span className="sev-text-high">{s.high} {t.severityName.high.toLowerCase()}</span></>}</td>
                  <td data-label={t.cols.since} className="small">{when(s.first_assessed_at)}</td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </section>

        {admin && (
          <details className="panel inventory-panel">
            <summary><h2>{t.addPhone}</h2></summary>
            <form action={addMobile.bind(null, locale)} className="as-form">
              <MobileFields t={t} />
              <Submit className="btn" label={t.add} pending={`${t.add}…`} />
            </form>
          </details>
        )}
      </div>
    </AppShell>
  );
}
