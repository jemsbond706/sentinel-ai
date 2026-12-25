import { resolveNavigation } from "../../monitoring/navigation";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { intelCopy, verdictTone, type Verdict } from "../../intel-copy";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { HOURS, hoursOf, siemCopy } from "../../siem-copy";
import { EventTable, SevChip, Timeline, type SiemEvent } from "../../siem-ui";

type Summary = {
  counts: { attack: Partial<Record<SiemEvent["severity"], number>>; system: Partial<Record<SiemEvent["severity"], number>> };
  timeline: { hour: string; attacks: number; problems: number }[];
  attackers: { ip: string; events: number; repeats: number; last_seen: string; country: string | null; attacks: string[]; intel?: { verdict: Verdict; feeds: string[]; summary: string | null } | null }[];
  attacks: { name: string; vendor: string | null; events: number; sources: number }[];
  open_problems: SiemEvent[];
  analyzer: { online: boolean };
};
const sum = (o: Partial<Record<string, number>>) => Object.values(o).reduce<number>((a, b) => a + (b ?? 0), 0);
const one = (v: string | string[] | undefined) => (typeof v === "string" ? v : undefined);

export default async function Siem({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = siemCopy[locale];
  const ti = intelCopy[locale];
  const search = await resolveNavigation(locale, "siem", await searchParams);
  const hours = hoursOf(one(search.hours));
  const family = one(search.family) === "attack" || one(search.family) === "system" ? one(search.family)! : "";
  const severity = ["critical", "high", "medium", "low", "information"].includes(one(search.severity) ?? "") ? one(search.severity)! : "";
  const ip = (one(search.ip) ?? "").trim().slice(0, 45);
  const q = (one(search.q) ?? "").trim().slice(0, 100);
  const before = /^\d+$/.test(one(search.before) ?? "") ? one(search.before)! : "";
  const query = new URLSearchParams({ hours: String(hours), limit: "100" });
  if (family) query.set("family", family);
  if (severity) query.set("severity", severity);
  if (ip) query.set("ip", ip);
  if (q.length >= 2) query.set("q", q);
  if (before) query.set("before", before);
  const [summaryResponse, eventsResponse, sourcesResponse] = await Promise.all([
    inventoryRequest(`/siem/summary?hours=${hours}`), inventoryRequest(`/siem/events?${query}`), inventoryRequest("/syslog/sources"),
  ]);
  const summary: Summary | null = summaryResponse?.ok ? await summaryResponse.json() : null;
  const list: { events: SiemEvent[]; next: number | null } | null = eventsResponse?.ok ? await eventsResponse.json() : null;
  const sources: { sources: unknown[] } | null = sourcesResponse?.ok ? await sourcesResponse.json() : null;
  const when = formatWhen(locale);
  const keep = (extra: Record<string, string>) => {
    const p = new URLSearchParams({ hours: String(hours), ...(family && { family }), ...(severity && { severity }), ...(ip && { ip }), ...(q && { q }), ...extra });
    return `/${locale}/siem?${p}`;
  };

  return (
    <AppShell locale={locale}>
      <div className="inventory siem-page">
        <header className="page-head">
          <div><h1>{t.siemTitle}</h1><p className="muted">{t.siemIntro}</p></div>
          <nav className="seg-links" aria-label={t.window}>
            {HOURS.map((h) => <Link key={h} href={keep({ hours: String(h) })} aria-current={h === hours ? "page" : undefined} className={h === hours ? "active" : ""}>{t.hours[h]}</Link>)}
          </nav>
        </header>
        {!summary ? <p className="error" role="alert">{t.error}</p> : <>
          <p className="muted small">{summary.analyzer.online ? <span className="chip kind-chip kind-live">● {t.analyzerOn}</span> : <span className="chip kind-chip kind-planned">○ {t.analyzerOff}</span>}</p>
          {sources && !sources.sources.length && <p className="banner" role="note">{t.noSources}</p>}
          <dl className="sec-kpis">
            <div className="sec-kpi tone-high"><dt>{t.kpi.attacks}</dt><dd className="kpi-value">{sum(summary.counts.attack)}</dd></div>
            <div className="sec-kpi tone-critical"><dt>{t.kpi.critical}</dt><dd className="kpi-value">{summary.counts.attack.critical ?? 0}</dd></div>
            <div className="sec-kpi tone-medium"><dt>{t.kpi.attackers}</dt><dd className="kpi-value">{summary.attackers.length}{summary.attackers.length === 10 ? "+" : ""}</dd></div>
            <div className="sec-kpi tone-high"><dt>{t.kpi.problems}</dt><dd className="kpi-value">{summary.open_problems.length}</dd></div>
            <div className="sec-kpi tone-low"><dt>{t.kpi.system}</dt><dd className="kpi-value">{sum(summary.counts.system)}</dd></div>
          </dl>
          <section className="panel inventory-panel" aria-labelledby="tl"><h2 id="tl">{t.timeline}</h2><Timeline locale={locale} rows={summary.timeline} hours={hours} /></section>
          <div className="siem-grid">
            <section className="panel inventory-panel" aria-labelledby="att">
              <h2 id="att">{t.attackers}</h2>
              {!summary.attackers.length ? <p className="muted">{t.noAttackers}</p> : (
                <div className="table-wrap"><table className="sec-table stack-mobile">
                  <thead><tr>{[t.cols.ip, t.cols.events, t.cols.attack, t.cols.last].map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
                  <tbody>{summary.attackers.map((a) => (
                    <tr key={a.ip}>
                      <td data-label={t.cols.ip}><Link href={keep({ ip: a.ip })}><code>{a.ip}</code></Link>{a.country ? <span className="muted small"> · {a.country}</span> : null}<br />
                        {a.intel && a.intel.verdict !== "unknown" && <><span className={`chip sev sev-${verdictTone[a.intel.verdict]}`} title={a.intel.summary ?? undefined}>{ti.verdicts[a.intel.verdict]}</span>{a.intel.summary && <span className="muted small"> {a.intel.summary}</span>}<br /></>}
                        <Link className="small" href={`/${locale}/hunting?q=${encodeURIComponent(a.ip)}&hours=${hours}`}>{t.pivot} →</Link>{" · "}
                        <Link className="small" href={`/${locale}/integrations?ip=${encodeURIComponent(a.ip)}`}>{ti.check} →</Link></td>
                      <td data-label={t.cols.events}>{a.events}{a.repeats ? <span className="muted small"> (×{a.repeats})</span> : null}</td>
                      <td data-label={t.cols.attack} className="small">{a.attacks.join(", ")}</td>
                      <td data-label={t.cols.last}>{when(a.last_seen)}</td>
                    </tr>))}
                  </tbody>
                </table></div>
              )}
            </section>
            <section className="panel inventory-panel" aria-labelledby="top">
              <h2 id="top">{t.attacks}</h2>
              {!summary.attacks.length ? <p className="muted">{t.noAttackers}</p> : (
                <ul className="rank-list" role="list">{summary.attacks.map((a) => (
                  <li key={`${a.name}-${a.vendor}`}><Link href={keep({ q: a.name.slice(0, 100), family: "attack" })}><strong>{a.name}</strong></Link>
                    <span className="muted small"> · {a.vendor ?? "—"} · {a.events} · {t.cols.sources}: {a.sources}</span></li>))}
                </ul>
              )}
            </section>
          </div>
          <section className="panel inventory-panel" aria-labelledby="open">
            <h2 id="open">{t.openProblems} <span className="count">{summary.open_problems.length}</span></h2>
            {!summary.open_problems.length ? <p className="muted">{t.noProblems}</p> : (
              <ul className="rank-list" role="list">{summary.open_problems.map((p) => (
                <li key={p.id}><SevChip locale={locale} severity={p.severity} /> <strong>{t.categories[p.category] ?? p.category}{p.subject ? ` — ${p.subject}` : ""}</strong>
                  <span className="muted small"> · {[p.source, p.device].filter(Boolean).join(" · ") || "—"} · {when(p.occurred_at)}</span></li>))}
              </ul>
            )}
          </section>
        </>}
        <section className="panel inventory-panel" aria-labelledby="ev">
          <h2 id="ev">{t.events}</h2>
          <form className="filters" method="get" action={`/${locale}/siem`}>
            <input type="hidden" name="hours" value={hours} />
            <label>{t.cols.event}
              <select name="family" defaultValue={family}><option value="">{t.filters.all}</option><option value="attack">{t.filters.attack}</option><option value="system">{t.filters.system}</option></select>
            </label>
            <label>{t.cols.severity}
              <select name="severity" defaultValue={severity}><option value="">{t.filters.severity}</option>
                {(["critical", "high", "medium", "low", "information"] as const).map((s) => <option key={s} value={s}>{t.severities[s]}</option>)}</select>
            </label>
            <label>{t.filters.ip}<input name="ip" defaultValue={ip} maxLength={45} inputMode="text" /></label>
            <label>{t.filters.q}<input name="q" defaultValue={q} maxLength={100} /></label>
            <button type="submit" className="btn small">{t.filters.apply}</button>
            <Link className="btn small ghost" href={`/${locale}/siem?hours=${hours}`}>{t.filters.reset}</Link>
          </form>
          {!list ? <p className="error" role="alert">{t.error}</p> : !list.events.length ? <p className="muted">{t.noEvents}</p> : <>
            <EventTable locale={locale} events={list.events} when={when} />
            {list.next && <p><Link href={keep({ before: String(list.next) })}>{t.more} →</Link></p>}
          </>}
        </section>
      </div>
    </AppShell>
  );
}
