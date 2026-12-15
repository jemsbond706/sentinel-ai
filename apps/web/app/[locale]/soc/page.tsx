import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { load } from "../../api";
import { AppShell } from "../../app-shell";
import { relative } from "../../live-copy";
import { isLocale } from "../../messages";
import { Notice } from "../../notice";
import { RichText } from "../../rich-text";
import { addIoc, explainIncident, removeIoc, saveRule, updateIncident } from "../../security-actions";
import { sec } from "../../security-copy";
import { ScoreRing } from "../../score-ring";
import { Submit } from "../../submit";

type Overview = { role: "admin" | "viewer"; open_incidents: Record<string, number>; incidents_24h: number;
  findings: Record<string, number>; traffic_24h: Record<string, number>; score: number };
type Incident = { id: string; rule_key: string; title: string; severity: string; status: string; mitre: string | null;
  asset_id: string | null; asset_name: string | null; source_ip: string | null; first_seen: string; last_seen: string;
  event_count: number; simulated: boolean; ai_provider: string | null };
type Detail = Incident & { evidence: Record<string, unknown>[]; ai_summary: string | null;
  events: { kind: string; detail: string | null; occurred_at: string; actor: string | null }[] };
type Rule = { key: string; severity: string; mitre: string | null; kind: string; enabled: boolean; threshold: number; window_seconds: number };
type Ioc = { id: string; kind: string; value: string; note: string | null; created_at: string };

export default async function Soc({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = sec[locale];
  const query = await searchParams;
  const view = ["active", "closed", "all"].includes(String(query.view)) ? String(query.view) : "active";
  const selected = typeof query.incident === "string" && /^[\da-f-]{36}$/i.test(query.incident) ? query.incident : null;
  const [overview, incidents, rules, iocs, detail] = await Promise.all([
    load<Overview>("/security/overview"),
    load<Incident[]>(`/incidents?status=${view}`),
    load<Rule[]>("/detection-rules"),
    load<Ioc[]>("/iocs"),
    selected ? load<Detail>(`/incidents/${selected}`) : Promise.resolve({ data: null, status: null }),
  ]);
  if (overview.status === 401 || overview.status === null) redirect(`/${locale}/sign-in`);
  const admin = overview.data?.role === "admin";
  const incident = detail.data;
  const open = overview.data ? Object.values(overview.data.open_incidents).reduce((a, b) => a + b, 0) : 0;
  const format = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "medium" });

  return (
    <AppShell locale={locale} area="soc" title={t.soc} intro={t.socIntro}>
      <Notice locale={locale} query={query} />
      {overview.data && <div className="sec-head">
        <div className="panel score-panel"><ScoreRing score={overview.data.score} label={t.score} /><div><strong>{t.score}</strong>
          <p className="muted small">{Object.entries(overview.data.open_incidents).map(([k, v]) => `${t.severities[k]}: ${v}`).join(" · ") || t.noIncidents}</p></div></div>
        <dl className="kpis compact">
          <div className={`panel kpi ${open ? "bad" : "good"}`}><dt>{t.openIncidents}</dt><dd><span className="kpi-value">{open}</span></dd></div>
          <div className="panel kpi"><dt>{t.last24}</dt><dd><span className="kpi-value">{overview.data.incidents_24h}</span></dd></div>
          <div className="panel kpi warn"><dt>{t.blocked24}</dt><dd><span className="kpi-value">{overview.data.traffic_24h.deny ?? 0}</span></dd></div>
          <div className="panel kpi bad"><dt>{t.threats24}</dt><dd><span className="kpi-value">{overview.data.traffic_24h.threat ?? 0}</span></dd></div>
        </dl>
      </div>}

      <div className="soc-grid">
        <section className="panel" aria-labelledby="incidents-title">
          <div className="panel-head"><h2 id="incidents-title">{t.incidents}</h2>
            <nav className="chips" aria-label={t.incidents}>
              {(["active", "closed", "all"] as const).map((key) => (
                <Link key={key} className="chip" aria-current={view === key ? "page" : undefined} href={`/${locale}/soc?view=${key}`}>{t[key]}</Link>
              ))}
            </nav>
          </div>
          {!incidents.data?.length ? <p className="empty">{t.noIncidents}</p> : <ul className="incident-list" role="list">
            {incidents.data.map((item) => (
              <li key={item.id} className={selected === item.id ? "selected" : ""}>
                <span className={`sev-pill ${item.severity}`}>{t.severities[item.severity]}</span>
                <div>
                  <Link href={`/${locale}/soc?view=${view}&incident=${item.id}#incident`}>{t.ruleNames[item.rule_key] ?? item.title}</Link>
                  <span className="muted small">{item.source_ip ?? item.asset_name ?? "—"} · {item.event_count}× · {relative(locale, item.last_seen)}
                    {item.mitre && <> · <span className="mitre">{item.mitre}</span></>}
                    {item.simulated && <span className="tag subtle">{t.simulatedTag}</span>}</span>
                </div>
                <span className={`status-pill ${item.status}`}>{t.statuses[item.status]}</span>
              </li>
            ))}
          </ul>}
        </section>

        <section className="panel incident-detail" id="incident" aria-live="polite">
          {!incident ? <p className="muted">{locale === "uz" ? "Tafsilot uchun hodisani tanlang." : "Select an incident for details."}</p> : <>
            <div className="panel-head"><h2>{t.ruleNames[incident.rule_key] ?? incident.title}</h2>
              <span className={`sev-pill ${incident.severity}`}>{t.severities[incident.severity]}</span></div>
            <p className="muted small">{incident.title}</p>
            <dl className="facts">
              <div><dt>{t.source}</dt><dd>{incident.source_ip ?? "—"}</dd></div>
              <div><dt>{t.asset}</dt><dd>{incident.asset_id ? <Link href={`/${locale}/assets?asset=${incident.asset_id}`}>{incident.asset_name}</Link> : "—"}</dd></div>
              <div><dt>{t.events}</dt><dd>{incident.event_count}</dd></div>
              <div><dt>MITRE</dt><dd>{incident.mitre ? <a href={`https://attack.mitre.org/techniques/${incident.mitre.replace(".", "/")}/`} target="_blank" rel="noreferrer">{incident.mitre}</a> : "—"}</dd></div>
              <div><dt>{t.lastSeen}</dt><dd>{format.format(new Date(incident.last_seen))}</dd></div>
              <div><dt>{t.statuses.open}</dt><dd>{t.statuses[incident.status]}</dd></div>
            </dl>
            <div className="ai-box">
              <div className="panel-head"><h3>✦ {t.aiSummary}</h3>{incident.ai_provider && <span className="tag subtle">{incident.ai_provider}</span>}</div>
              {incident.ai_summary ? <RichText text={incident.ai_summary} /> : null}
              <form action={explainIncident.bind(null, locale, incident.id)}><Submit label={t.explain} pending="…" /></form>
            </div>
            {admin && <form className="inventory-form" action={updateIncident.bind(null, locale, incident.id)}>
              <label>{t.statuses.open}<select name="status" defaultValue={incident.status}>
                {Object.entries(t.statuses).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
              </select></label>
              <label>{t.note}<input name="note" maxLength={2000} /></label>
              <Submit label={t.save} pending="…" />
            </form>}
            <h3>{t.evidence}</h3>
            <ul className="evidence" role="list">
              {incident.evidence.map((item, index) => (
                <li key={index}><code>{Object.entries(item).filter(([k]) => k !== "id").map(([k, v]) => `${k}=${String(v)}`).join("  ")}</code></li>
              ))}
            </ul>
            <h3>{t.timeline}</h3>
            <ol className="timeline">
              {incident.events.map((event, index) => (
                <li key={index}><time>{format.format(new Date(event.occurred_at))}</time>
                  <span>{event.kind === "status" ? t.statuses[event.detail ?? ""] ?? event.detail : event.detail}{event.actor ? ` · ${event.actor}` : ""}</span></li>
              ))}
            </ol>
          </>}
        </section>
      </div>

      <section className="panel section-gap" id="rules" aria-labelledby="rules-title">
        <h2 id="rules-title">{t.rules}</h2>
        <div className="table-wrap"><table className="table">
          <thead><tr><th scope="col">{t.rule}</th><th scope="col">{t.severity}</th><th scope="col">MITRE</th>
            <th scope="col">{t.enabled} · {t.threshold} · {t.window}</th></tr></thead>
          <tbody>
            {rules.data?.map((rule) => (
              <tr key={rule.key}>
                <td>{t.ruleNames[rule.key] ?? rule.key}</td>
                <td><span className={`sev-pill ${rule.severity}`}>{t.severities[rule.severity]}</span></td>
                <td>{rule.mitre ?? "—"}</td>
                <td>{admin ? <form className="rule-form" action={saveRule.bind(null, locale, rule.key)}>
                  <input type="checkbox" name="enabled" defaultChecked={rule.enabled} aria-label={t.enabled} />
                  <input type="number" name="threshold" min={1} max={100000} defaultValue={rule.threshold} aria-label={t.threshold} />
                  <input type="number" name="window" min={10} max={86400} defaultValue={rule.window_seconds} aria-label={t.window} />
                  <button className="button small">{t.save}</button>
                </form> : `${rule.enabled ? "✓" : "—"} · ${rule.threshold} · ${rule.window_seconds}s`}</td>
              </tr>
            ))}
          </tbody>
        </table></div>
      </section>

      <section className="panel section-gap" id="iocs" aria-labelledby="iocs-title">
        <h2 id="iocs-title">{t.iocs}</h2>
        <p className="muted">{t.iocHelp}</p>
        {!iocs.data?.length ? <p className="empty">{t.noIocs}</p> : <ul className="rows" role="list">
          {iocs.data.map((ioc) => (
            <li key={ioc.id}><code>{ioc.value}</code><span className="tag subtle">{ioc.kind}</span><span className="muted">{ioc.note ?? ""}</span>
              {admin && <form action={removeIoc.bind(null, locale, ioc.id)}><button className="button ghost small">{t.remove}</button></form>}</li>
          ))}
        </ul>}
        {admin && <form className="inventory-form" action={addIoc.bind(null, locale)}>
          <label>{t.iocValue}<input name="value" required maxLength={253} placeholder="185.220.101.5 / evil.example" spellCheck={false} /></label>
          <label>{t.note}<input name="note" maxLength={200} /></label>
          <Submit label={t.add} pending="…" />
        </form>}
      </section>
    </AppShell>
  );
}
