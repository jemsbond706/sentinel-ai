import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { createRule, deleteRule, toggleRule } from "../../soar-actions";
import { actions, isResult, severities, soarCopy, triggers, type Action, type Trigger } from "../../soar-copy";

type Rule = {
  id: string; name: string; enabled: boolean; trigger: Trigger; min_severity: (typeof severities)[number]; min_events: number;
  actions: Action[]; playbook: string | null; fired: number; last_fired_at: string | null;
};
type Step = { action: Action; result: string; detail: string };
type Run = {
  id: number; rule: string; subject: string; started_at: string; status: string; steps: Step[];
  incident_id: string | null; incident_seq: number | null;
};
type Template = { key: string; trigger: Trigger; min_severity: Rule["min_severity"]; min_events: number; actions: Action[]; playbook: string | null };
type Overview = {
  role: string; rules: Rule[]; runs: Run[];
  waiting: Record<"block_proposals" | "scope_drafts" | "incidents_untriaged" | "alerts_unacknowledged" | "ai_threats" | "findings_to_confirm", number>;
  channels: {
    collectors: number; collectors_alive: number; log_sources: number; log_sources_alive: number; devices: number;
    telegram_chats: number; web_scans_30d: number; ai_configured: boolean; ai_firewall_mode: string | null;
    agent_proposals_7d: number; agent_incidents_7d: number;
  };
  stats: { runs_24h: number; waiting: number; failed_7d: number; rules: number; enabled: number };
  templates: Template[]; playbooks: { key: string; title: Record<string, string> }[]; allowed: Record<Trigger, Action[]>;
};

const QUEUE_LINKS: Record<keyof Overview["waiting"], string> = {
  block_proposals: "/agents", scope_drafts: "/scope", incidents_untriaged: "/incidents", alerts_unacknowledged: "/alerts",
  ai_threats: "/ai-defense/events", findings_to_confirm: "/pentest",
};
const fill = (text: string, values: Record<string, string | number>) => text.replace(/\{(\w+)\}/g, (_, k) => String(values[k] ?? ""));

export default async function Automation({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = soarCopy[locale];
  const result = (await searchParams).result;
  const response = await inventoryRequest("/automation");
  const data: Overview | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  const admin = data?.role === "admin";
  const href = (path: string) => `/${locale}${path}`;
  const names = new Set(data?.rules.map((r) => r.name));
  // Step details come from the API in English; known ones are shown in the reader's language.
  const detail = (text: string) => {
    const open = /^(INC-\d+) already open$/.exec(text);
    return open ? `${open[1]} ${t.stepDetail["already open"]}` : (t.stepDetail[text] ?? text);
  };

  const channel = (label: string, value: string, ok: boolean, path: string) => (
    <li key={label}><Link className={`soar-channel ${ok ? "is-on" : "is-off"}`} href={href(path)}>
      <span className="soar-dot" aria-hidden="true">{ok ? "●" : "○"}</span>
      <span className="soar-ch-label">{label}</span><strong>{value}</strong>
    </Link></li>
  );

  return (
    <AppShell locale={locale}>
      <div className="inventory soar-page">
        <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
        {isResult(result) && <p className={["created", "enabled", "disabled", "deleted"].includes(result) ? "banner" : "error"} role="status">{t.results[result]}</p>}
        {!data ? <p className="error" role="alert">{t.error}</p> : <>
          <dl className="sec-kpis">
            <div className="sec-kpi tone-low"><dt>{t.kpi.rules}</dt><dd>{data.stats.enabled}</dd></div>
            <div className="sec-kpi tone-low"><dt>{t.kpi.runs}</dt><dd>{data.stats.runs_24h}</dd></div>
            <div className={`sec-kpi ${data.stats.waiting ? "tone-high" : "tone-muted"}`}><dt>{t.kpi.waiting}</dt><dd>{data.stats.waiting}</dd></div>
            <div className={`sec-kpi ${data.stats.failed_7d ? "tone-critical" : "tone-muted"}`}><dt>{t.kpi.failed}</dt><dd>{data.stats.failed_7d}</dd></div>
          </dl>

          <div className="soar-grid">
            <section className="panel inventory-panel" aria-labelledby="soar-queue">
              <h2 id="soar-queue">{t.queue}</h2>
              <p className="muted small">{t.queueHint}</p>
              {Object.values(data.waiting).every((n) => !n) ? <p className="muted">{t.queueEmpty}</p> : (
                <ul className="soar-queue" role="list">
                  {(Object.keys(QUEUE_LINKS) as (keyof Overview["waiting"])[]).filter((k) => data.waiting[k] > 0).map((k) => (
                    <li key={k}><Link href={href(QUEUE_LINKS[k])}><strong className="count">{data.waiting[k]}</strong> {t.queueItems[k]} →</Link></li>
                  ))}
                </ul>
              )}
            </section>
            <section className="panel inventory-panel" aria-labelledby="soar-channels">
              <h2 id="soar-channels">{t.channels}</h2>
              <p className="muted small">{t.channelsHint}</p>
              <ul className="soar-channels" role="list">
                {channel(t.ch.devices, String(data.channels.devices), data.channels.devices > 0, "/assets")}
                {channel(t.ch.collectors, `${data.channels.collectors_alive} / ${data.channels.collectors}`, data.channels.collectors_alive > 0, "/collectors")}
                {channel(t.ch.logs, `${data.channels.log_sources_alive} / ${data.channels.log_sources}`, data.channels.log_sources_alive > 0, "/syslog?tab=sources")}
                {channel(t.ch.telegram, String(data.channels.telegram_chats), data.channels.telegram_chats > 0, "/account")}
                {channel(t.ch.ai, data.channels.ai_configured ? t.chValue.on : t.chValue.off, data.channels.ai_configured, "/ai-models")}
                {channel(t.ch.aiFirewall, data.channels.ai_firewall_mode ? (t.chValue.modes[data.channels.ai_firewall_mode] ?? data.channels.ai_firewall_mode) : t.chValue.off,
                  !!data.channels.ai_firewall_mode && data.channels.ai_firewall_mode !== "off", "/ai-shield")}
                {channel(t.ch.agent, fill(t.chValue.agent, { incidents: data.channels.agent_incidents_7d, proposals: data.channels.agent_proposals_7d }), true, "/agents")}
                {channel(t.ch.webscans, String(data.channels.web_scans_30d), data.channels.web_scans_30d > 0, "/webscan")}
              </ul>
            </section>
          </div>

          <section className="panel inventory-panel" aria-labelledby="soar-rules">
            <h2 id="soar-rules">{t.rules} <span className="count">{data.rules.length}</span></h2>
            <p className="muted small">{t.rulesHint}</p>
            {!admin && <p className="muted small">{t.viewer}</p>}
            {!data.rules.length ? <p className="muted">{t.noRules}</p> : (
              <ul className="soar-rules" role="list">{data.rules.map((r) => (
                <li key={r.id} className={`soar-rule ${r.enabled ? "" : "is-off"}`}>
                  <div className="soar-rule-head">
                    <strong>{r.name}</strong>
                    <span className={`chip ${r.enabled ? "kind-live" : "kind-planned"}`}>{r.enabled ? t.on : t.off}</span>
                    <span className="muted small">{r.fired ? `${fill(t.fired, { n: r.fired })} · ${fill(t.lastFired, { when: r.last_fired_at ? when(r.last_fired_at) : "—" })}` : t.never}</span>
                  </div>
                  <p className="small"><b>{t.when}:</b> {t.triggers[r.trigger]} · {t.severity.toLowerCase()} {t.severities[r.min_severity]}{r.trigger === "attack" ? ` · ≥ ${r.min_events}` : ""}</p>
                  <p className="small"><b>{t.then}:</b> {r.actions.map((a) => t.actions[a]).join(" → ")}</p>
                  {admin && (
                    <div className="soar-rule-actions">
                      <form action={toggleRule.bind(null, locale, r.id, !r.enabled)}><button className="btn small ghost" type="submit">{r.enabled ? t.disable : t.enable}</button></form>
                      <details><summary className="btn small ghost">{t.remove}</summary>
                        <form action={deleteRule.bind(null, locale, r.id)}><button className="btn small danger" type="submit">{t.removeConfirm}</button></form>
                      </details>
                    </div>
                  )}
                </li>
              ))}</ul>
            )}

            {admin && <>
              <h3>{t.templates}</h3>
              <ul className="soar-templates" role="list">{data.templates.map((tpl) => {
                const name = t.templateNames[tpl.key]?.split(" → ")[0] ?? tpl.key;
                return (
                  <li key={tpl.key}>
                    <form action={createRule.bind(null, locale)} className="soar-template">
                      <input type="hidden" name="name" value={name} />
                      <input type="hidden" name="trigger" value={tpl.trigger} />
                      <input type="hidden" name="min_severity" value={tpl.min_severity} />
                      <input type="hidden" name="min_events" value={tpl.min_events} />
                      {tpl.actions.map((a) => <input key={a} type="hidden" name="actions" value={a} />)}
                      {tpl.playbook && <input type="hidden" name="playbook" value={tpl.playbook} />}
                      <span>{t.templateNames[tpl.key] ?? tpl.key}</span>
                      {names.has(name) ? <span className="chip kind-live">{t.added}</span> : <button className="btn small" type="submit">{t.add}</button>}
                    </form>
                  </li>
                );
              })}</ul>

              <details className="soar-custom">
                <summary><h3>{t.custom}</h3></summary>
                <form action={createRule.bind(null, locale)} className="soar-form">
                  <label>{t.name}<input name="name" required minLength={3} maxLength={120} /></label>
                  <label>{t.trigger}<select name="trigger">{triggers.map((k) => <option key={k} value={k}>{t.triggers[k]}</option>)}</select></label>
                  <label>{t.severity}<select name="min_severity" defaultValue="high">{severities.map((k) => <option key={k} value={k}>{t.severities[k]}</option>)}</select></label>
                  <label>{t.minEvents}<input name="min_events" type="number" min={1} max={10000} defaultValue={3} /></label>
                  <fieldset><legend>{t.stepsLabel}</legend>
                    {actions.map((a) => <label key={a} className="soar-check"><input type="checkbox" name="actions" value={a} /> {t.actions[a]}</label>)}
                  </fieldset>
                  <label>{t.playbook}<select name="playbook" defaultValue="">
                    <option value="">—</option>
                    {data.playbooks.map((p) => <option key={p.key} value={p.key}>{p.title[locale] ?? p.key}</option>)}
                  </select></label>
                  <button className="btn" type="submit">{t.create}</button>
                </form>
              </details>
            </>}
            <p className="muted small soar-safety">🔒 {t.safety}</p>
          </section>

          <section className="panel inventory-panel" aria-labelledby="soar-runs">
            <h2 id="soar-runs">{t.runs} <span className="count">{data.runs.length}</span></h2>
            {!data.runs.length ? <p className="muted">{t.runsEmpty}</p> : (
              <div className="table-wrap"><table className="sec-table stack-mobile">
                <thead><tr><th scope="col">{t.time}</th><th scope="col">{t.rule}</th><th scope="col">{t.subject}</th><th scope="col">{t.then}</th><th scope="col">{t.status}</th></tr></thead>
                <tbody>{data.runs.map((run) => (
                  <tr key={run.id}>
                    <td data-label={t.time} className="small">{when(run.started_at)}</td>
                    <td data-label={t.rule}>{run.rule}</td>
                    <td data-label={t.subject} className="small">{run.subject.replace(/^(attack|alert|incident|ai):/, "").replace(/:\d{4}-\d{2}-\d{2}$/, "")}</td>
                    <td data-label={t.then} className="small">{run.steps.map((s) => (
                      <span key={s.action} className={`soar-step step-${s.result}`} title={s.detail}>{t.stepResult[s.result] ?? "?"} {t.actions[s.action]}{s.detail ? ` (${detail(s.detail)})` : ""}</span>
                    ))}
                      {run.incident_id && run.incident_seq !== null && <Link href={href(`/incidents/${run.incident_id}`)}> INC-{String(run.incident_seq).padStart(4, "0")}</Link>}
                    </td>
                    <td data-label={t.status}><span className={`chip run-${run.status}`}>{t.runStatus[run.status] ?? run.status}</span></td>
                  </tr>
                ))}</tbody>
              </table></div>
            )}
          </section>
        </>}
      </div>
    </AppShell>
  );
}
