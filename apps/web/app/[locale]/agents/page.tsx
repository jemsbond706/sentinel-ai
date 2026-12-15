import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { decideProposal, markApplied } from "../../agent-actions";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { isAgentResult, siemCopy } from "../../siem-copy";

type Proposal = {
  id: string; kind: "block_ip"; target: string; vendor: string | null; reason: string;
  state: "pending" | "approved" | "rejected" | "applied" | "expired"; created_at: string; decided_at: string | null;
  applied_at: string | null; note: string | null; incident_id: string | null; incident_ref: string | null;
  decided_by: string | null; applied_by: string | null; commands?: { vendor: string; commands: string }[];
};
type Overview = {
  proposals: Proposal[]; role: "admin" | "viewer"; analyzer: { online: boolean };
  incidents: { id: string; ref: string; title: string; severity: "low" | "medium" | "high" | "critical"; status: string; created_at: string }[];
  rules: { attack_window_minutes: number; min_events: number; min_repeats: number; problem_open_minutes: number; proposal_ttl_hours: number };
};
const fill = (text: string, values: Record<string, string | number>) => text.replace(/\{(\w+)\}/g, (_, k) => String(values[k] ?? ""));

export default async function Agents({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = siemCopy[locale];
  const a = t.agent;
  const result = (await searchParams).result;
  const response = await inventoryRequest("/agent");
  const data: Overview | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  const admin = data?.role === "admin";
  const open = data?.proposals.filter((p) => p.state === "pending" || p.state === "approved") ?? [];
  const past = data?.proposals.filter((p) => !open.includes(p)) ?? [];

  const card = (p: Proposal) => (
    <li key={p.id} className="panel proposal">
      <div className="proposal-head">
        <strong>{fill(a.blockIp, { target: p.target })}</strong>
        <span className={`chip state-${p.state}`}>{a.states[p.state]}</span>
      </div>
      <dl className="finding-body">
        <dt>{a.reason}</dt><dd>{p.reason}</dd>
        {p.incident_ref && <><dt>{a.incident}</dt><dd><Link href={`/${locale}/incidents/${p.incident_id}`}>{p.incident_ref}</Link></dd></>}
        <dt>{a.created}</dt><dd>{when(p.created_at)}{p.decided_by ? ` · ${a.states[p.state === "applied" ? "approved" : p.state]}: ${p.decided_by}` : ""}{p.applied_by ? ` · ${a.states.applied}: ${p.applied_by}` : ""}</dd>
        {p.note && <><dt>{a.note}</dt><dd>{p.note}</dd></>}
      </dl>
      {p.state === "pending" && (admin ? (
        <form className="proposal-actions" action={decideProposal.bind(null, locale, p.id, "approve")}>
          <label>{a.note}<input name="note" maxLength={500} /></label>
          <button type="submit" className="btn small">{a.approve}</button>
          <button type="submit" className="btn small ghost" formAction={decideProposal.bind(null, locale, p.id, "reject")}>{a.reject}</button>
        </form>
      ) : <p className="muted small">{a.viewer}</p>)}
      {p.commands && (
        <details open={p.state === "approved"}>
          <summary>{a.commands}</summary>
          <p className="muted small">{a.commandsHint}</p>
          {p.commands.map((c) => (
            <div key={c.vendor} className="command-block"><h3>{c.vendor}</h3><pre><code>{c.commands}</code></pre></div>
          ))}
        </details>
      )}
      {p.state === "approved" && admin && (
        <form action={markApplied.bind(null, locale, p.id)}><button type="submit" className="btn small">{a.applied}</button></form>
      )}
    </li>
  );

  return (
    <AppShell locale={locale}>
      <div className="inventory agents-page">
        <header className="page-head"><div><h1>{t.agentTitle}</h1><p className="muted">{t.agentIntro}</p></div></header>
        {isAgentResult(result) && <p className={["approved", "rejected", "applied"].includes(result) ? "banner" : "error"} role="status">{a.results[result]}</p>}
        {!data ? <p className="error" role="alert">{t.error}</p> : <>
          <p className="muted small">{data.analyzer.online ? <span className="chip kind-chip kind-live">● {t.analyzerOn}</span> : <span className="chip kind-chip kind-planned">○ {t.analyzerOff}</span>}</p>
          <section className="panel inventory-panel tiers" aria-labelledby="tiers">
            <h2 id="tiers">{a.tiers}</h2>
            <ul><li>{a.tier1}</li><li>{a.tier2}</li><li>{a.tier3}</li></ul>
            <h3>{a.rules}</h3>
            <ul className="small">
              <li>{fill(a.ruleAttack, { events: data.rules.min_events, repeats: data.rules.min_repeats, minutes: data.rules.attack_window_minutes })}</li>
              <li>{fill(a.ruleProblem, { minutes: data.rules.problem_open_minutes })}</li>
              <li>{fill(a.ruleExpire, { hours: data.rules.proposal_ttl_hours })}</li>
            </ul>
          </section>
          <section className="panel inventory-panel" aria-labelledby="open-p">
            <h2 id="open-p">{a.proposals} <span className="count">{open.length}</span></h2>
            {!open.length ? <p className="muted">{a.noProposals}</p> : <ul className="proposal-list" role="list">{open.map(card)}</ul>}
          </section>
          <section className="panel inventory-panel" aria-labelledby="inc">
            <h2 id="inc">{a.incidents} <span className="count">{data.incidents.length}</span></h2>
            {!data.incidents.length ? <p className="muted">{a.noIncidents}</p> : (
              <ul className="rank-list" role="list">{data.incidents.map((i) => (
                <li key={i.id}><span className={`chip sev sev-${i.severity}`}>{t.severities[i.severity]}</span> <Link href={`/${locale}/incidents/${i.id}`}><strong>{i.ref}</strong> {i.title}</Link>
                  <span className="muted small"> · {when(i.created_at)}</span></li>))}
              </ul>
            )}
          </section>
          {past.length > 0 && (
            <section className="panel inventory-panel" aria-labelledby="past-p">
              <h2 id="past-p">{a.history} <span className="count">{past.length}</span></h2>
              <ul className="proposal-list" role="list">{past.map(card)}</ul>
            </section>
          )}
        </>}
      </div>
    </AppShell>
  );
}
