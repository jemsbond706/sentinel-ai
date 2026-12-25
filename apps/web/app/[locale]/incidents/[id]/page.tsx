import { AlertLink } from "../../../monitoring/AlertLink";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../../messages";
import { addIncidentNote, attachPlaybook, changeIncidentStatus, toggleStep, updateIncident } from "../../../secops-actions";
import { resultOf, secopsCopy, severities, type Incident, type IncidentStatus, type Playbook } from "../../../secops-copy";
import { formatWhen, Result, SeverityChip } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { AppShell } from "../../../shell/AppShell";
import { Submit } from "../../../submit";

type Detail = {
  incident: Incident;
  events: { id: number; kind: keyof (typeof secopsCopy)["en"]["incidents"]["events"]; detail: string; occurred_at: string; actor: string | null }[];
  playbooks: { playbook: string; completed: number[]; total: number; started_at: string; started_by: string | null }[];
  transitions: IncidentStatus[];
  members: string[];
  role: "admin" | "viewer";
};
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default async function IncidentDetail({ params, searchParams }: {
  params: Promise<{ locale: string; id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale, id } = await params;
  if (!isLocale(locale) || !UUID.test(id)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = secopsCopy[locale];
  const search = await searchParams;
  const [response, catalogResponse] = await Promise.all([inventoryRequest(`/incidents/${id}`), inventoryRequest("/playbooks")]);
  if (response?.status === 404) notFound();
  const detail: Detail | null = response?.ok ? await response.json() : null;
  const library: Playbook[] = catalogResponse?.ok ? await catalogResponse.json() : [];
  const when = formatWhen(locale);

  if (!detail) {
    return <AppShell locale={locale}><p className="error" role="alert">{t.results.error}</p></AppShell>;
  }
  const { incident } = detail;
  const admin = detail.role === "admin";
  const attached = new Set(detail.playbooks.map((p) => p.playbook));

  return (
    <AppShell locale={locale}>
      <div className="inventory secops">
        <p><Link href={`/${locale}/incidents`}>← {t.common.back}</Link></p>
        <header className="page-head">
          <div>
            <h1><code>{incident.ref}</code> {incident.title}</h1>
            <p className="incident-badges">
              <SeverityChip locale={locale} severity={incident.severity} />
              <span className={`chip status st-${incident.status}`}>{t.incidents.status[incident.status]}</span>
              {incident.techniques.map((tech) => <Link key={tech} href={`/${locale}/mitre#${tech}`} className="chip tech">{tech}</Link>)}
            </p>
          </div>
        </header>
        <Result locale={locale} code={resultOf(search.result)} />

        <div className="secops-grid">
          <section className="panel inventory-panel" aria-labelledby="details-title">
            <h2 id="details-title">{t.incidents.details}</h2>
            <dl className="kv-grid">
              <div><dt>{t.common.asset}</dt><dd>{incident.asset_name ? `${incident.asset_name} (${incident.asset_address})` : t.common.none}</dd></div>
              <div><dt>{t.incidents.assignee}</dt><dd>{incident.assignee ?? t.incidents.unassigned}</dd></div>
              <div><dt>{t.common.created}</dt><dd>{when(incident.created_at)} · {incident.created_by ?? (incident.origin === "agent" ? "🤖 Nazar AI" : t.common.none)}</dd></div>
              <div><dt>{t.common.updated}</dt><dd>{when(incident.updated_at)}</dd></div>
              {incident.alert_id && <div><dt>{t.incidents.alertLinked}</dt><dd><AlertLink locale={locale} row={{ id: incident.alert_id, asset_id: null }}>{incident.alert_id.slice(0, 8)}</AlertLink></dd></div>}
              {incident.description && <div><dt>{t.common.description}</dt><dd className="pre">{incident.description}</dd></div>}
            </dl>
            {admin && <form className="inventory-form scope-form" action={updateIncident.bind(null, locale, incident.id)}>
              <label>{t.common.severity}<select name="severity" defaultValue={incident.severity}>
                {severities.map((s) => <option key={s} value={s}>{t.severity[s]}</option>)}
              </select></label>
              <label>{t.incidents.assignee}<select name="assignee" defaultValue={incident.assignee ?? ""}>
                <option value="">{t.incidents.unassigned}</option>
                {detail.members.map((m) => <option key={m} value={m}>{m}</option>)}
              </select></label>
              <label className="wide">{t.common.techniques}<input name="techniques" defaultValue={incident.techniques.join(", ")} maxLength={200} />
                <small className="muted">{t.common.techniquesHint}</small></label>
              <Submit label={t.incidents.update} pending={t.common.saving} className="btn" />
            </form>}
          </section>

          <section className="panel inventory-panel" aria-labelledby="status-title">
            <h2 id="status-title">{t.incidents.change}</h2>
            {!admin ? <p className="muted">{t.common.viewer}</p> : !detail.transitions.length ? null :
              <form className="inventory-form scope-form" action={changeIncidentStatus.bind(null, locale, incident.id)}>
                <label>{t.incidents.to}<select name="status">
                  {detail.transitions.map((s) => <option key={s} value={s}>{t.incidents.status[s]}</option>)}
                </select></label>
                <label className="wide">{t.common.note} <small className="muted">({t.incidents.noteHint})</small>
                  <textarea name="note" rows={2} maxLength={2000} /></label>
                <Submit label={t.common.save} pending={t.common.saving} />
              </form>}
            {admin && <form className="inventory-form scope-form" action={addIncidentNote.bind(null, locale, incident.id)}>
              <label className="wide">{t.incidents.addNote}<textarea name="text" rows={2} required maxLength={2000} placeholder={t.incidents.notePlaceholder} /></label>
              <Submit label={t.incidents.addNote} pending={t.common.saving} className="btn" />
            </form>}
          </section>
        </div>

        <section className="panel inventory-panel" aria-labelledby="playbooks-title">
          <h2 id="playbooks-title">{t.incidents.playbooks}</h2>
          {detail.playbooks.map((run) => {
            const book = library.find((b) => b.key === run.playbook);
            if (!book) return null;
            const done = new Set(run.completed);
            return (
              <article key={run.playbook} className="playbook-run">
                <header>
                  <h3>{book.title[locale]}</h3>
                  <span className="muted">{t.incidents.progress.replace("{done}", String(done.size)).replace("{total}", String(run.total))}</span>
                  <progress max={run.total} value={done.size} aria-label={book.title[locale]} />
                </header>
                <ol className="checklist">
                  {book.steps.map((step, index) => (
                    <li key={index} className={done.has(index) ? "done" : ""}>
                      {admin ? <form action={toggleStep.bind(null, locale, incident.id, run.playbook, index, !done.has(index))}>
                        <button className="check" aria-pressed={done.has(index)} aria-label={step[locale]}>{done.has(index) ? "✓" : ""}</button>
                      </form> : <span className="check" aria-hidden="true">{done.has(index) ? "✓" : ""}</span>}
                      <span className={`phase phase-${step.phase}`}>{t.playbooks.phase[step.phase]}</span>
                      <span>{step[locale]}</span>
                    </li>
                  ))}
                </ol>
              </article>
            );
          })}
          {admin && library.some((b) => !attached.has(b.key)) && <form className="inventory-form" action={attachPlaybook.bind(null, locale, incident.id)}>
            <label>{t.incidents.attach}<select name="playbook">
              {library.filter((b) => !attached.has(b.key)).map((b) => <option key={b.key} value={b.key}>{b.title[locale]}</option>)}
            </select></label>
            <Submit label={t.incidents.attach} pending={t.common.saving} className="btn" />
          </form>}
        </section>

        <section className="panel inventory-panel" aria-labelledby="timeline-title">
          <h2 id="timeline-title">{t.common.timeline}</h2>
          <ol className="timeline">
            {detail.events.map((e) => (
              <li key={e.id} className={`tl-${e.kind}`}>
                <time dateTime={e.occurred_at}>{when(e.occurred_at)}</time>
                <b>{t.incidents.events[e.kind]}</b>
                <span className="pre">{e.kind === "status" ? e.detail.replace(/^(\w+)->(\w+)/, (_, from: IncidentStatus, to: IncidentStatus) =>
                  `${t.incidents.status[from] ?? from} → ${t.incidents.status[to] ?? to}`) : e.detail}</span>
                <span className="muted">{e.actor ?? t.common.none}</span>
              </li>
            ))}
          </ol>
        </section>
      </div>
    </AppShell>
  );
}
