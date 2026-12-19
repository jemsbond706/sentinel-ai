import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { approveAuthorization, createAuthorization, deleteAuthorization, revokeAuthorization } from "../../scope-actions";
import { isScopeCode, legalBases, scopeCopy, type ScopeAuthorization } from "../../scope-copy";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";
import Link from "next/link";
import { CreatePanel } from "../../secops-ui";
import { InfoNote } from "../../info-note";

type Check = { target: string; allowed: boolean; reason: keyof (typeof scopeCopy)["en"]["reasons"] };
type ScopeEvent = { id: number; authorization_id: string; actor: string | null; action: keyof (typeof scopeCopy)["en"]["actions"]; detail: string; occurred_at: string };

const tone = { draft: "planned", scheduled: "synthetic", active: "live", expired: "unavailable", revoked: "unavailable" } as const;

export default async function Scope({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = scopeCopy[locale];
  const search = await searchParams;
  const result = search.result === "saved" ? "saved" : isScopeCode(search.result) ? search.result : null;
  const target = typeof search.target === "string" ? search.target.trim().slice(0, 253) : "";

  const response = await inventoryRequest("/scope/authorizations");
  const body: { authorizations: ScopeAuthorization[]; role: "admin" | "viewer" } | null = response?.ok ? await response.json() : null;
  const admin = body?.role === "admin";
  const checkResponse = target ? await inventoryRequest("/scope/check", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ target }),
  }) : null;
  const check: Check | null = checkResponse?.ok ? await checkResponse.json() : null;
  const eventsResponse = admin ? await inventoryRequest("/scope/events?limit=30") : null;
  const events: ScopeEvent[] = eventsResponse?.ok ? await eventsResponse.json() : [];
  const date = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
  const when = (value: string) => `${date.format(new Date(value))} UTC`;
  // Server component rendered per request (it reads the session), so "now" is request time, not a stale value.
  // eslint-disable-next-line react-hooks/purity
  const requestTime = Date.now();
  const local = (offsetDays: number) => new Date(requestTime + offsetDays * 86400000).toISOString().slice(0, 16);

  return (
    <AppShell locale={locale}>
      <div className="inventory">
        <header className="page-head">
          <div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div>
          <div className="page-actions">{admin ? <Link className="btn primary" href={`/${locale}/scope?new=1#new`}>+ {t.create.title}</Link> : body && <p className="readonly-note">{t.viewer}</p>}</div>
        </header>
        <InfoNote locale={locale} className="scope-rules">{t.rules}</InfoNote>
        {result && <p className={result === "saved" ? "panel" : "error"} role={result === "saved" ? "status" : "alert"}>
          {result === "saved" ? t.saved : t.errors[result]}
        </p>}
        {!body && <p className="error" role="alert">{t.errors.error}</p>}

        <section className="panel inventory-panel" aria-labelledby="check-title">
          <h2 id="check-title">{t.check.title}</h2>
          <form className="inventory-form" method="get">
            <label>{t.check.target}<input name="target" defaultValue={target} required maxLength={253} placeholder="192.168.10.25" /></label>
            <button className="button">{t.check.submit}</button>
          </form>
          {check && <p className={`scope-decision ${check.allowed ? "allowed" : "denied"}`} role="status">
            <b>{check.allowed ? t.check.allowed : t.check.denied}</b> · <code>{check.target}</code> · {t.reasons[check.reason] ?? check.reason}
          </p>}
          <p className="muted"><small>{t.check.note}</small></p>
        </section>

        {admin && <CreatePanel title={t.create.title}
          open={search.new === "1" || (body !== null && !body.authorizations.length) || (result !== null && result !== "saved")}>
            <form className="inventory-form scope-form" action={createAuthorization.bind(null, locale)}>
              <label>{t.create.name}<input name="title" required minLength={3} maxLength={120} /></label>
              <label>{t.create.owner}<input name="target_owner" required minLength={2} maxLength={120} /></label>
              <label>{t.create.basis}<select name="legal_basis" defaultValue="own_assets">
                {legalBases.map((b) => <option key={b} value={b}>{t.bases[b]}</option>)}
              </select></label>
              <label>{t.create.from}<input type="datetime-local" name="valid_from" required defaultValue={local(0)} /></label>
              <label>{t.create.to}<input type="datetime-local" name="valid_to" required defaultValue={local(30)} /></label>
              <label>{t.create.rps}<input type="number" name="max_rps" required min={1} max={100} defaultValue={5} /></label>
              <label>{t.create.windowStart}<input type="time" name="window_start" /></label>
              <label>{t.create.windowEnd}<input type="time" name="window_end" /></label>
              <label className="wide">{t.create.include}<textarea name="include" required rows={4} placeholder={"192.168.10.0/24\nfileserver.lab.internal"} /></label>
              <label className="wide">{t.create.exclude}<textarea name="exclude" rows={2} placeholder="192.168.10.1" /></label>
              <label className="wide">{t.create.evidence}<input name="evidence_sha256" pattern="[0-9a-fA-F]{64}" maxLength={64} /></label>
              <label className="wide">{t.create.notes}<textarea name="notes" rows={2} maxLength={1000} /></label>
              <label className="log-check"><input type="checkbox" name="attestation" required />{t.create.attest}</label>
              <Submit label={t.create.submit} pending={t.create.pending} />
            </form>
        </CreatePanel>}

        <section className="panel inventory-panel" aria-labelledby="list-title">
          <h2 id="list-title">{t.list}</h2>
          <p className="muted"><small>{t.fourEyes}</small></p>
          {body && !body.authorizations.length && <p>{t.empty}</p>}
          <div className="scope-list">
            {body?.authorizations.map((a) => (
              <article key={a.id} className={`scope-card status-${a.status}`}>
                <header>
                  <h3>{a.title}</h3>
                  <span className={`chip ${tone[a.status]}`}>{t.statuses[a.status]}</span>
                </header>
                <dl className="kv-grid">
                  <div><dt>{t.owner}</dt><dd>{a.target_owner}</dd></div>
                  <div><dt>{t.basis}</dt><dd>{t.bases[a.legal_basis]}</dd></div>
                  <div><dt>{t.period}</dt><dd>{when(a.valid_from)} → {when(a.valid_to)}</dd></div>
                  <div><dt>{t.window}</dt><dd>{a.window_start ? `${a.window_start}–${a.window_end}` : t.none}</dd></div>
                  <div><dt>{t.rps}</dt><dd>{a.max_rps}</dd></div>
                  <div><dt>{t.include}</dt><dd>{a.include.map((v) => <code key={v} className="scope-target">{v}</code>)}</dd></div>
                  {!!a.exclude.length && <div><dt>{t.exclude}</dt><dd>{a.exclude.map((v) => <code key={v} className="scope-target excluded">{v}</code>)}</dd></div>}
                  {a.evidence_sha256 && <div><dt>{t.evidence}</dt><dd><code>{a.evidence_sha256}</code></dd></div>}
                  {a.notes && <div><dt>{t.notes}</dt><dd>{a.notes}</dd></div>}
                  <div><dt>{t.createdBy}</dt><dd>{a.created_by ?? t.none}</dd></div>
                  {a.approved_by && <div><dt>{t.approvedBy}</dt><dd>{a.approved_by}</dd></div>}
                  {a.revoked_by && <div><dt>{t.revokedBy}</dt><dd>{a.revoked_by} · {t.reason}: {a.revoke_reason}</dd></div>}
                </dl>
                {admin && <div className="scope-actions">
                  {a.state === "draft" && <form action={approveAuthorization.bind(null, locale, a.id)} className="inline-form">
                    <label className="log-check"><input type="checkbox" name="attestation" required />{t.approveAttest}</label>
                    <Submit label={t.approve} pending={t.create.pending} />
                  </form>}
                  {a.state !== "revoked" && <form action={revokeAuthorization.bind(null, locale, a.id)} className="inline-form">
                    <label>{t.revokeReason}<input name="reason" required minLength={3} maxLength={300} /></label>
                    <Submit label={t.revoke} pending={t.create.pending} className="btn" />
                  </form>}
                  {a.state === "draft" && <form action={deleteAuthorization.bind(null, locale, a.id)} className="inline-form">
                    <Submit label={t.delete} pending={t.create.pending} className="btn" />
                  </form>}
                </div>}
              </article>
            ))}
          </div>
        </section>


        {admin && <section className="panel inventory-panel" aria-labelledby="events-title">
          <h2 id="events-title">{t.events}</h2>
          {!events.length ? <p className="muted">{t.empty}</p> : <ul className="device-list" role="list">
            {events.map((e) => <li key={e.id}>
              <time dateTime={e.occurred_at}>{when(e.occurred_at)}</time>
              <span><b>{t.actions[e.action]}</b>{e.detail ? ` · ${e.detail}` : ""}</span>
              <span>{e.actor ?? t.none}</span>
            </li>)}
          </ul>}
        </section>}
      </div>
    </AppShell>
  );
}
