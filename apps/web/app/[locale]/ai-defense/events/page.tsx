import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { changeEventStatus, openIncident } from "../../../ai-defense-actions";
import {
  aiCategories, aiCopy, aiResultOf, aiSeverities, aiStatuses, type AiEvent, type AiSeverity,
} from "../../../ai-defense-copy";
import { isLocale } from "../../../messages";
import { AutoFilter } from "../../../page-tools";
import { formatWhen } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { AppShell } from "../../../shell/AppShell";
import { Submit } from "../../../submit";

const pick = <T extends string>(value: unknown, options: readonly T[]): T | null =>
  typeof value === "string" && (options as readonly string[]).includes(value) ? (value as T) : null;

export default async function AiEvents({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = aiCopy[locale];
  const e = t.events;
  const search = await searchParams;
  const status = pick(search.status, aiStatuses);
  const severity = pick(search.severity, aiSeverities);
  const category = pick(search.category, aiCategories);
  const demo = search.demo === "1";
  const result = aiResultOf(search.result);

  const query = new URLSearchParams();
  if (status) query.set("status", status);
  if (severity) query.set("severity", severity);
  if (category) query.set("category", category);
  if (demo) query.set("demo", "true");
  const response = await inventoryRequest(`/ai-defense/events?${query}`);
  const body: { events: AiEvent[]; role: "admin" | "viewer" } | null = response?.ok ? await response.json() : null;
  const admin = body?.role === "admin";
  const when = formatWhen(locale);
  const sevChip = (s: AiSeverity) => <span className={`chip sev sev-${s}`}>{t.severity[s]}</span>;

  return (
    <AppShell locale={locale}>
      <div className="inventory secops ai-defense">
        <header className="page-head">
          <div><h1>{e.title}</h1><p className="muted">{e.intro}</p></div>
          {body && !admin && <div className="page-actions"><p className="readonly-note">{t.common.viewer}</p></div>}
        </header>
        {result && <p className={result === "saved" ? "panel" : "error"} role={result === "saved" ? "status" : "alert"}>{t.results[result]}</p>}
        {!body && <p className="error" role="alert">{t.results.error}</p>}
        {demo && <p className="banner synthetic" role="note">{t.demo.banner}</p>}
        <p className="muted small">{e.heuristics}</p>

        <section className="panel inventory-panel" aria-labelledby="ai-events-title">
          <h2 id="ai-events-title">{e.title}</h2>
          <AutoFilter>
            <label>{t.common.status}<select name="status" defaultValue={status ?? ""}>
              <option value="">{t.common.all}</option>
              {aiStatuses.map((s) => <option key={s} value={s}>{t.status[s]}</option>)}
            </select></label>
            <label>{t.common.severity}<select name="severity" defaultValue={severity ?? ""}>
              <option value="">{t.common.all}</option>
              {aiSeverities.map((s) => <option key={s} value={s}>{t.severity[s]}</option>)}
            </select></label>
            <label>{t.common.category}<select name="category" defaultValue={category ?? ""}>
              <option value="">{t.common.all}</option>
              {aiCategories.map((c) => <option key={c} value={c}>{t.categories[c]}</option>)}
            </select></label>
            <label className="log-check inline"><input type="checkbox" name="demo" value="1" defaultChecked={demo} />{e.demoOnly}</label>
            <button className="btn filter-submit">{t.common.filter}</button>
          </AutoFilter>
          {body && !body.events.length && <p className="muted">{e.empty}</p>}
          <div className="vuln-list">
            {body?.events.map((item) => (
              <details key={item.id} id={item.id} className={`vuln sev-${item.severity}`}>
                <summary>
                  <code className="ref">{item.ref}</code>
                  {item.is_demo && <span className="chip kind-chip kind-simulated">{e.demoChip}</span>}
                  {sevChip(item.severity)}
                  <span className="vuln-title">{item.title}</span>
                  <span className="chip">{t.categories[item.category]}</span>
                  <span className={`chip action-${item.action}`}>{t.actions[item.action]}</span>
                  <span className={`chip status st-${item.status}`}>{t.status[item.status]}</span>
                </summary>
                <div className="vuln-body">
                  <dl className="kv-grid">
                    <div><dt>{t.common.when}</dt><dd>{when(item.created_at)}</dd></div>
                    {item.direction && <div><dt>{t.firewall.direction}</dt><dd>{e.direction[item.direction]}</dd></div>}
                    <div><dt>{e.confidence}</dt><dd>{Math.round(item.confidence * 100)}%</dd></div>
                    {item.excerpt && <div><dt>{e.excerpt}</dt><dd><code className="ai-excerpt">{item.excerpt}</code></dd></div>}
                    {item.content_sha256 && <div><dt>{e.hash}</dt><dd><code className="hash">{item.content_sha256}</code></dd></div>}
                    {item.content_length !== null && <div><dt>{e.length}</dt><dd>{item.content_length} {e.chars}</dd></div>}
                    {!!item.evidence.length && <div><dt>{e.evidence}</dt><dd><ul className="ai-evidence">
                      {item.evidence.map((x) => <li key={x.category}>{sevChip(x.severity)} {t.categories[x.category]} · {x.label} · {Math.round(x.confidence * 100)}%</li>)}
                    </ul></dd></div>}
                    {item.ai_asset_name && <div><dt>{e.asset}</dt><dd>{item.ai_asset_name}</dd></div>}
                    {item.incident_ref && item.incident_id && <div><dt>{e.incident}</dt><dd><Link href={`/${locale}/incidents/${item.incident_id}`}>{item.incident_ref}</Link></dd></div>}
                    {item.status_note && <div><dt>{t.common.note}</dt><dd className="pre">{item.status_note}</dd></div>}
                    <div><dt>{t.common.by}</dt><dd>{item.created_by ?? "—"}</dd></div>
                  </dl>
                  {admin && <div className="ai-event-actions">
                    <form className="inventory-form scope-form" action={changeEventStatus.bind(null, locale, item.id)}>
                      <label>{e.change}<select name="status" defaultValue={item.status}>
                        {aiStatuses.map((s) => <option key={s} value={s}>{t.status[s]}</option>)}
                      </select></label>
                      <label className="wide">{t.common.note}<textarea name="note" rows={2} maxLength={2000} placeholder={e.noteHint} /></label>
                      <Submit label={t.common.save} pending={t.common.saving} className="btn" />
                    </form>
                    {!item.incident_id && !item.is_demo && <form action={openIncident.bind(null, locale, item.id)}>
                      <Submit label={e.openIncident} pending={t.common.saving} className="btn primary" />
                    </form>}
                  </div>}
                </div>
              </details>
            ))}
          </div>
        </section>
      </div>
    </AppShell>
  );
}
