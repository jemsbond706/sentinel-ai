import { notFound, redirect } from "next/navigation";
import type { Asset } from "../../../api";
import { intelCopy } from "../../../intel-copy";
import { isLocale } from "../../../messages";
import { assignVulnerability, changeVulnerabilityStatus, createVulnerability } from "../../../secops-actions";
import { resultOf, secopsCopy, severities, vulnStatuses, type Vulnerability, type VulnStats } from "../../../secops-copy";
import Link from "next/link";
import { AutoFilter } from "../../../page-tools";
import { CreatePanel, formatWhen, Kpis, Result, SeverityChip } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { Submit } from "../../../submit";

const pick = <T extends string>(value: unknown, options: readonly T[]): T | null =>
  typeof value === "string" && (options as readonly string[]).includes(value) ? (value as T) : null;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const transitions: Record<Vulnerability["status"], Vulnerability["status"][]> = {
  open: ["in_progress", "accepted", "fixed", "false_positive"],
  in_progress: ["open", "accepted", "fixed", "false_positive"],
  accepted: ["open", "in_progress", "fixed"],
  fixed: ["open"],
  false_positive: ["open"],
};

export default async function Vulnerabilities({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = secopsCopy[locale];
  const ti = intelCopy[locale];
  const v = t.vulns;
  const search = await searchParams;
  const status = pick(search.status, vulnStatuses);
  const severity = pick(search.severity, severities);
  const active = search.active === "1";
  const asset = typeof search.asset === "string" && UUID.test(search.asset) ? search.asset : null;
  const opened = typeof search.open === "string" ? search.open : null;

  const query = new URLSearchParams();
  if (status) query.set("status", status);
  if (severity) query.set("severity", severity);
  if (asset) query.set("asset_id", asset);
  if (active) query.set("active", "true");
  const [response, assetsResponse] = await Promise.all([inventoryRequest(`/vulnerabilities?${query}`), inventoryRequest("/assets?limit=100")]);
  const body: { vulnerabilities: Vulnerability[]; stats: VulnStats; sla_days: Record<string, number>; role: "admin" | "viewer"; members: string[] } | null =
    response?.ok ? await response.json() : null;
  const assets: Asset[] = assetsResponse?.ok ? await assetsResponse.json() : [];
  const admin = body?.role === "admin";
  const when = formatWhen(locale);
  const day = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeZone: "UTC" });
  const sla = body ? Object.entries(body.sla_days).reduce((text, [key, days]) => text.replace(`{${key}}`, String(days)), v.sla) : "";

  return (
    <>
      <div className="inventory secops">
        <header className="page-head">
          <div><h1>{v.title}</h1><p className="muted">{v.intro}</p></div>
          <div className="page-actions">{admin ? <Link className="btn primary" href={`/${locale}/vulnerabilities?new=1#new`}>+ {v.create}</Link> : body && <p className="readonly-note">{t.common.viewer}</p>}</div>
        </header>
        <Result locale={locale} code={resultOf(search.result)} />
        {!body && <p className="error" role="alert">{t.results.error}</p>}
        {body && <Kpis items={[
          { label: v.kpi.active, value: body.stats.active, tone: body.stats.active ? "high" : "ok" },
          { label: v.kpi.critical, value: body.stats.critical, tone: body.stats.critical ? "critical" : "muted" },
          { label: v.kpi.high, value: body.stats.high, tone: body.stats.high ? "high" : "muted" },
          { label: v.kpi.overdue, value: body.stats.overdue, tone: body.stats.overdue ? "critical" : "ok" },
          { label: v.kpi.accepted, value: body.stats.accepted, tone: body.stats.accepted ? "medium" : "muted" },
          { label: v.kpi.fixed, value: body.stats.fixed_30d, tone: "ok" },
        ]} />}
        {body && !!body.stats.active && <div className="sev-bar" role="img" aria-label={severities.map((s) => `${t.severity[s]}: ${body.stats[s]}`).join(", ")}>
          {severities.map((s) => body.stats[s] > 0 && <span key={s} className={`sev-${s}`} style={{ flexGrow: body.stats[s] }} title={`${t.severity[s]}: ${body.stats[s]}`}>{body.stats[s]}</span>)}
        </div>}

        {admin && <CreatePanel title={v.create}
          open={search.new === "1" || (body !== null && !body.vulnerabilities.length) || !["saved", "duplicate", null].includes(resultOf(search.result))}>
            <p className="muted"><small>{sla}</small></p>
            <form className="inventory-form scope-form" action={createVulnerability.bind(null, locale)}>
              <label className="wide">{t.common.title}<input name="title" required minLength={3} maxLength={200} /></label>
              <label>{t.common.severity}<select name="severity" defaultValue="">
                <option value="">{t.common.none}</option>
                {severities.map((s) => <option key={s} value={s}>{t.severity[s]}</option>)}
              </select></label>
              <label>{v.cvss}<input type="number" name="cvss" min={0.1} max={10} step={0.1} /></label>
              <label>{t.common.asset}<select name="asset_id" defaultValue="">
                <option value="">{t.common.noAsset}</option>
                {assets.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.address})</option>)}
              </select></label>
              <label>{v.cve}<input name="cve" maxLength={300} placeholder="CVE-2024-3094" /></label>
              <label>{v.cwe}<input name="cwe" maxLength={12} placeholder="CWE-79" /></label>
              <label className="wide">{v.vector}<input name="cvss_vector" maxLength={200} placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" /></label>
              <label className="wide">{t.common.description}<textarea name="description" rows={2} maxLength={4000} /></label>
              <label className="wide">{v.remediation}<textarea name="remediation" rows={2} maxLength={4000} /></label>
              <Submit label={v.create} pending={t.common.saving} />
            </form>
        </CreatePanel>}

        <section className="panel inventory-panel" aria-labelledby="list-title">
          <h2 id="list-title">{v.title}</h2>
          <AutoFilter>
            <label>{t.common.status}<select name="status" defaultValue={status ?? ""}>
              <option value="">{t.common.all}</option>
              {vulnStatuses.map((s) => <option key={s} value={s}>{v.status[s]}</option>)}
            </select></label>
            <label>{t.common.severity}<select name="severity" defaultValue={severity ?? ""}>
              <option value="">{t.common.all}</option>
              {severities.map((s) => <option key={s} value={s}>{t.severity[s]}</option>)}
            </select></label>
            <label>{t.common.asset}<select name="asset" defaultValue={asset ?? ""}>
              <option value="">{t.common.all}</option>
              {assets.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </select></label>
            <label className="log-check inline"><input type="checkbox" name="active" value="1" defaultChecked={active} />{t.common.activeOnly}</label>
            <button className="btn filter-submit">{t.common.filter}</button>
          </AutoFilter>
          {body && !body.vulnerabilities.length && <p className="muted">{v.empty}</p>}
          <div className="vuln-list">
            {body?.vulnerabilities.map((item) => (
              <details key={item.id} id={item.id} className={`vuln sev-${item.severity} st-${item.status}`} open={opened === item.id}>
                <summary>
                  <code className="ref">{item.ref}</code>
                  <SeverityChip locale={locale} severity={item.severity} />
                  {item.cvss !== null && <span className="cvss" title="CVSS">{item.cvss.toFixed(1)}</span>}
                  <span className="vuln-title">{item.title}</span>
                  <span className={`chip status st-${item.status}`}>{v.status[item.status]}</span>
                  {item.overdue && <span className="chip overdue">{v.overdue}</span>}
                  {item.acceptance_expired && <span className="chip overdue">{v.expired}</span>}
                  {!!item.kev?.length && <span className="chip sev sev-critical" title={ti.kev}>KEV{item.kev_ransomware ? " · ransomware" : ""}</span>}
                  {item.epss != null && <span className="chip" title={ti.epss}>EPSS {(Math.floor(item.epss * 1000) / 10).toFixed(1)}%</span>}
                </summary>
                <div className="vuln-body">
                  <dl className="kv-grid">
                    <div><dt>{t.common.asset}</dt><dd>{item.asset_name ? `${item.asset_name} (${item.asset_address})` : t.common.none}</dd></div>
                    {!!item.cve.length && <div><dt>CVE</dt><dd>{item.cve.map((c) => <Link key={c} href={`/${locale}/kb/cve/${c}`}><code className="scope-target">{c}</code></Link>)}</dd></div>}
                    {!!item.kev?.length && <div><dt>{ti.kev}</dt><dd>{item.kev.join(", ")}{item.kev_ransomware ? ` · ${ti.ransomware}` : ""}</dd></div>}
                    {item.epss != null && <div><dt>{ti.epss}</dt><dd>{(item.epss * 100).toFixed(2)}%{item.epss_percentile != null ? ` (top ${(100 - item.epss_percentile * 100).toFixed(1)}%)` : ""}</dd></div>}
                    {item.cwe && <div><dt>CWE</dt><dd><Link href={`/${locale}/kb/cwe/${item.cwe}`}><code>{item.cwe}</code></Link></dd></div>}
                    {item.cvss_vector && <div><dt>CVSS</dt><dd><code>{item.cvss_vector}</code></dd></div>}
                    <div><dt>{v.due}</dt><dd>{day.format(new Date(item.due_at))}</dd></div>
                    {item.accepted_until && <div><dt>{v.acceptedUntil}</dt><dd>{day.format(new Date(item.accepted_until))}</dd></div>}
                    <div><dt>{t.incidents.assignee}</dt><dd>{item.assignee ?? t.incidents.unassigned}</dd></div>
                    <div><dt>{v.firstSeen}</dt><dd>{when(item.first_seen)}</dd></div>
                    <div><dt>{v.lastSeen}</dt><dd>{when(item.last_seen)} · {v.occurrences} {item.occurrences} {v.times}</dd></div>
                    {item.description && <div><dt>{t.common.description}</dt><dd className="pre">{item.description}</dd></div>}
                    {item.remediation && <div><dt>{v.remediation}</dt><dd className="pre">{item.remediation}</dd></div>}
                    <div><dt>{t.common.by}</dt><dd>{item.created_by ?? t.common.none}</dd></div>
                  </dl>
                  {admin && <form className="inventory-form scope-form" action={assignVulnerability.bind(null, locale, item.id)}>
                    <label>{t.incidents.assignee}<select name="assignee" defaultValue={item.assignee ?? ""}><option value="">{t.incidents.unassigned}</option>
                      {body?.members.map((name) => <option key={name} value={name}>{name}</option>)}</select></label>
                    <Submit label={t.common.save} pending={t.common.saving} className="btn" />
                  </form>}
                  {admin && <form className="inventory-form scope-form" action={changeVulnerabilityStatus.bind(null, locale, item.id)}>
                    <label>{v.change}<select name="status">
                      {transitions[item.status].map((s) => <option key={s} value={s}>{v.status[s]}</option>)}
                    </select></label>
                    <label>{v.acceptHint}<input type="date" name="accepted_until" /></label>
                    <label className="wide">{t.common.note}<textarea name="note" rows={2} maxLength={2000} /></label>
                    <Submit label={t.common.save} pending={t.common.saving} className="btn" />
                  </form>}
                </div>
              </details>
            ))}
          </div>
        </section>

      </div>
    </>
  );
}
