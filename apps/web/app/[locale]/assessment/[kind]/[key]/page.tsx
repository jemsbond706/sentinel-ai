import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { deleteMobile, saveProfile, updateMobile } from "../../../../assessment-actions";
import { assessmentCopy, deviceClasses, deviceFacts, isResult, type Category, type Severity } from "../../../../assessment-copy";
import { isLocale } from "../../../../messages";
import { PrintButton } from "../../../../print-button";
import { formatWhen } from "../../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../../session";
import { AppShell } from "../../../../shell/AppShell";
import { Submit } from "../../../../submit";
import { Gauge } from "../../../../viz/Charts";
import { FactSelect, MobileFields } from "../../fact-select";

type Finding = { id: number; code: string; severity: Severity; status: "open" | "resolved"; evidence: string; first_seen: string; resolved_at: string | null; reopened: number };
type Detail = {
  kind: "asset" | "mobile" | "ai_asset" | "org"; key: string;
  subject: { name: string; category: Category; risk: number; first_assessed_at: string; last_assessed_at: string } | null;
  details: Record<string, unknown> | null; findings: Finding[]; role: "admin" | "viewer";
};
const KINDS = new Set(["asset", "mobile", "ai_asset", "org"]);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const str = (v: unknown) => (typeof v === "string" ? v : v == null ? "" : String(v));

export default async function AssessmentSubject({ params, searchParams }: {
  params: Promise<{ locale: string; kind: string; key: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale, kind, key } = await params;
  if (!isLocale(locale) || !KINDS.has(kind) || !(kind === "org" ? key === "org" : UUID.test(key))) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = assessmentCopy[locale];
  const result = (await searchParams).result;
  const response = await inventoryRequest(`/assessment/subjects/${kind}/${key}`);
  if (response?.status === 404) notFound();
  const d: Detail | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  const href = (path: string) => `/${locale}${path}`;
  if (!d) return <AppShell locale={locale}><p className="error" role="alert">{t.error}</p></AppShell>;

  const admin = d.role === "admin";
  const x = d.details ?? {};
  const name = d.kind === "org" ? t.orgName : str(x.name) || d.subject?.name || "—";
  const open = d.findings.filter((f) => f.status === "open");
  const fixed = d.findings.filter((f) => f.status === "resolved");
  const risk = d.subject?.risk ?? 0;
  const facts = (x.facts ?? {}) as Record<string, boolean>;
  const ports = Array.isArray(x.open_ports) ? (x.open_ports as number[]).join(", ") : "";

  return (
    <AppShell locale={locale}>
      <div className="inventory assessment-subject">
        <p className="no-print"><Link href={href("/assessment")}>← {t.back}</Link></p>
        {isResult(result) && <p className={["saved", "added"].includes(result) ? "banner" : "error"} role="status">{t.results[result]}</p>}
        <header className="page-head">
          <div><p className="eyebrow">{t.report}{d.subject && ` · ${t.categoryName[d.subject.category]}`}</p><h1>{name}</h1>
            {d.subject && <p className="muted small">{t.lastRun}: {when(d.subject.last_assessed_at)} · {t.cols.since}: {when(d.subject.first_assessed_at)}</p>}</div>
          <PrintButton label={t.print} />
        </header>

        <section className={`zone-hero hero-${open.some((f) => f.severity === "critical") ? "critical" : open.length ? "warn" : "calm"}`} aria-label={t.riskLabel}>
          <div className="hero-body">
            <figure className="hero-visual"><figcaption>{t.riskLabel}</figcaption>
              <Gauge value={risk} band={risk >= 40 ? "critical" : risk >= 15 ? "attention" : "healthy"} label={t.riskLabel} display={`${risk}/100`} /></figure>
            <dl className="mw-facts">
              {d.kind === "asset" && <>
                <dt>{t.address}</dt><dd><code>{str(x.address)}</code></dd>
                {Boolean(x.device_class) && <><dt>{t.deviceClass}</dt><dd>{t.className[str(x.device_class)]}</dd></>}
                {Boolean(x.os || x.os_version) && <><dt>{t.os}</dt><dd>{str(x.os)} {str(x.os_version)}</dd></>}
                {Boolean(x.firmware) && <><dt>{t.firmware}</dt><dd>{str(x.firmware)}</dd></>}
                {ports && <><dt>{t.ports}</dt><dd><code>{ports}</code></dd></>}
                {Boolean(x.sys_descr) && <><dt>{t.snmp}</dt><dd className="small">{str(x.sys_descr)}</dd></>}
                {Boolean(x.updated_at) && <><dt>{t.updated}</dt><dd className="small">{when(str(x.updated_at))}{x.updated_by ? ` · ${str(x.updated_by)}` : ""}</dd></>}
              </>}
              {d.kind === "mobile" && <>
                <dt>{t.phone.owner}</dt><dd>{str(x.owner) || "—"}</dd>
                <dt>{t.phone.platform}</dt><dd>{t.platformName[str(x.platform)]} {str(x.os_version)}{x.model ? ` · ${str(x.model)}` : ""}</dd>
                <dt>{t.phone.patch}</dt><dd>{str(x.patch_level) || "—"}</dd>
              </>}
              {d.kind === "ai_asset" && <>
                <dt>{t.provider}</dt><dd>{str(x.provider) || "—"}</dd>
                <dt>{t.endpoint}</dt><dd><code>{str(x.endpoint) || "—"}</code></dd>
                <dt>{t.dataAccess}</dt><dd>{str(x.data_access)}</dd>
                <dt>{t.approved}</dt><dd>{x.approved ? t.yes : t.no}</dd>
                <dt>{t.aiAsset}</dt><dd className="no-print"><Link href={href("/ai-defense/assets")}>{t.aiOpen}</Link></dd>
              </>}
            </dl>
          </div>
        </section>

        <section className="panel inventory-panel" aria-labelledby="as-open">
          <h2 id="as-open">{t.openFindings} <span className="count">{open.length}</span></h2>
          {!open.length ? <p className="muted">{t.noOpen}</p> : (
            <ol className="mw-indicators as-findings">{open.map((f) => (
              <li key={f.id} className={f.severity === "critical" || f.severity === "high" ? "is-high" : f.severity === "medium" ? "is-mid" : "is-low"}>
                <div className="mw-ind-head"><span className={`chip sev-chip sev-${f.severity}`}>{t.severityName[f.severity]}</span><b>{t.findings[f.code]?.title ?? f.code}</b></div>
                {f.evidence && <p className="small muted">{t.evidence}: <code>{f.evidence}</code></p>}
                <p className="as-fix"><b>{t.howToFix}:</b> {t.findings[f.code]?.fix ?? ""}</p>
                <p className="small muted">{t.seen}: {when(f.first_seen)}{f.reopened > 0 && ` · ${t.reopened.replace("{n}", String(f.reopened))}`}</p>
              </li>
            ))}</ol>
          )}
        </section>

        {fixed.length > 0 && (
          <section className="panel inventory-panel" aria-labelledby="as-fixed">
            <h2 id="as-fixed">{t.resolvedFindings} <span className="count">{fixed.length}</span></h2>
            <ul className="small as-fixed">{fixed.map((f) => <li key={f.id}>✓ {t.findings[f.code]?.title ?? f.code} <span className="muted">· {t.fixedAt}: {f.resolved_at ? when(f.resolved_at) : "—"}</span></li>)}</ul>
          </section>
        )}

        {d.kind === "asset" && (
          <section className="panel inventory-panel no-print" aria-labelledby="as-profile">
            <h2 id="as-profile">{t.profile}</h2>
            <p className="muted small">{t.profileHint}</p>
            {admin ? (
              <form action={saveProfile.bind(null, locale, d.key)} className="as-form">
                <div className="as-grid">
                  <label>{t.deviceClass}<select name="device_class" defaultValue={str(x.device_class) || "other"}>{deviceClasses.map((c) => <option key={c} value={c}>{t.className[c]}</option>)}</select></label>
                  <label>{t.os}<input name="os" maxLength={80} defaultValue={str(x.os)} placeholder="Windows Server, RouterOS, Hikvision…" /></label>
                  <label>{t.osVersion}<input name="os_version" maxLength={80} defaultValue={str(x.os_version)} /></label>
                  <label>{t.firmware}<input name="firmware" maxLength={80} defaultValue={str(x.firmware)} /></label>
                  <label>{t.lastUpdate}<input type="date" name="last_update" defaultValue={str(x.last_update)} /></label>
                  <label>{t.ports}<input name="open_ports" maxLength={400} defaultValue={ports} placeholder={t.portsHint} /></label>
                </div>
                <fieldset className="as-facts"><legend>{t.checklist}</legend>
                  {deviceFacts.map((f) => <FactSelect key={f} name={f} label={t.deviceFact[f]} value={facts[f]} t={t} />)}
                </fieldset>
                <label>{t.notes}<textarea name="notes" maxLength={2000} rows={3} defaultValue={str(x.notes)} /></label>
                <Submit className="btn" label={t.save} pending={`${t.save}…`} />
              </form>
            ) : <p className="muted small">{Object.entries(facts).map(([k, v]) => `${t.deviceFact[k] ?? k}: ${v ? t.yes : t.no}`).join(" · ") || "—"}</p>}
          </section>
        )}

        {d.kind === "mobile" && admin && (
          <section className="panel inventory-panel no-print" aria-labelledby="as-phone">
            <h2 id="as-phone">{t.profile}</h2>
            <form action={updateMobile.bind(null, locale, d.key)} className="as-form">
              <MobileFields t={t} value={{ name: str(x.name), owner: str(x.owner), platform: str(x.platform), model: str(x.model), os_version: str(x.os_version), patch_level: str(x.patch_level) || null, facts, notes: str(x.notes) }} />
              <Submit className="btn" label={t.save} pending={`${t.save}…`} />
            </form>
            <form action={deleteMobile.bind(null, locale, d.key)} className="as-remove"><button type="submit" className="btn small danger">{t.remove}</button></form>
          </section>
        )}
      </div>
    </AppShell>
  );
}
