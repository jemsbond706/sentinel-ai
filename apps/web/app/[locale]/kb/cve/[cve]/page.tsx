import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { kbCopy } from "../../../../kb-copy";
import { isLocale } from "../../../../messages";
import { formatWhen } from "../../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../../session";
import { AppShell } from "../../../../shell/AppShell";

type Cve = {
  id: string; nvd_enabled: boolean;
  nvd: { description: string; cvss: number | null; severity: string | null; vector: string | null; cvss_version: string | null; products: string[]; status: string | null; published: string | null; modified: string | null } | null;
  kev: { vendor: string; product: string; name: string; date_added: string | null; due_date: string | null; ransomware: boolean } | null;
  epss: { score: number; percentile: number } | null;
  cwe: { id: number; name: string | null; known: boolean }[];
  capec: { id: number; name: string; severity: string | null; techniques: string[] }[];
  techniques: { id: string; name: string }[];
  registered: { id: string; title: string; severity: string; status: string }[];
  links: { nvd: string; cve: string };
};
const CVE = /^CVE-\d{4}-\d{4,7}$/;
const tone = (severity: string | null) => ({ CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", LOW: "low" } as Record<string, string>)[severity ?? ""] ?? "info";

export default async function CvePage({ params }: { params: Promise<{ locale: string; cve: string }> }) {
  const { locale, cve } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = kbCopy[locale];
  const x = t.cve;
  const id = decodeURIComponent(cve).toUpperCase();
  const response = CVE.test(id) ? await inventoryRequest(`/kb/cve/${id}`) : null;
  const data: Cve | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);

  return (
    <AppShell locale={locale}>
      <div className="inventory kb-page">
        <p className="small"><Link href={`/${locale}/kb`}>← {t.title}</Link> · <Link href={`/${locale}/vulnerabilities`}>{x.register}</Link></p>
        {!CVE.test(id) && <p className="error" role="alert">{x.invalid}</p>}
        {CVE.test(id) && !data && <p className="error" role="alert">{t.error}</p>}
        {data && <>
          <header className="page-head"><div>
            <h1><code>{data.id}</code></h1>
            <p className="small"><a href={data.links.nvd} rel="noreferrer noopener" target="_blank">NVD ↗</a> · <a href={data.links.cve} rel="noreferrer noopener" target="_blank">CVE.org ↗</a></p>
          </div></header>

          <div className="kb-split">
            <section className="panel inventory-panel" aria-labelledby="nvd">
              <h2 id="nvd">{x.nvd}</h2>
              {!data.nvd ? <p className="muted">{data.nvd_enabled ? x.nvdNotYet : x.nvdDisabled}</p> : <>
                {data.nvd.cvss !== null && <p><span className={`chip sev sev-${tone(data.nvd.severity)}`}>{x.cvss} {data.nvd.cvss_version}: {data.nvd.cvss} {data.nvd.severity}</span></p>}
                <p className="kb-text">{data.nvd.description}</p>
                <dl className="finding-body">
                  {data.nvd.vector && <><dt>{x.vector}</dt><dd><code>{data.nvd.vector}</code></dd></>}
                  {!!data.nvd.products.length && <><dt>{x.products}</dt><dd>{data.nvd.products.join(", ")}</dd></>}
                  {data.nvd.published && <><dt>{x.published}</dt><dd>{when(data.nvd.published)}</dd></>}
                  {data.nvd.modified && <><dt>{x.modified}</dt><dd>{when(data.nvd.modified)}</dd></>}
                  {data.nvd.status && <><dt>{x.status}</dt><dd>{data.nvd.status}</dd></>}
                </dl>
              </>}
            </section>
            <section className="panel inventory-panel" aria-labelledby="exploit">
              <h2 id="exploit">KEV · EPSS</h2>
              {data.kev
                ? <p><span className="chip sev sev-critical">{x.kev}</span>{data.kev.ransomware && <> <span className="chip sev sev-high">{x.ransomware}</span></>}
                  <br /><span className="small">{data.kev.vendor} {data.kev.product}: {data.kev.name}{data.kev.date_added ? ` · ${x.added} ${data.kev.date_added}` : ""}</span></p>
                : <p className="muted">{x.kevNo}</p>}
              {data.epss && <p>{x.epss}: <strong>{(data.epss.score * 100).toFixed(1)}%</strong> <span className="muted small">({x.percentile} {(data.epss.percentile * 100).toFixed(0)})</span></p>}
              <h3>{x.register}</h3>
              {!data.registered.length ? <p className="muted small">{x.notRegistered}</p> : <ul className="kb-list">{data.registered.map((v) => (
                <li key={v.id}><Link href={`/${locale}/vulnerabilities`}>{v.title}</Link> <span className="muted small">· {v.severity} · {v.status}</span></li>))}</ul>}
            </section>
          </div>

          <section className="panel inventory-panel" aria-labelledby="chain">
            <h2 id="chain">{x.weaknesses} → {x.patterns} → {x.techniques}</h2>
            <div className="kb-split">
              <div><h3>{x.weaknesses}</h3>
                {!data.cwe.length ? <p className="muted small">{t.technique.none}</p> : <ul className="kb-list">{data.cwe.map((w) => (
                  <li key={w.id}><Link href={`/${locale}/kb/cwe/${w.id}`}><code>CWE-{w.id}</code> {w.name ?? ""}</Link>{!w.known && <span className="muted small"> · {x.unknownCwe}</span>}</li>))}</ul>}</div>
              <div><h3>{x.patterns}</h3>
                {!data.capec.length ? <p className="muted small">{t.technique.none}</p> : <ul className="kb-list">{data.capec.map((c) => (
                  <li key={c.id}><a href={`https://capec.mitre.org/data/definitions/${c.id}.html`} rel="noreferrer noopener" target="_blank"><code>CAPEC-{c.id}</code> {c.name} ↗</a></li>))}</ul>}</div>
              <div><h3>{x.techniques}</h3>
                {!data.techniques.length ? <p className="muted small">{t.technique.none}</p> : <ul className="kb-list">{data.techniques.map((tech) => (
                  <li key={tech.id}><Link href={`/${locale}/mitre/${tech.id}`}><code>{tech.id}</code> {tech.name}</Link></li>))}</ul>}</div>
            </div>
          </section>
        </>}
      </div>
    </AppShell>
  );
}
