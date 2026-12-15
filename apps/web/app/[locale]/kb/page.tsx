import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { importStandard } from "../../kb-actions";
import { fill, isKbResult, kbCopy } from "../../kb-copy";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";

type Feed = { feed: string; label: string; hours?: number; version: string | null; enabled?: boolean; fetched_at?: string | null; entries?: number; error?: string | null };
type Status = { worker: { online: boolean }; knowledge: Feed[] };
type Standard = { slug: string; title: string; license: string; url: string; available: boolean; media_type: string; size_bytes: number | null; fetched_at: string | null; document_id: string | null };
type Found = {
  techniques: { id: string; name: string; parent: string | null }[];
  groups: { id: string; name: string; aliases: string[] }[];
  mitigations: { id: string; name: string }[];
  cwe: { id: number; name: string }[];
  capec: { id: number; name: string }[];
  sigma: { id: string; title: string; level: string | null }[];
  countermeasures: { id: string; name: string; tactic: string | null; techniques: string[] }[];
};
const CVE = /^CVE-\d{4}-\d{4,7}$/i;

export default async function Knowledge({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = kbCopy[locale];
  const search = await searchParams;
  const raw = typeof search.q === "string" ? search.q.trim().slice(0, 80) : "";
  if (CVE.test(raw)) redirect(`/${locale}/kb/cve/${raw.toUpperCase()}`);
  const result = search.result;
  const [statusResponse, standardsResponse, foundResponse] = await Promise.all([
    inventoryRequest("/intel/status"),
    inventoryRequest("/kb/standards"),
    raw.length >= 2 ? inventoryRequest(`/kb/search?q=${encodeURIComponent(raw)}`) : Promise.resolve(null),
  ]);
  const status: Status | null = statusResponse?.ok ? await statusResponse.json() : null;
  const library: { standards: Standard[]; role: string } | null = standardsResponse?.ok ? await standardsResponse.json() : null;
  const found: Found | null = foundResponse?.ok ? await foundResponse.json() : null;
  const when = formatWhen(locale);
  const number = (n: number) => n.toLocaleString(locale === "uz" ? "uz-Latn" : locale);
  const admin = library?.role === "admin";
  const any = found && Object.values(found).some((v) => Array.isArray(v) && v.length);

  return (
    <AppShell locale={locale}>
      <div className="inventory kb-page">
        <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
        {isKbResult(result) && <p className={result === "imported" ? "banner" : "error"} role="status">{t.results[result]}</p>}

        <section className="panel inventory-panel" aria-labelledby="kb-search">
          <h2 id="kb-search">{t.search}</h2>
          <form className="filters" method="get">
            <label className="grow">{t.searchLabel}<input type="search" name="q" defaultValue={raw} maxLength={80} placeholder="T1110 / APT29 / CWE-79 / CVE-2021-44228" /></label>
            <button className="btn small" type="submit">{t.search}</button>
          </form>
          {raw && foundResponse && !foundResponse.ok && <p className="error">{t.error}</p>}
          {found && !any && <p className="muted">{t.noResults}</p>}
          {found && any && <div className="kb-results">
            {!!found.techniques.length && <div><h3>{t.kinds.techniques}</h3><ul className="kb-list">{found.techniques.map((x) => (
              <li key={x.id}><Link href={`/${locale}/mitre/${x.id}`}><code>{x.id}</code> {x.name}</Link></li>))}</ul></div>}
            {!!found.sigma.length && <div><h3>{t.kinds.sigma}</h3><ul className="kb-list">{found.sigma.map((x) => (
              <li key={x.id}><Link href={`/${locale}/kb/sigma/${x.id}`}>{x.title}</Link>{x.level && <span className="muted small"> · {x.level}</span>}</li>))}</ul></div>}
            {!!found.countermeasures.length && <div><h3>{t.kinds.countermeasures}</h3><ul className="kb-list">{found.countermeasures.map((x) => (
              <li key={x.id}><a href={`https://d3fend.mitre.org/technique/d3f:${x.id}/`} rel="noreferrer noopener" target="_blank">{x.name} ↗</a>
                {x.tactic && <span className="muted small"> · {x.tactic}</span>}
                <span className="small"> · {x.techniques.slice(0, 6).map((id) => <Link key={id} href={`/${locale}/mitre/${id}`} className="kb-tag"><code>{id}</code></Link>)}</span></li>))}</ul></div>}
            {!!found.mitigations.length && <div><h3>{t.kinds.mitigations}</h3><ul className="kb-list">{found.mitigations.map((x) => (
              <li key={x.id}><a href={`https://attack.mitre.org/mitigations/${x.id}/`} rel="noreferrer noopener" target="_blank"><code>{x.id}</code> {x.name} ↗</a></li>))}</ul></div>}
            {!!found.groups.length && <div><h3>{t.kinds.groups}</h3><ul className="kb-list">{found.groups.map((x) => (
              <li key={x.id}><a href={`https://attack.mitre.org/groups/${x.id}/`} rel="noreferrer noopener" target="_blank"><code>{x.id}</code> {x.name} ↗</a>
                {!!x.aliases.length && <span className="muted small"> · {x.aliases.slice(0, 4).join(", ")}</span>}</li>))}</ul></div>}
            {!!found.cwe.length && <div><h3>{t.kinds.cwe}</h3><ul className="kb-list">{found.cwe.map((x) => (
              <li key={x.id}><Link href={`/${locale}/kb/cwe/${x.id}`}><code>CWE-{x.id}</code> {x.name}</Link></li>))}</ul></div>}
            {!!found.capec.length && <div><h3>{t.kinds.capec}</h3><ul className="kb-list">{found.capec.map((x) => (
              <li key={x.id}><a href={`https://capec.mitre.org/data/definitions/${x.id}.html`} rel="noreferrer noopener" target="_blank"><code>CAPEC-{x.id}</code> {x.name} ↗</a></li>))}</ul></div>}
          </div>}
          <form className="filters" method="get">
            <label className="grow">{t.openCve}<input name="q" placeholder="CVE-2024-3094" maxLength={20} pattern="[Cc][Vv][Ee]-\d{4}-\d{4,7}" aria-label={t.cveLabel} /></label>
            <button className="btn small ghost" type="submit">{t.open}</button>
          </form>
        </section>

        <section className="panel inventory-panel" aria-labelledby="standards-h" id="standards">
          <h2 id="standards-h">{t.standards}</h2>
          <p className="muted small">{t.standardsIntro}</p>
          {!library ? <p className="error">{t.error}</p> : <ul className="device-list kb-standards" role="list">
            {library.standards.map((s) => (
              <li key={s.slug}>
                <div><strong><a href={s.url} rel="noreferrer noopener" target="_blank">{s.title} ↗</a></strong>
                  <p className="muted small">{t.license}: {s.license}{s.fetched_at ? ` · ${when(s.fetched_at)}` : ` · ${t.notDownloaded}`}</p></div>
                <div>{s.document_id
                  ? <Link className="chip kind-chip kind-live" href={`/${locale}/knowledge`}>✓ {t.imported}</Link>
                  : admin && s.available
                    ? <form action={importStandard.bind(null, locale, s.slug)}><button className="btn small" type="submit">{t.import}</button></form>
                    : !admin && s.available ? <span className="muted small">{t.adminOnly}</span> : null}</div>
              </li>))}
          </ul>}
        </section>

        <section className="panel inventory-panel" aria-labelledby="kb-sources">
          <h2 id="kb-sources">{t.sources}</h2>
          {!status ? <p className="error">{t.error}</p> : <>
            {!status.worker.online && <p className="error" role="status">{t.workerOff}</p>}
            <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr>{[t.cols.source, t.cols.status, t.cols.entries, t.cols.version, t.cols.updated, t.cols.every].map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
              <tbody>{status.knowledge.map((f) => (
                <tr key={f.feed}>
                  <td data-label={t.cols.source}><strong>{f.label}</strong></td>
                  <td data-label={t.cols.status}>{f.feed === "nvd" && !f.enabled
                    ? <span className="muted small">{t.nvdOff}</span>
                    : f.error ? <span className="chip sev sev-high" title={f.error}>{t.failed}</span>
                      : f.fetched_at ? <span className="chip kind-chip kind-live">{f.feed === "nvd" ? t.nvdOn : t.ok}</span>
                        : <span className="muted small">{t.never}</span>}</td>
                  <td data-label={t.cols.entries}>{f.entries ? number(f.entries) : "—"}</td>
                  <td data-label={t.cols.version}>{f.version ?? "—"}</td>
                  <td data-label={t.cols.updated}>{f.fetched_at ? when(f.fetched_at) : "—"}</td>
                  <td data-label={t.cols.every}>{f.hours ? fill(t.hours, { hours: f.hours }) : "—"}</td>
                </tr>))}
              </tbody>
            </table></div>
          </>}
        </section>
      </div>
    </AppShell>
  );
}
