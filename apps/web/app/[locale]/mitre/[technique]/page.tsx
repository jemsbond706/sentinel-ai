import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { fill, kbCopy } from "../../../kb-copy";
import { isLocale } from "../../../messages";
import { secopsCopy } from "../../../secops-copy";
import { currentSession, inventoryRequest } from "../../../session";
import { AppShell } from "../../../shell/AppShell";

type Detail = {
  id: string; name: string; description: string; tactics: string[]; tactic_names: Record<string, string>; platforms: string[];
  parent: string | null; parent_name: string | null; url: string; incidents: number;
  subtechniques: { id: string; name: string }[];
  mitigations: { id: string; name: string; note: string }[];
  d3fend: { id: string; name: string; tactic: string | null; artifact: string | null }[];
  sigma: { id: string; title: string; level: string | null; status: string | null; product: string | null; service: string | null; category: string | null }[];
  sigma_total: number;
  capec: { id: number; name: string; severity: string | null; likelihood: string | null; cwe: number[] }[];
  groups: { id: string; name: string; aliases: string[] }[];
  groups_total: number;
};
type Revoked = { revoked: true; id: string; replaced_by: string };
const ID = /^T\d{4}(\.\d{3})?$/;
const levelTone: Record<string, string> = { critical: "critical", high: "high", medium: "medium", low: "low" };

export default async function Technique({ params }: { params: Promise<{ locale: string; technique: string }> }) {
  const { locale, technique } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const id = decodeURIComponent(technique).toUpperCase();
  if (!ID.test(id)) notFound();
  const t = kbCopy[locale];
  const x = t.technique;
  const tacticLabels: Record<string, string> = secopsCopy[locale].mitre.tactics;
  const response = await inventoryRequest(`/kb/techniques/${id}`);
  const data: Detail | Revoked | null = response?.ok ? await response.json() : null;

  return (
    <AppShell locale={locale}>
      <div className="inventory kb-page">
        <p className="small"><Link href={`/${locale}/mitre`}>← {x.back}</Link> · <Link href={`/${locale}/kb`}>{t.title}</Link></p>
        {!data && <p className="error" role="alert">{response?.status === 404 ? x.notFound : t.error}</p>}
        {data && "revoked" in data && (
          <p className="banner">{fill(x.revoked, { id: data.id })} <Link href={`/${locale}/mitre/${data.replaced_by}`}><code>{data.replaced_by}</code></Link></p>
        )}
        {data && !("revoked" in data) && <>
          <header className="page-head"><div>
            <h1><code>{data.id}</code> {data.name}</h1>
            <p className="small">
              {data.tactics.map((tid) => <span key={tid} className="chip kind-chip">{tacticLabels[tid] ?? data.tactic_names[tid] ?? tid}</span>)}
              {data.parent && <> · {x.parent}: <Link href={`/${locale}/mitre/${data.parent}`}><code>{data.parent}</code> {data.parent_name}</Link></>}
              {" "}· <a href={data.url} rel="noreferrer noopener" target="_blank">{x.openAttack} ↗</a>
            </p>
          </div></header>
          {data.description
            ? <section className="panel inventory-panel"><div className="kb-text">{data.description.split(/\n{2,}/).map((p, i) => <p key={i}>{p}</p>)}</div>
              {!!data.platforms.length && <p className="muted small">{x.platforms}: {data.platforms.join(", ")}</p>}
              {data.incidents > 0 && <p><Link href={`/${locale}/incidents`}>{x.incidents}: {data.incidents}</Link></p>}</section>
            : <p className="muted">{x.offline}</p>}
          {!!data.subtechniques.length && <section className="panel inventory-panel" aria-labelledby="subs">
            <h2 id="subs">{x.subtechniques}</h2>
            <ul className="kb-list kb-columns">{data.subtechniques.map((s) => <li key={s.id}><Link href={`/${locale}/mitre/${s.id}`}><code>{s.id}</code> {s.name}</Link></li>)}</ul>
          </section>}

          <div className="kb-split">
            <section className="panel inventory-panel kb-blue" aria-labelledby="defend">
              <h2 id="defend">🛡 {x.defend}</h2>
              <h3>{x.mitigations}</h3>
              {!data.mitigations.length ? <p className="muted small">{x.none}</p> : <ul className="kb-list">{data.mitigations.map((m) => (
                <li key={m.id}><a href={`https://attack.mitre.org/mitigations/${m.id}/`} rel="noreferrer noopener" target="_blank"><code>{m.id}</code> {m.name} ↗</a>
                  {m.note && <p className="muted small">{m.note}</p>}</li>))}</ul>}
              <h3>{x.d3fend}</h3>
              {!data.d3fend.length ? <p className="muted small">{x.none}</p> : <ul className="kb-list">{data.d3fend.map((d) => (
                <li key={d.id}><a href={`https://d3fend.mitre.org/technique/d3f:${d.id}/`} rel="noreferrer noopener" target="_blank">{d.name} ↗</a>
                  <span className="muted small">{[d.tactic, d.artifact].filter(Boolean).map((v) => ` · ${v}`).join("")}</span></li>))}</ul>}
              <h3>{x.sigma}</h3>
              {!data.sigma.length ? <p className="muted small">{x.none}</p> : <>
                {data.sigma_total > data.sigma.length && <p className="muted small">{fill(x.shown, { shown: data.sigma.length, total: data.sigma_total })}</p>}
                <ul className="kb-list">{data.sigma.map((r) => (
                  <li key={r.id}>{r.level && <span className={`chip sev sev-${levelTone[r.level] ?? "info"}`}>{r.level}</span>}{" "}
                    <Link href={`/${locale}/kb/sigma/${r.id}`}>{r.title}</Link>
                    <span className="muted small">{[r.product, r.service ?? r.category].filter(Boolean).map((v) => ` · ${v}`).join("")}</span></li>))}</ul>
              </>}
            </section>

            <section className="panel inventory-panel kb-red" aria-labelledby="attack">
              <h2 id="attack">🎯 {x.attack}</h2>
              <h3>{x.capec}</h3>
              {!data.capec.length ? <p className="muted small">{x.none}</p> : <ul className="kb-list">{data.capec.map((c) => (
                <li key={c.id}><a href={`https://capec.mitre.org/data/definitions/${c.id}.html`} rel="noreferrer noopener" target="_blank"><code>CAPEC-{c.id}</code> {c.name} ↗</a>
                  {c.severity && <span className="muted small"> · {c.severity}</span>}
                  {!!c.cwe.length && <span className="small"> · {c.cwe.slice(0, 5).map((w) => <Link key={w} className="kb-tag" href={`/${locale}/kb/cwe/${w}`}><code>CWE-{w}</code></Link>)}</span>}</li>))}</ul>}
              <h3>{x.groups}</h3>
              {!data.groups.length ? <p className="muted small">{x.none}</p> : <>
                {data.groups_total > data.groups.length && <p className="muted small">{fill(x.shown, { shown: data.groups.length, total: data.groups_total })}</p>}
                <p className="kb-tags">{data.groups.map((g) => (
                  <a key={g.id} className="chip kind-chip" title={g.aliases.join(", ")} href={`https://attack.mitre.org/groups/${g.id}/`} rel="noreferrer noopener" target="_blank">{g.name}</a>))}</p>
              </>}
            </section>
          </div>
          <p className="muted"><small>{secopsCopy[locale].mitre.attribution}</small></p>
        </>}
      </div>
    </AppShell>
  );
}
