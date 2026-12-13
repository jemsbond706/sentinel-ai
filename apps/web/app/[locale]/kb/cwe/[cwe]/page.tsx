import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { kbCopy } from "../../../../kb-copy";
import { isLocale } from "../../../../messages";
import { currentSession, inventoryRequest } from "../../../../session";
import { AppShell } from "../../../../shell/AppShell";

type Weakness = {
  id: number; name: string | null; abstraction: string | null; description: string; url: string;
  capec: { id: number; name: string; severity: string | null; techniques: string[] }[];
  techniques: string[];
};
const CWE = /^(?:CWE-)?(\d{1,5})$/i;

export default async function CwePage({ params }: { params: Promise<{ locale: string; cwe: string }> }) {
  const { locale, cwe } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const match = CWE.exec(decodeURIComponent(cwe));
  if (!match) notFound();
  const t = kbCopy[locale];
  const x = t.cwe;
  const response = await inventoryRequest(`/kb/cwe/${match[1]}`);
  const data: Weakness | null = response?.ok ? await response.json() : null;

  return (
    <AppShell locale={locale}>
      <div className="inventory kb-page">
        <p className="small"><Link href={`/${locale}/kb`}>← {t.title}</Link></p>
        {!data && <p className="error" role="alert">{response?.status === 404 ? x.notFound : t.error}</p>}
        {data && <>
          <header className="page-head"><div>
            <h1><code>CWE-{data.id}</code> {data.name}</h1>
            <p className="small">{data.abstraction && <>{x.abstraction}: {data.abstraction} · </>}<a href={data.url} rel="noreferrer noopener" target="_blank">cwe.mitre.org ↗</a></p>
          </div></header>
          {data.description && <section className="panel inventory-panel"><p className="kb-text">{data.description}</p></section>}
          <div className="kb-split">
            <section className="panel inventory-panel" aria-labelledby="patterns">
              <h2 id="patterns">{x.patterns}</h2>
              {!data.capec.length ? <p className="muted small">{t.technique.none}</p> : <ul className="kb-list">{data.capec.map((c) => (
                <li key={c.id}><a href={`https://capec.mitre.org/data/definitions/${c.id}.html`} rel="noreferrer noopener" target="_blank"><code>CAPEC-{c.id}</code> {c.name} ↗</a>
                  {c.severity && <span className="muted small"> · {c.severity}</span>}</li>))}</ul>}
            </section>
            <section className="panel inventory-panel" aria-labelledby="techs">
              <h2 id="techs">{x.techniques}</h2>
              {!data.techniques.length ? <p className="muted small">{t.technique.none}</p> : <p className="kb-tags">{data.techniques.map((id) => (
                <Link key={id} className="chip kind-chip" href={`/${locale}/mitre/${id}`}>{id}</Link>))}</p>}
            </section>
          </div>
        </>}
      </div>
    </AppShell>
  );
}
