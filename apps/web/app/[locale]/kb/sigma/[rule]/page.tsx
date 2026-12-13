import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { kbCopy } from "../../../../kb-copy";
import { isLocale } from "../../../../messages";
import { currentSession, inventoryRequest } from "../../../../session";
import { AppShell } from "../../../../shell/AppShell";

type Rule = {
  id: string; title: string; status: string | null; level: string | null; description: string;
  product: string | null; service: string | null; category: string | null; techniques: string[];
  author: string | null; modified: string | null; false_positives: string[]; body: string; url: string; license: string;
};
const ID = /^[0-9a-f-]{36}$/;
const levelTone: Record<string, string> = { critical: "critical", high: "high", medium: "medium", low: "low" };

export default async function SigmaRule({ params }: { params: Promise<{ locale: string; rule: string }> }) {
  const { locale, rule } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const id = decodeURIComponent(rule).toLowerCase();
  if (!ID.test(id)) notFound();
  const t = kbCopy[locale];
  const x = t.sigma;
  const response = await inventoryRequest(`/kb/sigma/${id}`);
  const data: Rule | null = response?.ok ? await response.json() : null;

  return (
    <AppShell locale={locale}>
      <div className="inventory kb-page">
        <p className="small"><Link href={`/${locale}/kb`}>← {t.title}</Link></p>
        {!data && <p className="error" role="alert">{response?.status === 404 ? x.notFound : t.error}</p>}
        {data && <>
          <header className="page-head"><div>
            <h1>{data.title}</h1>
            <p className="small">
              {data.level && <span className={`chip sev sev-${levelTone[data.level] ?? "info"}`}>{x.level}: {data.level}</span>}{" "}
              {data.status && <span className="chip kind-chip">{x.status}: {data.status}</span>}{" "}
              <a href={data.url} rel="noreferrer noopener" target="_blank">{x.openSource} ↗</a>
            </p>
          </div></header>
          <section className="panel inventory-panel">
            {data.description && <p className="kb-text">{data.description}</p>}
            <dl className="finding-body">
              <dt>{x.logsource}</dt><dd>{[data.product, data.service, data.category].filter(Boolean).join(" · ") || "—"}</dd>
              <dt>{x.techniques}</dt><dd>{data.techniques.length ? data.techniques.map((tid) => (
                <Link key={tid} className="kb-tag" href={`/${locale}/mitre/${tid}`}><code>{tid}</code></Link>)) : "—"}</dd>
              {data.author && <><dt>{x.author}</dt><dd>{data.author}</dd></>}
              {data.modified && <><dt>{x.modified}</dt><dd>{data.modified}</dd></>}
              {!!data.false_positives.length && <><dt>{x.falsePositives}</dt><dd>{data.false_positives.join("; ")}</dd></>}
            </dl>
          </section>
          <section className="panel inventory-panel" aria-labelledby="rule">
            <h2 id="rule">{x.rule}</h2>
            <pre className="kb-code"><code>{data.body}</code></pre>
            <p className="muted small">{x.ruleLicense}</p>
          </section>
        </>}
      </div>
    </AppShell>
  );
}
