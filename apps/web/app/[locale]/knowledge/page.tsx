import { notFound, redirect } from "next/navigation";
import { deleteDocument, uploadDocument } from "../../knowledge-actions";
import { KnowledgeAsk } from "../../knowledge-ask";
import { categories, knowledgeCopy, type Category } from "../../knowledge-copy";
import { isLocale } from "../../messages";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";

type Doc = {
  id: string; title: string; filename: string; category: Category; size_bytes: number; page_count: number | null;
  chunk_count: number; flagged_chunks: number; status: "processing" | "indexed" | "keyword_only"; error: string | null;
  uploaded_at: string;
};
type Status = { provider: "ollama" | "mock" | "disabled"; reachable: boolean; role: "admin" | "viewer" };
type AuditRow = { id: number; actor: string | null; action: keyof (typeof knowledgeCopy)["en"]["audit"]["actions"]; detail: string; occurred_at: string };

const results = ["uploaded", "deleted", "reindex", "duplicate", "too_large", "unsupported", "unparseable", "error"] as const;

export default async function Knowledge({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = knowledgeCopy[locale];
  const query = await searchParams;
  const category = typeof query.category === "string" && (categories as readonly string[]).includes(query.category) ? query.category : "";
  const q = typeof query.q === "string" ? query.q.slice(0, 120) : "";
  const result = results.find((r) => r === query.result);
  const filter = new URLSearchParams({ limit: "100", ...(category && { category }), ...(q && { q }) });

  const [docsResponse, statusResponse] = await Promise.all([
    inventoryRequest(`/knowledge/documents?${filter}`), inventoryRequest("/ai/status"),
  ]);
  const docs: Doc[] | null = docsResponse?.ok ? await docsResponse.json() : null;
  const status: Status | null = statusResponse?.ok ? await statusResponse.json() : null;
  const admin = status?.role === "admin";
  const auditResponse = admin ? await inventoryRequest("/ai/audit") : null;
  const audit: AuditRow[] | null = auditResponse?.ok ? (await auditResponse.json()).slice(0, 12) : null;
  const providerLabel = !status ? null : status.provider === "disabled" ? t.provider.disabled
    : !status.reachable ? t.provider.offline : t.provider[status.provider];
  const format = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "short", timeZone: "UTC" });
  const kb = (bytes: number) => `${Math.max(1, Math.round(bytes / 1024))} KB`;

  return (
    <AppShell locale={locale}>
      <div className="inventory">
        <header className="page-head">
          <div>
            <h1>{t.title}</h1>
            <p className="muted">{t.intro}</p>
          </div>
          {providerLabel && <span className={`chip ${status?.provider === "ollama" && status.reachable ? "live" : status?.provider === "mock" ? "synthetic" : "unavailable"}`}>{providerLabel}</span>}
        </header>
        <p className="muted">{t.noRetrain} {t.untrusted}</p>
        {result && <p className={result === "uploaded" || result === "deleted" || result === "reindex" ? "panel" : "error"}
          role={result === "error" ? "alert" : "status"}>{t.results[result]}</p>}
        {(!docs || !status) && <p className="error" role="alert">{t.results.error}</p>}

        <KnowledgeAsk locale={locale} />

        <section className="panel inventory-panel" aria-labelledby="upload-title">
          <h2 id="upload-title">{t.upload.title}</h2>
          {admin ? <form className="inventory-form" action={uploadDocument.bind(null, locale)}>
            <label>{t.upload.file}<input type="file" name="file" required accept=".pdf,.txt,application/pdf,text/plain" /></label>
            <label>{t.category}
              <select name="category" required defaultValue="cyber_defense">
                {categories.map((c) => <option key={c} value={c}>{t.categories[c]}</option>)}
              </select>
            </label>
            <label>{t.upload.docTitle}<input name="title" maxLength={200} /></label>
            <Submit label={t.upload.submit} pending={t.upload.pending} />
          </form> : <p className="muted">{t.upload.viewer}</p>}
        </section>

        <section className="panel inventory-panel" aria-labelledby="docs-title">
          <h2 id="docs-title">{t.docs.title}</h2>
          <form className="inventory-form" method="get">
            <label>{t.docs.search}<input name="q" defaultValue={q} maxLength={120} /></label>
            <label>{t.category}
              <select name="category" defaultValue={category}>
                <option value="">{t.all}</option>
                {categories.map((c) => <option key={c} value={c}>{t.categories[c]}</option>)}
              </select>
            </label>
            <button className="button">{t.docs.filter}</button>
          </form>
          {docs && !docs.length && <p>{t.docs.empty}</p>}
          {docs && !!docs.length && <div className="table-wrap"><table className="data">
            <thead><tr>
              <th>{t.docs.name}</th><th>{t.category}</th><th>{t.docs.status}</th><th>{t.docs.chunks}</th>
              <th>{t.docs.flagged}</th><th>{t.docs.pages}</th><th>{t.docs.size}</th><th>{t.docs.uploaded}</th>
              {admin && <th><span className="sr-only">{t.docs.delete}</span></th>}
            </tr></thead>
            <tbody>{docs.map((doc) => <tr key={doc.id}>
              <td><strong>{doc.title}</strong><br /><small className="muted">{doc.filename}</small></td>
              <td>{t.categories[doc.category]}</td>
              <td><span className={`pill ${doc.status === "indexed" ? "res" : doc.status === "processing" ? "ack" : ""}`}>{t.docs.states[doc.status]}</span></td>
              <td>{doc.chunk_count}</td>
              <td>{doc.flagged_chunks ? <span className="pill open">{doc.flagged_chunks}</span> : 0}</td>
              <td>{doc.page_count ?? "—"}</td>
              <td>{kb(doc.size_bytes)}</td>
              <td><time dateTime={doc.uploaded_at}>{format.format(new Date(doc.uploaded_at))}</time></td>
              {admin && <td><details><summary>{t.docs.delete}</summary>
                <form action={deleteDocument.bind(null, locale, doc.id)}><Submit label={t.docs.confirm} pending="…" /></form>
              </details></td>}
            </tr>)}</tbody>
          </table></div>}
        </section>

        {admin && <section className="panel inventory-panel" aria-labelledby="audit-title">
          <h2 id="audit-title">{t.audit.title}</h2>
          {!audit?.length ? <p>{t.audit.empty}</p> : <ul className="device-list" role="list">
            {audit.map((row) => <li key={row.id}>
              <span><b>{t.audit.actions[row.action]}</b> · {row.actor ?? "—"}</span>
              <small className="muted">{row.detail}</small>
              <time dateTime={row.occurred_at}>{format.format(new Date(row.occurred_at))} UTC</time>
            </li>)}
          </ul>}
        </section>}
      </div>
    </AppShell>
  );
}
