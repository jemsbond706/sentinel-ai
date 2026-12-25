import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { secopsCopy, type Playbook } from "../../secops-copy";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { InfoNote } from "../../info-note";

export default async function Playbooks({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = secopsCopy[locale];
  const p = t.playbooks;
  const response = await inventoryRequest("/playbooks");
  const library: Playbook[] | null = response?.ok ? await response.json() : null;

  return (
    <AppShell locale={locale}>
      <div className="inventory secops">
        <header className="page-head">
          <div><h1>{p.title}</h1><p className="muted">{p.intro}</p></div>
        </header>
        {!library && <p className="error" role="alert">{t.results.error}</p>}
        <InfoNote locale={locale}>{p.howTo} <Link href={`/${locale}/incidents`}>{t.incidents.title} →</Link></InfoNote>
        <div className="playbook-grid">
          {library?.map((book) => (
            <details key={book.key} className="playbook-card" id={book.key}>
              <summary>
                <h2>{book.title[locale]}</h2>
                <span className="muted">{book.steps.length} {p.steps} · {p.used.replace("{runs}", String(book.runs ?? 0)).replace("{finished}", String(book.finished ?? 0))}</span>
                <span className="tech-list">{book.techniques.map((tech) => <code key={tech}>{tech}</code>)}</span>
              </summary>
              <ol className="checklist readonly">
                {book.steps.map((step, index) => (
                  <li key={index}><span className={`phase phase-${step.phase}`}>{p.phase[step.phase]}</span><span>{step[locale]}</span></li>
                ))}
              </ol>
              <p className="muted"><small>{p.techniques}: {book.techniques.map((tech, i) => <span key={tech}>{i ? ", " : ""}<Link href={`/${locale}/mitre#${tech}`}>{tech}</Link></span>)}</small></p>
            </details>
          ))}
        </div>
      </div>
    </AppShell>
  );
}
