import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { moduleBySegment, modulesCopy, related } from "../../modules-copy";
import { currentSession } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Icon } from "../../shell/Icon";
import { navLabels } from "../../shell/labels";
import { navEntries } from "../../shell/nav";

/** Roadmap page for a module that is not implemented yet. Static routes for real modules take precedence over this one. */
export default async function ModuleRoadmap({ params }: { params: Promise<{ locale: string; module: string }> }) {
  const { locale, module: segment } = await params;
  if (!isLocale(locale)) notFound();
  const id = moduleBySegment(segment);
  if (!id) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = modulesCopy[locale];
  const entry = t.modules[id];
  const labels = navLabels(locale, "professional");

  return (
    <AppShell locale={locale}>
      <div className="inventory roadmap">
        <header className="page-head">
          <div>
            <h1><Icon name={navEntries[id].icon} size={22} /> {labels[id]}</h1>
            <p className="muted">{entry.summary}</p>
          </div>
          <span className="chip planned">{t.stage}</span>
        </header>
        <p className="banner roadmap-banner" role="note"><strong>{t.status}</strong>{t.honest}</p>
        <div className="roadmap-grid">
          {(["will", "needs", "guard"] as const).map((key) => (
            <section key={key} className={`panel roadmap-card ${key}`} aria-labelledby={`${key}-title`}>
              <h2 id={`${key}-title`}>{t[key]}</h2>
              <ul>{entry[key].map((line) => <li key={line}>{line}</li>)}</ul>
            </section>
          ))}
        </div>
        <section className="panel roadmap-card" aria-labelledby="related-title">
          <h2 id="related-title">{t.related}</h2>
          <ul className="roadmap-links">
            {related[id].map((key) => (
              <li key={key}><Link className="button" href={`/${locale}${navEntries[key].path}`}>
                <Icon name={navEntries[key].icon} size={16} /> {labels[key]}
              </Link></li>
            ))}
          </ul>
        </section>
      </div>
    </AppShell>
  );
}
