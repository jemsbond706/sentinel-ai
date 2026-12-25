import { formatWhen } from "./secops-ui";
import { Submit } from "./submit";
import { refreshBrief } from "./dashboard-brief-actions";
import { briefCopy, type Brief } from "./dashboard-brief-copy";
import type { Locale } from "./messages";

/**
 * The AI situation brief at the top of the home dashboard: the whole security posture in a few
 * plain sentences, with the single next step. The deterministic brief renders instantly from real
 * figures; "Rewrite with AI" asks the local model to phrase it in natural language.
 */
export function DashboardBrief({ locale, brief }: { locale: Locale; brief: Brief | null }) {
  if (!brief) return null;
  const t = briefCopy[locale];
  const when = brief.generated_at ? formatWhen(locale)(brief.generated_at) : null;
  const refresh = refreshBrief.bind(null, locale);

  return (
    <section className={`brief brief-${brief.posture}`} aria-labelledby="brief-title">
      <div className="brief-head">
        <div>
          <span className="brief-posture">{t.postures[brief.posture]}</span>
          <h2 id="brief-title" className="brief-headline">{brief.headline}</h2>
        </div>
        <form action={refresh} className="brief-refresh" title={t.aiHint}>
          <Submit className="button ghost" label={t.refresh} pending={t.refreshing} />
        </form>
      </div>
      <p className="brief-sub muted">{t.subtitle}</p>
      <ul className="brief-points">
        {brief.highlights.map((h, i) => (
          <li key={i}>{h}</li>
        ))}
      </ul>
      {brief.action && (
        <p className="brief-action"><b>{t.action}:</b> {brief.action}</p>
      )}
      <p className="brief-meta">
        <span className={`chip ${brief.ai_used ? "live" : "synthetic"}`}>
          {brief.ai_used ? `${t.aiBadge}${brief.model ? ` · ${brief.model}` : ""}` : t.computedBadge}
        </span>
        {when && <span className="muted">{t.when}: {when}</span>}
        {brief.stale && <span className="brief-stale">{t.staleNote}</span>}
      </p>
    </section>
  );
}
