import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../../messages";
import { PrintButton } from "../../../print-button";
import { redteamAiCopy } from "../../../redteam-ai-copy";
import { formatWhen } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { AppShell } from "../../../shell/AppShell";

type Tech = { id: string; name: string };
type Phase = { step: number; phase: string; osi: string; techniques: Tech[]; steps: string[]; evidence: string[]; artifact: string | null };
type Plan = {
  id: string; seq: number; created_at: string; created_by: string | null; target_name: string; target_kind: string;
  within_scope: boolean; model: string | null; ai_used: boolean; ai_summary: string; phases: number;
  plan: { phases: Phase[]; artifacts: { eicar: string } };
};
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default async function RedteamAiPlan({ params }: { params: Promise<{ locale: string; id: string }> }) {
  const { locale, id } = await params;
  if (!isLocale(locale) || !UUID.test(id)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = redteamAiCopy[locale];
  const response = await inventoryRequest(`/redteam-ai/${id}`);
  if (response?.status === 404) notFound();
  const p: Plan | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  if (!p) return <AppShell locale={locale}><p className="error" role="alert">{t.error}</p></AppShell>;
  const usesEicar = p.plan.phases.some((ph) => ph.artifact === "eicar");
  const usesMarker = p.plan.phases.some((ph) => ph.artifact === "marker");

  return (
    <AppShell locale={locale}>
      <div className="inventory redteam-ai-report">
        <p className="no-print"><Link href={`/${locale}/redteam-ai`}>← {t.back}</Link></p>
        <header className="page-head">
          <div><p className="eyebrow">{t.report} · {t.kindName[p.target_kind as keyof typeof t.kindName] ?? p.target_kind}</p>
            <h1>{p.target_name}</h1>
            <p className="muted small">RT-{String(p.seq).padStart(4, "0")} · {when(p.created_at)} · {p.created_by ?? "—"}</p></div>
          <PrintButton label={t.print} />
        </header>

        <p className={`ra-scope ${p.within_scope ? "ok" : "warn"}`} role="status">
          <b>{p.within_scope ? t.withinScope : t.outOfScope}.</b>{!p.within_scope && <> {t.outOfScopeNote}</>}
        </p>

        <div className="ra-ai">
          <p className="small"><b>{p.ai_used ? t.aiUsed : t.aiNot}</b>{p.ai_used && p.model && <span className="muted"> · {t.model}: {p.model}</span>}</p>
          <p className="ra-summary">{p.ai_summary}</p>
        </div>

        <p className="muted small">{t.safety}</p>

        <ol className="ra-phases">
          {p.plan.phases.map((ph) => (
            <li key={ph.step} className="ra-phase panel inventory-panel">
              <div className="ra-phase-head">
                <span className="ra-phase-n" aria-hidden="true">{ph.step}</span>
                <h2>{ph.phase}</h2>
                <span className="chip muted">{t.osi} {ph.osi}</span>
                {ph.artifact === "eicar" && <span className="chip tone-ok">{t.artifactEicar}</span>}
                {ph.artifact === "marker" && <span className="chip tone-ok">{t.artifactMarker}</span>}
              </div>
              {ph.techniques.length > 0 && (
                <p className="ra-tech small"><b>{t.techniques}:</b> {ph.techniques.map((tech) => (
                  <a key={tech.id} className="ra-tech-id" href={`https://attack.mitre.org/techniques/${tech.id.replace(".", "/")}/`} target="_blank" rel="noreferrer">{tech.id}{tech.name && tech.name !== tech.id ? ` ${tech.name}` : ""}</a>
                ))}</p>
              )}
              <div className="ra-cols">
                <div><h3>{t.steps}</h3><ol className="ra-steps">{ph.steps.map((s, i) => <li key={i}>{s}</li>)}</ol></div>
                <div><h3>{t.evidence}</h3><ul className="ra-evidence">{ph.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul></div>
              </div>
            </li>
          ))}
        </ol>

        {(usesEicar || usesMarker) && (
          <section className="panel inventory-panel ra-artifacts" aria-labelledby="ra-art">
            <h2 id="ra-art">{t.artifact}</h2>
            {usesEicar && <div className="ra-artifact">
              <h3>{t.eicarTitle}</h3><p className="small muted">{t.eicarWhat}</p>
              <pre className="ra-eicar" aria-label={t.copyHint}>{p.plan.artifacts.eicar}</pre>
            </div>}
            {usesMarker && <div className="ra-artifact"><h3>{t.markerTitle}</h3><p className="small muted">{t.markerWhat}</p></div>}
          </section>
        )}
      </div>
    </AppShell>
  );
}
