import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { Hub } from "../../../boards/hub";
import { Direction, aiHealth, aiQuestions, loadAgent, loadAiStatus, loadAiUsage, loadKnowledgeDocs } from "../../../directions";
import { KnowledgeAsk } from "../../../knowledge-ask";
import { isLocale } from "../../../messages";
import { modeCookie, parseMode } from "../../../preferences";
import { currentSession } from "../../../session";
import { ZoneHero, fill, type Step } from "../../../zone-hero";
import { zonesCopy } from "../../../zones-copy";

/** AI zone: is the assistant working, what it knows, how much it is used and what it proposes; then ask it. */
export default async function Ai({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ view?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  if ((await searchParams).view !== "details") {
    const hub = await Hub({ locale, id: "ai" });
    if (hub) return hub;
  }
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const h = zonesCopy[locale].hero.ai;
  const [status, usage, docs, agent] = await Promise.all([loadAiStatus(), loadAiUsage(), loadKnowledgeDocs(), loadAgent()]);
  const ai = aiHealth(status.state === "ok" ? status.data : null);
  const documents = docs.state === "ok" ? docs.data : null;
  const chunks = documents?.reduce((sum, d) => sum + d.chunk_count, 0) ?? 0;
  const questions = aiQuestions(usage.state === "ok" ? usage.data : null);
  const pending = agent.state === "ok" ? agent.data.proposals.filter((p) => p.state === "pending").length : null;
  const model = status.state === "ok" ? status.data.selected.chat : null;

  const steps: Step[] = [];
  if (ai !== "ready") steps.push({ text: h.stepDown, href: "/ai-models" });
  if (documents?.length === 0) steps.push({ text: h.stepDocs, href: "/knowledge" });
  if (pending) steps.push({ text: fill(h.stepProposals, { n: pending }), href: "/agents" });
  if (ai === "ready") steps.push({ text: h.stepAsk, href: "/ai#ask" });

  const visuals = [
    { title: h.docs, hint: h.docsHint, node: <><p className={`hero-number${documents?.length === 0 ? " warn" : ""}`}>{documents?.length ?? "—"}</p>
      <p className="muted small">{fill(h.docsUnit, { chunks })}</p></> },
    { title: h.usage, hint: h.usageHint, node: <><p className="hero-number">{usage.state === "ok" ? questions.requests : "—"}</p>
      {questions.seconds !== null && <p className="muted small">{fill(h.usageUnit, { sec: questions.seconds.toFixed(questions.seconds < 10 ? 1 : 0) })}</p>}</> },
    { title: h.proposals, hint: h.proposalsHint, node: <p className={`hero-number${pending ? " warn" : ""}`}>{pending ?? "—"}</p> },
  ];
  return (
    <>
      <Direction locale={locale} id="ai" after={<div id="ask"><KnowledgeAsk locale={locale} /></div>}>
        <ZoneHero locale={locale} mode={mode} steps={steps} visuals={visuals}
          tone={ai === "ready" ? (pending ? "warn" : "calm") : "critical"}
          verdict={`${h[ai]}${ai === "ready" && model ? ` · ${model}` : ""}`} />
      </Direction>
    </>
  );
}
