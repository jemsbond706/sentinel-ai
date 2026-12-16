import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { controlAuditCopy, isResult, severities, type Severity, type Verdict } from "../../../control-audit-copy";
import { isLocale } from "../../../messages";
import { PrintButton } from "../../../print-button";
import { formatWhen } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { AppShell } from "../../../shell/AppShell";
import { Gauge } from "../../../viz/Charts";

type Finding = { code: string; severity: Severity; osi: string | null; rule_index: number | null; rule: string; evidence: string };
type ParsedRule = { index: number; action: string; direction: string; proto: string; src: string; dst: string; ports: string; service: string; log: boolean | null; disabled: boolean };
type Report = { name: string; format: string; rule_count: number; counts: Record<Severity, number>; findings: Finding[]; rules: ParsedRule[]; allow_rules: number; deny_rules: number };
type Audit = { id: string; seq: number; created_at: string; name: string; control_kind: string; verdict: Verdict; score: number; created_by: string | null; asset_name: string | null; report: Report };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BAND = { solid: "healthy", weak: "attention", critical: "critical" } as const;

export default async function ControlAuditReport({ params, searchParams }: {
  params: Promise<{ locale: string; id: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale, id } = await params;
  if (!isLocale(locale) || !UUID.test(id)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = controlAuditCopy[locale];
  const result = (await searchParams).result;
  const response = await inventoryRequest(`/control-audit/${id}`);
  if (response?.status === 404) notFound();
  const a: Audit | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  if (!a) return <AppShell locale={locale}><p className="error" role="alert">{t.error}</p></AppShell>;
  const r = a.report;
  return (
    <AppShell locale={locale}>
      <div className="inventory control-audit-report">
        <p className="no-print"><Link href={`/${locale}/control-audit`}>← {t.back}</Link></p>
        {isResult(result) && <p className="error" role="status">{t.results[result]}</p>}
        <header className="page-head">
          <div><p className="eyebrow">{t.report} · {t.kindName[a.control_kind]} · {t.formatName[r.format] ?? r.format}{a.asset_name && ` · ${a.asset_name}`}</p>
            <h1>{a.name}</h1><p className="muted small">CA-{String(a.seq).padStart(4, "0")} · {when(a.created_at)} · {a.created_by ?? "—"}</p></div>
          <PrintButton label={t.print} />
        </header>

        <section className={`zone-hero hero-${a.verdict === "critical" ? "critical" : a.verdict === "weak" ? "warn" : "calm"}`} aria-label={t.verdict[a.verdict]}>
          <p className="hero-verdict" role="status"><span className="hero-dot" aria-hidden="true" />{t.verdict[a.verdict]}</p>
          <div className="hero-body">
            <figure className="hero-visual"><figcaption>{t.score}</figcaption>
              <Gauge value={a.score} band={BAND[a.verdict]} label={t.score} display={`${a.score}/100`} /></figure>
            <div className="hero-steps">
              <p>{t.verdictLong[a.verdict]}</p>
              <dl className="ca-summary">
                <div><dt>{t.rulesParsed}</dt><dd>{r.rule_count}</dd></div>
                <div><dt>{t.allow}</dt><dd>{r.allow_rules}</dd></div>
                <div><dt>{t.deny}</dt><dd>{r.deny_rules}</dd></div>
                {severities.map((s) => r.counts[s] > 0 && <div key={s}><dt>{t.severityName[s]}</dt><dd className={`sev-text-${s}`}>{r.counts[s]}</dd></div>)}
              </dl>
            </div>
          </div>
        </section>

        <section className="panel inventory-panel" aria-labelledby="ca-findings">
          <h2 id="ca-findings">{t.findings} <span className="count">{r.findings.length}</span></h2>
          {!r.findings.length ? <p className="muted">{t.noFindings}</p> : (
            <ol className="mw-indicators ca-findings">{r.findings.map((f, i) => (
              <li key={i} className={f.severity === "critical" || f.severity === "high" ? "is-high" : f.severity === "medium" ? "is-mid" : "is-low"}>
                <div className="mw-ind-head">
                  <span className={`chip sev-chip sev-${f.severity}`}>{t.severityName[f.severity]}</span>
                  <b>{t.findingText[f.code]?.title ?? f.code}</b>
                  {f.osi && <span className="chip muted">{t.layer} {f.osi}</span>}
                </div>
                {f.evidence && <p className="small muted">{t.evidence}: {f.evidence}</p>}
                {f.rule && <pre className="ca-rule">{f.rule_index ? `#${f.rule_index}  ` : ""}{f.rule}</pre>}
                <p className="as-fix"><b>{t.howToFix}:</b> {t.findingText[f.code]?.fix ?? ""}</p>
              </li>
            ))}</ol>
          )}
        </section>

        {r.rules.length > 0 && (
          <details className="panel inventory-panel">
            <summary><h2>{t.parsedRules}</h2></summary>
            <div className="table-wrap"><table className="sec-table ca-rules">
              <thead><tr><th scope="col">{t.ruleCols.n}</th><th scope="col">{t.ruleCols.action}</th><th scope="col">{t.ruleCols.dir}</th><th scope="col">{t.ruleCols.proto}</th><th scope="col">{t.ruleCols.src}</th><th scope="col">{t.ruleCols.dst}</th><th scope="col">{t.ruleCols.ports}</th><th scope="col">{t.ruleCols.log}</th></tr></thead>
              <tbody>{r.rules.map((rule) => (
                <tr key={rule.index} className={rule.disabled ? "is-disabled" : ""}>
                  <td>{rule.index}</td>
                  <td><span className={`chip tone-${rule.action === "allow" ? "high" : "ok"}`}>{t.actionName[rule.action] ?? rule.action}</span></td>
                  <td className="small">{rule.direction}</td><td className="small">{rule.proto}</td>
                  <td className="small"><code>{rule.src}</code></td><td className="small"><code>{rule.dst}</code></td>
                  <td className="small"><code>{rule.ports}</code>{rule.service && <> <span className="muted">{rule.service}</span></>}</td>
                  <td className="small">{rule.log === true ? "✓" : rule.log === false ? "✗" : "—"}</td>
                </tr>
              ))}</tbody>
            </table></div>
          </details>
        )}
      </div>
    </AppShell>
  );
}
