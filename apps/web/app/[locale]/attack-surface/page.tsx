import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { load } from "../../api";
import { AppShell } from "../../app-shell";
import { relative } from "../../live-copy";
import { isLocale } from "../../messages";
import { MonitoringRefresh } from "../../monitoring-refresh";
import { Notice } from "../../notice";
import { ScoreRing } from "../../score-ring";
import { runSimulation, scanSurface, setFinding } from "../../security-actions";
import { sec } from "../../security-copy";
import { Submit } from "../../submit";

type Finding = { id: string; asset_id: string; asset_name: string; address: string; check_key: string; severity: string;
  detail: Record<string, unknown>; status: string; first_seen: string; last_seen: string; mitre: string | null };
type Exposure = { role: "admin" | "viewer"; findings: Finding[]; score: number; live_assets: number;
  last_scan: { status: string; created_at: string; finished_at: string | null; scanned: number; error: string | null } | null };
type Technique = { tactic_id: string; tactic: string; technique: string; name: string; detections: string[];
  validated: boolean; exposure_checks: string[]; exposed: string[] };
type Run = { scenario: string; injected: number; created_at: string; started_by: string | null };

export default async function AttackSurface({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = sec[locale];
  const query = await searchParams;
  const [exposure, coverage, runs] = await Promise.all([
    load<Exposure>("/exposure"), load<Technique[]>("/security/coverage"), load<Run[]>("/simulations"),
  ]);
  if (exposure.status === 401 || exposure.status === null) redirect(`/${locale}/sign-in`);
  const data = exposure.data;
  const admin = data?.role === "admin";
  const running = data?.last_scan && ["queued", "running"].includes(data.last_scan.status);
  const open = data?.findings.filter((finding) => finding.status === "open") ?? [];
  const other = data?.findings.filter((finding) => finding.status !== "open") ?? [];
  const tactics = Array.from(new Set(coverage.data?.map((row) => row.tactic) ?? []));
  const checkName = (key: string) => t.checks[key.split(":")[0]] ?? key;

  return (
    <AppShell locale={locale} area="surface" title={t.surface} intro={t.surfaceIntro}
      actions={<MonitoringRefresh label={locale === "uz" ? "Yangilash" : "Refresh"} pending="…" />}>
      <Notice locale={locale} query={query} />
      {data && <div className="sec-head">
        <div className="panel score-panel"><ScoreRing score={data.score} label={t.exposure} />
          <div><strong>{t.exposure}</strong>
            <p className="muted small">{open.length} · {t.findings.toLowerCase()} · {data.live_assets} {t.liveAssets}</p>
            <p className="muted small">{t.lastScan}: {data.last_scan ? `${relative(locale, data.last_scan.finished_at ?? data.last_scan.created_at)} · ${data.last_scan.scanned}` : "—"}</p>
          </div>
        </div>
        {admin && <form action={scanSurface.bind(null, locale)} className="scan-form">
          <Submit label={running ? t.scanning : t.scan} pending="…" />
        </form>}
      </div>}

      <section className="panel section-gap" id="findings" aria-labelledby="findings-title">
        <h2 id="findings-title">{t.findings}</h2>
        {!open.length ? <p className="empty">{t.noFindings}</p> : <ul className="finding-list" role="list">
          {open.map((finding) => (
            <li key={finding.id}>
              <span className={`sev-pill ${finding.severity}`}>{t.severities[finding.severity]}</span>
              <div>
                <strong>{checkName(finding.check_key)}</strong>
                <span className="muted small"><Link href={`/${locale}/assets?asset=${finding.asset_id}`}>{finding.asset_name}</Link> · <code>{finding.address}</code>
                  {typeof finding.detail.port === "number" && <> · port {finding.detail.port}</>}
                  {typeof finding.detail.days_left === "number" && <> · {finding.detail.days_left} d</>}
                  {finding.mitre && <> · <span className="mitre">{finding.mitre}</span></>}</span>
                <span className="fix">→ {t.fixes[finding.check_key.split(":")[0]]}</span>
              </div>
              {admin && <form action={setFinding.bind(null, locale, finding.id, "accepted")}><button className="button ghost small">{t.accept}</button></form>}
            </li>
          ))}
        </ul>}
        {other.length > 0 && <details className="guide"><summary>{t.findingStatus.accepted} / {t.findingStatus.fixed} · {other.length}</summary>
          <ul className="rows" role="list">
            {other.map((finding) => (
              <li key={finding.id}><span>{checkName(finding.check_key)}</span><span className="muted">{finding.asset_name}</span>
                <span className="tag subtle">{t.findingStatus[finding.status]}</span>
                {admin && finding.status === "accepted" && <form action={setFinding.bind(null, locale, finding.id, "open")}><button className="button ghost small">{t.reopen}</button></form>}
              </li>
            ))}
          </ul>
        </details>}
      </section>

      <section className="panel section-gap" id="simulations" aria-labelledby="sim-title">
        <h2 id="sim-title">{t.simulations}</h2>
        <p className="muted">{t.simulationsHelp}</p>
        {typeof query.sim === "string" && query.result === "saved" && <p className={`notice ${query.detected === "1" ? "good" : "error"}`} role="status">
          {t.scenarios[query.sim]}: {query.detected === "1" ? t.detected : t.missed}
          {typeof query.inc === "string" && <> · <Link href={`/${locale}/soc?incident=${query.inc}#incident`}>{t.soc} →</Link></>}
        </p>}
        <ul className="scenario-grid" role="list">
          {Object.entries(t.scenarios).map(([key, label]) => (
            <li key={key} className="scenario">
              <span>{label}</span>
              {admin && <form action={runSimulation.bind(null, locale, key)}><Submit label={t.run} pending="…" /></form>}
            </li>
          ))}
        </ul>
        {runs.data && runs.data.length > 0 && <p className="muted small">{runs.data.slice(0, 5).map((run) => `${t.scenarios[run.scenario]} · ${relative(locale, run.created_at)}`).join(" | ")}</p>}
      </section>

      <section className="panel section-gap" aria-labelledby="coverage-title">
        <h2 id="coverage-title">{t.coverage}</h2>
        <div className="attack-matrix">
          {tactics.map((tactic) => (
            <div key={tactic} className="tactic">
              <h3>{tactic}</h3>
              {coverage.data?.filter((row) => row.tactic === tactic).map((row) => {
                const state = row.exposed.length ? "exposed" : row.detections.length ? (row.validated ? "validated" : "covered") : row.exposure_checks.length ? "checked" : "gap";
                return (
                  <a key={row.technique} className={`technique ${state}`} href={`https://attack.mitre.org/techniques/${row.technique}/`} target="_blank" rel="noreferrer">
                    <strong>{row.technique}</strong><span>{row.name}</span>
                    <small>{[
                      row.detections.length ? `${t.detection}: ${row.detections.map((key) => t.ruleNames[key] ?? key).join(", ")}` : "",
                      row.validated ? `${t.validated} ✓` : "",
                      row.exposed.length ? `${t.exposure}: ${row.exposed.map(checkName).join(", ")}` : "",
                    ].filter(Boolean).join(" · ")}</small>
                  </a>
                );
              })}
            </div>
          ))}
        </div>
        <ul className="legend" role="list">
          <li><span className="swatch-box validated" />{t.validated}</li>
          <li><span className="swatch-box covered" />{t.detection}</li>
          <li><span className="swatch-box checked" />{t.exposure}</li>
          <li><span className="swatch-box exposed" />{t.findings}</li>
        </ul>
      </section>
    </AppShell>
  );
}
