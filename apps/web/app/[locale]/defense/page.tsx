import { notFound, redirect } from "next/navigation";
import { CONTROLS, defenseCopy, type Status } from "../../defense-copy";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Gauge } from "../../viz/Charts";

type Control = { key: string; status: Status; evidence: string[]; recommend: boolean };
type ClassRow = { device_class: string; total: number; up: number; down: number; unknown: number };
type Defensive = { name: string; address: string; device_class: string; state: string; observed_at: string | null };
type Coverage = {
  controls: Control[]; score: number; counts: Record<Status, number>;
  devices: { classes: ClassRow[]; defensive: Defensive[] }; window_days: number;
};
type Step = { phase: string; count: number; first_at: string; last_at: string; example: string | null };
type Chain = {
  attacker: string; country: string | null; events: number; worst: string; first_at: string; last_at: string;
  targets: string[]; depth: number; reached: number; steps: Step[];
};
type Chains = { chains: Chain[]; funnel: { phase: string; name: string; count: number }[]; window_days: number; attackers: number };

const STATUS_TONE: Record<Status, string> = { healthy: "ok", partial: "high", missing: "critical", unknown: "muted" };
const BAND = (s: number) => (s >= 75 ? "healthy" : s >= 45 ? "attention" : "critical");
const SEV_TONE: Record<string, string> = { critical: "critical", high: "high", medium: "mid", low: "low", information: "muted" };

export default async function Defense({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = defenseCopy[locale];
  const [covRes, chRes] = await Promise.all([
    inventoryRequest("/defense/coverage"),
    inventoryRequest("/defense/chains"),
  ]);
  const cov: Coverage | null = covRes?.ok ? await covRes.json() : null;
  const ch: Chains | null = chRes?.ok ? await chRes.json() : null;
  const when = formatWhen(locale);
  const order = (c: Control) => CONTROLS.indexOf(c.key as (typeof CONTROLS)[number]);
  const controls = cov ? [...cov.controls].sort((a, b) => order(a) - order(b)) : [];
  const funnelMax = ch ? Math.max(1, ...ch.funnel.map((f) => f.count)) : 1;

  return (
    <AppShell locale={locale}>
      <div className="inventory defense-page">
        <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
        <p className="muted small">{t.safety}</p>

        {!cov ? <p className="error" role="alert">{t.error}</p> : <>
          <section className={`zone-hero hero-${cov.score >= 75 ? "calm" : cov.score >= 45 ? "warn" : "critical"}`} aria-label={t.coverage}>
            <div className="hero-body">
              <figure className="hero-visual"><figcaption>{t.score}</figcaption>
                <Gauge value={cov.score} band={BAND(cov.score)} label={t.score} display={`${cov.score}/100`} /></figure>
              <div className="hero-steps">
                <dl className="df-counts">
                  {(["healthy", "partial", "missing", "unknown"] as Status[]).map((s) => cov.counts[s] > 0 && (
                    <div key={s}><dt><span className={`dot tone-${STATUS_TONE[s]}`} aria-hidden="true" /> {t.statusName[s]}</dt><dd>{cov.counts[s]}</dd></div>
                  ))}
                </dl>
                <p className="muted small">{t.window(cov.window_days)}</p>
              </div>
            </div>
          </section>

          <section className="panel inventory-panel" aria-labelledby="df-cov">
            <h2 id="df-cov">{t.coverage}</h2>
            <ul className="df-grid">
              {controls.map((c) => (
                <li key={c.key} className={`df-card status-${c.status}`}>
                  <div className="df-card-head">
                    <b>{t.controlName[c.key] ?? c.key}</b>
                    <span className={`chip tone-${STATUS_TONE[c.status]}`}>{t.statusName[c.status]}</span>
                  </div>
                  <p className="small muted">{t.controlWhat[c.key]}</p>
                  <ul className="df-evidence">{c.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>
                  {c.recommend && <p className="df-act">{t.recommend}</p>}
                </li>
              ))}
            </ul>
          </section>

          <section className="panel inventory-panel" aria-labelledby="df-dev">
            <h2 id="df-dev">{t.devices}</h2>
            {!cov.devices.classes.length ? <p className="muted">{t.noDevices}</p> : <>
              <h3 className="df-sub">{t.deviceClasses}</h3>
              <ul className="df-classes">
                {cov.devices.classes.map((c) => (
                  <li key={c.device_class} className="df-class">
                    <span className="df-class-name">{t.className[c.device_class] ?? c.device_class}</span>
                    <span className="df-class-bar" aria-hidden="true">
                      <span className="seg up" style={{ flexGrow: c.up || 0.001 }} />
                      <span className="seg down" style={{ flexGrow: c.down || 0.001 }} />
                      <span className="seg unk" style={{ flexGrow: c.unknown || 0.001 }} />
                    </span>
                    <span className="df-class-counts small">
                      <span className="tone-ok">{c.up} {t.up}</span>{c.down > 0 && <span className="tone-critical"> · {c.down} {t.down}</span>}
                      {c.unknown > 0 && <span className="muted"> · {c.unknown} {t.unknown}</span>}
                    </span>
                  </li>
                ))}
              </ul>
              {cov.devices.defensive.length > 0 && <>
                <h3 className="df-sub">{t.defensiveDevices}</h3>
                <ul className="df-sensors">
                  {cov.devices.defensive.map((d, i) => (
                    <li key={i} className={`df-sensor state-${d.state}`}>
                      <span className={`dot tone-${d.state === "up" ? "ok" : d.state === "down" ? "critical" : "muted"}`} aria-hidden="true" />
                      <b>{d.name}</b> <code className="muted small">{d.address}</code>
                      <span className="muted small">{t.className[d.device_class] ?? d.device_class} · {t.state[d.state]}{d.observed_at && ` · ${when(d.observed_at)}`}</span>
                    </li>
                  ))}
                </ul>
              </>}
            </>}
          </section>
        </>}

        {!ch ? null : (
          <section className="panel inventory-panel" aria-labelledby="df-chains">
            <h2 id="df-chains">{t.chains} <span className="count">{ch.attackers}</span></h2>
            <p className="muted small">{t.chainsIntro}</p>
            {ch.funnel.some((f) => f.count > 0) && (
              <div className="df-funnel" aria-label={t.funnel}>
                <h3 className="df-sub">{t.funnel}</h3>
                {ch.funnel.map((f) => (
                  <div key={f.phase} className="df-funnel-row">
                    <span className="df-funnel-label small">{t.phaseName[f.phase]}</span>
                    <span className="df-funnel-track"><span className="df-funnel-fill" style={{ width: `${Math.round((f.count / funnelMax) * 100)}%` }} /></span>
                    <span className="df-funnel-n small">{f.count}</span>
                  </div>
                ))}
              </div>
            )}
            {!ch.chains.length ? <p className="muted">{t.noChains}</p> : (
              <ol className="df-chains">
                {ch.chains.map((c, i) => (
                  <li key={i} className={`df-chain sev-${SEV_TONE[c.worst] ?? "low"}`}>
                    <div className="df-chain-head">
                      <code className="df-atk">{c.attacker}</code>
                      {c.country && <span className="chip muted">{c.country}</span>}
                      <span className={`chip tone-${c.worst === "critical" || c.worst === "high" ? "critical" : "high"}`}>{t.reached}: {t.phaseName[c.steps[c.steps.length - 1]?.phase]}</span>
                      <span className="muted small">{c.events} {t.events} · {when(c.first_at)} → {when(c.last_at)}</span>
                    </div>
                    <ol className="df-steps">
                      {c.steps.map((s, j) => (
                        <li key={j} className="df-step">
                          <span className="df-step-dot" aria-hidden="true" />
                          <span className="df-step-body">
                            <b>{t.phaseName[s.phase]}</b> <span className="muted small">×{s.count}</span>
                            {s.example && <span className="df-step-ex small muted"> — {s.example}</span>}
                          </span>
                        </li>
                      ))}
                    </ol>
                    {c.targets.length > 0 && <p className="small muted">{t.targets}: {c.targets.map((x) => <code key={x} className="df-target">{x}</code>)}</p>}
                  </li>
                ))}
              </ol>
            )}
          </section>
        )}
      </div>
    </AppShell>
  );
}
