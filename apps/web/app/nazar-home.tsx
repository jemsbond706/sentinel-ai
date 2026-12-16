import Link from "next/link";
import { cookies } from "next/headers";
import { isOk, loadAlerts, loadAssets } from "./api";
import { loadConnect } from "./connect-panel";
import { modeCookie, parseMode } from "./preferences";
import { fill } from "./zone-hero";
import { aiHealth, loadActiveIncidents, loadAgent, loadAiOverview, loadAiStatus, loadScope, loadSiem, loadSystems, loadVulns } from "./directions";
import { formatWhen } from "./secops-ui";
import type { Locale } from "./messages";
import { secopsCopy, type Incident } from "./secops-copy";
import { navLabels } from "./shell/labels";
import { navEntries } from "./shell/nav";
import { Icon } from "./shell/Icon";
import { zoneIds, zones, type ZoneId } from "./zones";
import { zonesCopy } from "./zones-copy";
import { CoveragePanel, type CoverageFeed } from "./coverage-panel";
import { liveCopy } from "./live-copy";
import { loadLive } from "./live-data";
import { DashboardBrief } from "./dashboard-brief";
import type { Brief } from "./dashboard-brief-copy";

type Stat = { label: string; value: number | null; warn?: boolean };

/** Nazar home after sign-in: four zones. Each tile shows its live numbers and what is inside. */
export async function NazarHome({ locale }: { locale: Locale }) {
  const z = zonesCopy[locale];
  const labels = navLabels(locale, "professional");
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const [alerts, assets, systems, incidents, siem, scope, vulns, ai, aiStatus, agent, sources, coverage, brief] = await Promise.all([
    loadAlerts(), loadAssets(), loadSystems(), loadActiveIncidents(), loadSiem(), loadScope(), loadVulns(),
    loadAiOverview(), loadAiStatus(), loadAgent(),
    mode === "expert" ? Promise.resolve(null) : loadConnect(),
    loadLive<CoverageFeed>("/live/coverage"),
    loadLive<Brief>(`/dashboard/brief?locale=${locale}`),
  ]);
  const done = sources?.filter((r) => r.state === "done").length ?? 0;
  const nextSource = sources?.find((r) => r.state === "missing");
  const ok = <T,>(got: { state: string; data?: T }) => (got.state === "ok" ? (got.data as T) : null);
  const openAlerts = isOk(alerts) ? alerts.data.filter((a) => !a.resolved_at).length : null;
  const inc = ok(incidents)?.stats ?? null;
  const attacks = ok(siem) ? Object.values(ok(siem)!.counts.attack).reduce((a, b) => a + b, 0) : null;
  const auths = ok(scope)?.authorizations ?? null;
  const stats: Record<ZoneId, Stat[]> = {
    system: [
      { label: z.stats.alerts, value: openAlerts, warn: Boolean(openAlerts) },
      { label: z.stats.assets, value: isOk(assets) ? assets.data.length : null },
      { label: z.stats.systems, value: ok(systems)?.systems.length ?? null },
    ],
    blue: [
      { label: z.stats.incidents, value: inc?.active ?? null, warn: Boolean(inc?.active) },
      { label: z.stats.untriaged, value: inc?.open ?? null, warn: Boolean(inc?.open) },
      { label: z.stats.attacks, value: attacks, warn: Boolean(attacks) },
    ],
    red: [
      { label: z.stats.authorized, value: auths ? auths.filter((a) => a.status === "active").length : null },
      { label: z.stats.drafts, value: auths ? auths.filter((a) => a.status === "draft").length : null },
      { label: z.stats.findings, value: ok(vulns)?.stats.active ?? null, warn: Boolean(ok(vulns)?.stats.active) },
    ],
    // Real figures only: demo data never reaches the home page.
    ai: [
      { label: z.stats.aiThreats, value: ok(ai)?.real.active ?? null, warn: Boolean(ok(ai)?.real.active) },
      { label: z.stats.aiScore, value: ok(ai)?.risk_score.score ?? null },
      { label: z.stats.proposals, value: ok(agent) ? ok(agent)!.proposals.filter((p) => p.state === "pending").length : null,
        warn: Boolean(ok(agent)?.proposals.some((p) => p.state === "pending")) },
    ],
  };

  return (
    <div className="nazar-home">
      <header className="home-head">
        <h1>{z.homeTitle}</h1>
        <p className="muted">{z.homeTagline}</p>
      </header>
      <DashboardBrief locale={locale} brief={brief} />
      {sources && nextSource && (
        // A new team sees how far setup is and the one next thing to connect; Expert mode skips this.
        <p className="setup-strip">
          <span className="setup-meter" aria-hidden="true"><i style={{ width: `${(done / sources.length) * 100}%` }} /></span>
          <b>{fill(z.setup.label, { done, total: sources.length })}</b>
          <span>{z.setup.next} <Link href={`/${locale}${nextSource.href}`}>{z.connect.items[nextSource.key].name} →</Link></span>
          <Link href={`/${locale}/status#connect-title`} className="muted">{z.setup.list}</Link>
        </p>
      )}
      <ul className="zone-tiles" role="list">
        {zoneIds.map((id) => {
          const zone = zones[id];
          const attention = stats[id].some((s) => s.warn) || (id === "ai" && aiHealth(ok(aiStatus)) !== "ready");
          const inside = zone.groups.flatMap((g) => g.items).filter((nav) => nav !== zone.hub && !navEntries[nav].planned).slice(0, 6);
          return (
            <li key={id}>
              <Link href={`/${locale}${zone.path}`} className={`zone-tile zone-${id}`} aria-describedby={`zone-${id}-tagline`}>
                <span className="zone-tile-head">
                  <span className="zone-tile-icon" aria-hidden="true"><Icon name={zone.icon} size={26} /></span>
                  <span className={`zone-tile-state ${attention ? "warn" : "calm"}`}>{attention ? z.attention : z.calm}</span>
                </span>
                <span className="zone-tile-title">{z.zones[id].title}</span>
                <span className="zone-tile-tagline" id={`zone-${id}-tagline`}>{z.zones[id].tagline}</span>
                <span className="zone-tile-stats">
                  {stats[id].map((s) => (
                    <span key={s.label} className={`zone-stat${s.warn ? " warn" : ""}`}>
                      <b>{s.value ?? z.noData}</b><small>{s.label}</small>
                    </span>
                  ))}
                </span>
                <span className="zone-tile-inside">
                  <small>{z.inside}:</small> {inside.map((nav) => labels[nav]).join(" · ")}
                </span>
                <span className="zone-tile-go">{z.enter} <Icon name="right" size={16} /></span>
              </Link>
            </li>
          );
        })}
      </ul>
      {coverage && <CoveragePanel locale={locale} initial={coverage} t={liveCopy[locale].coverage} />}
      <AttentionFeed locale={locale} alerts={isOk(alerts) ? alerts.data.filter((a) => !a.resolved_at) : []}
        incidents={ok(incidents)?.incidents ?? []} />
    </div>
  );
}

type OpenAlert = { id: string; device_name: string; opened_at: string; asset_id: string; acknowledged_at: string | null };

/** What needs a person now: the most severe open incidents and the devices that stopped answering. */
function AttentionFeed({ locale, alerts, incidents }: { locale: Locale; alerts: OpenAlert[]; incidents: Incident[] }) {
  const z = zonesCopy[locale];
  const sec = secopsCopy[locale];
  const when = formatWhen(locale);
  const shownAlerts = alerts.filter((a) => !a.acknowledged_at).slice(0, 4);
  return (
    <section className="attention" aria-labelledby="attention-title">
      <h2 id="attention-title">{z.feed.title}</h2>
      {!incidents.length && !shownAlerts.length ? <p className="muted">{z.feed.empty}</p> : (
        <div className="attention-cols">
          <div className="attention-col zone-blue">
            <h3>{z.feed.incidents} <Link href={`/${locale}/incidents`}>{z.feed.all} →</Link></h3>
            <ul role="list">{incidents.map((i) => (
              <li key={i.id}><Link href={`/${locale}/incidents/${i.id}`} className="attention-row">
                <span className={`chip sev sev-${i.severity}`}>{sec.severity[i.severity]}</span>
                <span className="attention-text"><b>{i.title}</b><small>{i.ref} · {sec.incidents.status[i.status]} · {when(i.created_at)}</small></span>
              </Link></li>
            ))}</ul>
          </div>
          <div className="attention-col zone-system">
            <h3>{z.feed.alerts} <Link href={`/${locale}/alerts`}>{z.feed.all} →</Link></h3>
            {shownAlerts.length ? <ul role="list">{shownAlerts.map((a) => (
              <li key={a.id}><Link href={`/${locale}/assets?asset=${a.asset_id}`} className="attention-row">
                <span className="chip sev sev-high">{z.feed.down}</span>
                <span className="attention-text"><b>{a.device_name}</b><small>{when(a.opened_at)}</small></span>
              </Link></li>
            ))}</ul> : <p className="muted small">{z.feed.empty}</p>}
          </div>
        </div>
      )}
    </section>
  );
}
