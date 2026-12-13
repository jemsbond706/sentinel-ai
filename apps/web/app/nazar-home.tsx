import Link from "next/link";
import { isOk, loadAlerts, loadAssets } from "./api";
import { loadIncidents, loadScope, loadSiem, loadSystems, loadVulns } from "./directions";
import type { Locale } from "./messages";
import { navLabels } from "./shell/labels";
import { navEntries } from "./shell/nav";
import { Icon } from "./shell/Icon";
import { zoneIds, zones, type ZoneId } from "./zones";
import { zonesCopy } from "./zones-copy";

type Stat = { label: string; value: number | null; warn?: boolean };

/** Nazar home after sign-in: three zones. Each tile shows its live numbers and what is inside. */
export async function NazarHome({ locale }: { locale: Locale }) {
  const z = zonesCopy[locale];
  const labels = navLabels(locale, "professional");
  const [alerts, assets, systems, incidents, siem, scope, vulns] = await Promise.all([
    loadAlerts(), loadAssets(), loadSystems(), loadIncidents(), loadSiem(), loadScope(), loadVulns(),
  ]);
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
  };

  return (
    <div className="nazar-home">
      <header className="home-head">
        <h1>{z.homeTitle}</h1>
        <p className="muted">{z.homeTagline}</p>
      </header>
      <ul className="zone-tiles" role="list">
        {zoneIds.map((id) => {
          const zone = zones[id];
          const attention = stats[id].some((s) => s.warn);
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
    </div>
  );
}
