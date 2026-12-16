"use client";

import Link from "next/link";
import { DeviceIcon, toKind } from "./device-icons";
import type { LiveCopy } from "./live-copy";
import { usePoll } from "./live-hooks";

type Layer = "monitoring" | "logs" | "testing";
export type CoverageFeed = {
  observed_at: string; assets: number; full: number; score: number;
  layers: Record<Layer | "in_scope", number>;
  gaps: { id: string; name: string; ip: string; kind: string; in_scope: boolean; missing: Layer[] }[];
  ai: { firewall_mode: keyof LiveCopy["coverage"]["firewall"] | null; ai_assets: number; unapproved: number; open_threats: number;
    checked_24h: number; assistant_configured: boolean; pending_proposals: number };
};

const LAYERS: { id: Layer; zone: string; fix: (inScope: boolean) => string }[] = [
  { id: "monitoring", zone: "system", fix: () => "/collectors" },
  { id: "logs", zone: "blue", fix: () => "/syslog" },
  { id: "testing", zone: "red", fix: (inScope) => (inScope ? "/pentest" : "/scope") },
];
const fill = (text: string, values: Record<string, number>) => text.replace(/\{(\w+)\}/g, (_, key) => String(values[key] ?? ""));

/** One picture of how far monitoring, log analysis, authorized testing and AI protection reach. */
export function CoveragePanel({ locale, initial, t }: { locale: string; initial: CoverageFeed; t: LiveCopy["coverage"] }) {
  const { data } = usePoll<CoverageFeed>("/api/live/coverage", initial, 30000);
  const total = data.assets;
  const ai = data.ai;
  const tone = data.score >= 80 ? "good" : data.score >= 50 ? "fair" : "poor";
  const firewall = ai.firewall_mode ? t.firewall[ai.firewall_mode] : t.firewall.none;
  return (
    <section className="coverage" aria-labelledby="coverage-title">
      <header>
        <h2 id="coverage-title">{t.title}</h2>
        <p>{t.subtitle}</p>
      </header>
      {!total ? <p className="map-empty">{t.empty}</p> : (
        <div className="coverage-grid">
          <div className={`coverage-score ${tone}`} role="img" aria-label={`${t.score} ${data.score}%`}>
            <svg viewBox="0 0 120 120" aria-hidden="true">
              <circle cx="60" cy="60" r="50" className="track" />
              <circle cx="60" cy="60" r="50" className="value" strokeDasharray={`${(data.score / 100) * 314.16} 314.16`} />
            </svg>
            <strong>{data.score}%</strong>
            <span>{t.score}</span>
            <small>{t.full}: {fill(t.of, { n: data.full, total })}</small>
          </div>
          <ul className="coverage-layers">
            {LAYERS.map((layer) => {
              const n = data.layers[layer.id];
              return (
                <li key={layer.id} className={`zone-${layer.zone}`}>
                  <div><strong>{t.layers[layer.id]}</strong><span>{fill(t.of, { n, total })}</span></div>
                  <span className="coverage-bar" aria-hidden="true"><span style={{ width: `${(n / total) * 100}%` }} /></span>
                  <small>{t.layerHint[layer.id]}</small>
                </li>
              );
            })}
            <li className="zone-ai coverage-ai">
              <div><strong>{t.aiProtect}</strong><span className={ai.firewall_mode ? "" : "warn"}>{firewall}</span></div>
              <small>{fill(t.aiAssets, { n: ai.ai_assets, u: ai.unapproved })} · {fill(t.aiThreats, { n: ai.open_threats })}</small>
              <div><strong>{t.aiDefend}</strong><span className={ai.assistant_configured ? "" : "warn"}>{ai.assistant_configured ? t.assistantOn : t.assistantOff}</span></div>
              <small>{fill(t.proposals, { n: ai.pending_proposals })}</small>
            </li>
          </ul>
          <div className="coverage-gaps">
            <h3>{t.gaps}</h3>
            {!data.gaps.length ? <p className="map-empty">{t.noGaps}</p> : <ul>
              {data.gaps.slice(0, 8).map((gap) => (
                <li key={gap.id}>
                  <span className="gap-name"><span className="target-icon"><DeviceIcon kind={toKind(gap.kind)} size={15} /></span><strong>{gap.name}</strong> <code>{gap.ip}</code></span>
                  <span className="gap-fixes">
                    {LAYERS.filter((l) => gap.missing.includes(l.id)).map((l) => (
                      <Link key={l.id} className={`gap-chip zone-${l.zone}`} href={`/${locale}${l.fix(gap.in_scope)}`}>
                        {l.id === "testing" && !gap.in_scope ? t.fix.scope : t.fix[l.id]}
                      </Link>
                    ))}
                  </span>
                </li>
              ))}
            </ul>}
          </div>
        </div>
      )}
    </section>
  );
}
