"use client";

import { geoNaturalEarth1, geoPath } from "d3-geo";
import { useMemo, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import world from "world-atlas/countries-110m.json";
import type { Locale } from "../messages";
import { boardCopy, fill } from "./copy";
import { full, short } from "./format";
import type { Pick } from "./options";
import type { ChartData, Panel } from "./types";

const topology = world as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>;
// Antarctica only makes the inhabited part smaller.
const countries = feature(topology, topology.objects.countries).features.filter((f) => f.properties.name !== "Antarctica");
const shape = { type: "FeatureCollection" as const, features: countries };
/** GeoIP spells a few names differently from the map. */
const SPELLING: Record<string, string> = {
  "United States": "United States of America", "The Netherlands": "Netherlands", "Czech Republic": "Czechia", "Türkiye": "Turkey", "Russian Federation": "Russia", "Republic of Korea": "South Korea",
  "Bosnia and Herzegovina": "Bosnia and Herz.", "Dominican Republic": "Dominican Rep.", "Democratic Republic of the Congo": "Dem. Rep. Congo", "Congo Republic": "Congo", "DR Congo": "Dem. Rep. Congo", "North Macedonia": "Macedonia", "Ivory Coast": "Côte d'Ivoire",
  "Hashemite Kingdom of Jordan": "Jordan", "Republic of Lithuania": "Lithuania", "Republic of Moldova": "Moldova", "Eswatini": "eSwatini", "Central African Republic": "Central African Rep.", "South Sudan": "S. Sudan", "Myanmar [Burma]": "Myanmar",
};
const W = 960, H = 440;

/** World map: every country drawn, sources shaded and marked by volume, details on hover, focus or in the list. */
export default function WorldMap({ panel, data, locale, onPick }: { panel: Panel; data: ChartData; locale: Locale; onPick?: (pick: Pick) => void }) {
  const t = boardCopy[locale];
  const [over, setOver] = useState<string | null>(null);
  const drawn = useMemo(() => {
    const path = geoPath(geoNaturalEarth1().fitExtent([[4, 4], [W - 4, H - 4]], shape));
    return countries.map((f) => ({ name: f.properties.name, d: path(f) ?? "", at: path.centroid(f) }));
  }, []);
  const rows = data.rows.map((r) => ({ country: (r.k as (string | null)[])[0], v: r.v ?? 0 }));
  const by = new Map(rows.flatMap((r) => (r.country ? [[SPELLING[r.country] ?? r.country, r] as const] : [])));
  const top = Math.max(...[...by.values()].map((r) => r.v), 1);
  const total = rows.reduce((sum, r) => sum + r.v, 0) || 1;
  const placed = drawn.flatMap((c) => { const r = by.get(c.name); return r ? [{ ...c, ...r }] : []; }).sort((a, b) => b.v - a.v);
  const missing = rows.filter((r) => !placed.some((p) => p.country === r.country)).reduce((sum, r) => sum + r.v, 0);
  const shown = placed.find((p) => p.name === over) ?? null;
  const pick = (country: string | null) => { if (country) onPick?.({ field: panel.by?.[0] ?? "source.country", value: country }); };
  return <div className="nz-world">
    <svg viewBox={`0 0 ${W} ${H}`} role="group" aria-label={t.vizs.map}>
      {drawn.map((c, i) => { const r = by.get(c.name); return <path key={i} d={c.d} className={r ? "hot" : ""} style={r ? { fillOpacity: .25 + .6 * Math.sqrt(r.v / top) } : undefined} onPointerEnter={() => setOver(c.name)} onPointerLeave={() => setOver(null)} onClick={() => r && pick(r.country)} />; })}
      {placed.map((c) => <circle key={c.name} cx={c.at[0]} cy={c.at[1]} r={4 + 10 * Math.sqrt(c.v / top)} tabIndex={0} role="button" aria-label={`${c.country}: ${full(c.v)}`}
        onFocus={() => setOver(c.name)} onBlur={() => setOver(null)} onPointerEnter={() => setOver(c.name)} onPointerLeave={() => setOver(null)} onClick={() => pick(c.country)} onKeyDown={(e) => { if (e.key === "Enter") pick(c.country); }} />)}
    </svg>
    <ul className="nz-world-list">{placed.slice(0, 6).map((c) => <li key={c.name} className={over === c.name ? "on" : ""}><button type="button" onClick={() => pick(c.country)}>{c.country}</button><b>{short(c.v)}</b></li>)}
      {missing > 0 && <li><span>{t.empty_value}</span><b>{short(missing)}</b></li>}</ul>
    <p className="nz-world-note" role="status">{shown ? <><b>{shown.country}</b> · {full(shown.v)} · {Math.round((shown.v / total) * 100)}%</> : fill(t.mapNote, { n: placed.length })}</p>
  </div>;
}
