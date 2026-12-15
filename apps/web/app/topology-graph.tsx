"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { inventoryCopy, status, type Asset, type Kind, type Network } from "./inventory";
import type { Locale } from "./messages";

const tierOf: Record<Kind, 0 | 1 | 2> = { router: 0, firewall: 0, switch: 1, server: 2, vm: 2, other: 2 };
const tierKeys = ["edge", "core", "hosts"] as const;
const SPACING = 150;
const BAND = 150;
const TOP = 40;

const glyphs: Record<Kind, string> = {
  router: "M-11 0h22M0-11v22M-7-7l14 14M7-7l-14 14",
  firewall: "M-11-9h22v18h-22zM-11-3h22M-11 3h22M-4-9v6M4-3v6M-4 3v6",
  switch: "M-12-6h24v12h-24zM-8 0h.1M-3 0h.1M2 0h.1M7 0h.1",
  server: "M-9-11h18v9h-18zM-9 2h18v9h-18zM-5-6.5h.1M-5 6.5h.1",
  vm: "M-11-8h22v14h-22zM-5 10h10M0 6v4",
  other: "M0-11l10 6v11l-10 6l-10-6v-11z",
};

type Filter = "all" | "down" | "live";

export function TopologyGraph({ locale, graph }: { locale: Locale; graph: Network }) {
  const t = inventoryCopy[locale];
  const [selectedId, setSelected] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const [search, setSearch] = useState("");

  const layout = useMemo(() => {
    const parent = new Map<string, string>();
    for (const link of graph.links) parent.set(link.target, link.source);
    const bands: Asset[][] = [[], [], []];
    for (const node of graph.nodes) bands[tierOf[node.kind]].push(node);
    const order = new Map<string, number>();
    const positions = new Map<string, { x: number; y: number }>();
    const columns = Math.max(4, ...bands.map((band) => band.length));
    const width = columns * SPACING;
    bands.forEach((band, tier) => {
      band.sort((left, right) => {
        const a = order.get(parent.get(left.id) ?? "") ?? -1;
        const b = order.get(parent.get(right.id) ?? "") ?? -1;
        return a - b || left.address.localeCompare(right.address, undefined, { numeric: true });
      });
      const offset = (width - band.length * SPACING) / 2 + SPACING / 2;
      band.forEach((node, index) => {
        order.set(node.id, tier * 1000 + index);
        positions.set(node.id, { x: offset + index * SPACING, y: TOP + tier * BAND + 50 });
      });
    });
    return { bands, positions, width, height: TOP + BAND * 3 };
  }, [graph]);

  const selected = graph.nodes.find((node) => node.id === selectedId) ?? null;
  const neighbors = new Set(graph.links.flatMap(({ source, target }) =>
    source === selectedId ? [target] : target === selectedId ? [source] : []));
  const term = search.trim().toLowerCase();
  const visible = (node: Asset) =>
    (filter === "all" || (filter === "down" ? node.reachable === false : Boolean(node.live)))
    && (!term || node.name.toLowerCase().includes(term) || node.address.includes(term));
  const counts = {
    up: graph.nodes.filter((node) => node.reachable === true).length,
    down: graph.nodes.filter((node) => node.reachable === false).length,
    unknown: graph.nodes.filter((node) => node.reachable === null).length,
  };

  return (
    <div className="topology-grid">
      <section className="panel topology-canvas" aria-label={t.topology}>
        <div className="topology-tools">
          <div className="chips" role="group" aria-label={t.filter}>
            {(["all", "down", "live"] as const).map((value) => (
              <button key={value} type="button" className="chip" aria-pressed={filter === value} onClick={() => setFilter(value)}>
                {value === "all" ? t.all2 : value === "down" ? `${t.down} · ${counts.down}` : t.live}
              </button>
            ))}
          </div>
          <label className="topology-search"><span className="sr-only">{t.search}</span>
            <input type="search" placeholder={t.search} value={search} onChange={(event) => setSearch(event.target.value)} />
          </label>
        </div>
        <div className="topology-scroll">
          <svg viewBox={`0 0 ${layout.width} ${layout.height}`} style={{ minWidth: Math.min(layout.width, 900) * 0.7 }}
            className="topology-svg" role="group" aria-label={t.topology}>
            <defs>
              <pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse">
                <circle cx="1" cy="1" r="1" className="grid-dot" />
              </pattern>
            </defs>
            <rect width={layout.width} height={layout.height} fill="url(#grid)" />
            {tierKeys.map((key, tier) => (
              <g key={key}>
                <rect x="8" y={TOP + tier * BAND - 22} width={layout.width - 16} height={BAND - 10} rx="14" className={`band band-${key}`} />
                <text x="24" y={TOP + tier * BAND - 2} className="band-label">{t.tiers[key]}</text>
              </g>
            ))}
            {graph.links.map(({ source, target }) => {
              const from = layout.positions.get(source);
              const to = layout.positions.get(target);
              if (!from || !to) return null;
              const active = selectedId === source || selectedId === target;
              const sameRow = from.y === to.y;
              const path = sameRow
                ? `M${from.x} ${from.y} Q${(from.x + to.x) / 2} ${from.y - 70} ${to.x} ${to.y}`
                : `M${from.x} ${from.y + 70} C${from.x} ${(from.y + 70 + to.y - 30) / 2} ${to.x} ${(from.y + 70 + to.y - 30) / 2} ${to.x} ${to.y - 30}`;
              return <path key={source + target} d={path} className={`edge ${active ? "active" : ""}`} />;
            })}
            {graph.nodes.map((node) => {
              const point = layout.positions.get(node.id)!;
              const state = status(node.reachable);
              const dim = !visible(node) || (selectedId && selectedId !== node.id && !neighbors.has(node.id));
              const label = node.name.length > 18 ? node.name.slice(0, 17) + "…" : node.name;
              return (
                <g key={node.id} transform={`translate(${point.x} ${point.y})`} role="button" tabIndex={0}
                  aria-label={`${node.name}, ${t.kinds[node.kind]}, ${t[state]}`} aria-pressed={selectedId === node.id}
                  className={`node ${state} ${dim ? "dim" : ""} ${selectedId === node.id ? "selected" : ""} ${node.simulated ? "synthetic" : ""}`}
                  onClick={() => setSelected(node.id)}
                  onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); setSelected(node.id); } }}>
                  <title>{`${node.name} · ${node.address}`}</title>
                  <circle r="36" className="halo" />
                  <circle r="27" className="ring" />
                  <circle r="22" className="body" />
                  <path d={glyphs[node.kind]} className="glyph" />
                  {node.live && <circle cx="20" cy="-20" r="6" className="live-dot" />}
                  <text y="48" className="node-name">{label}</text>
                  <text y="63" className="node-ip">{node.address}</text>
                </g>
              );
            })}
          </svg>
        </div>
        <ul className="legend" role="list">
          <li><span className="swatch up" />{t.up} · {counts.up}</li>
          <li><span className="swatch down" />{t.down} · {counts.down}</li>
          <li><span className="swatch unknown" />{t.unknown} · {counts.unknown}</li>
          <li><span className="swatch line" />{t.legendKnown}</li>
          <li><span className="swatch live" />{t.live}</li>
          <li><span className="swatch synthetic" />{t.synthetic}</li>
        </ul>
      </section>
      <section className="panel topology-detail" aria-live="polite">
        {selected ? <>
          <h2>{selected.name}</h2>
          <p><code>{selected.address}</code></p>
          <dl className="facts">
            <div><dt>{t.kind}</dt><dd>{t.kinds[selected.kind]}</dd></div>
            <div><dt>{t.status}</dt><dd><span className={`device-status ${status(selected.reachable)}`}>{t[status(selected.reachable)]}</span></dd></div>
            <div><dt>Vendor</dt><dd>{selected.vendor ?? "—"}</dd></div>
            <div><dt>{t.live}</dt><dd>{selected.live ? "✓" : selected.simulated ? t.synthetic : "—"}</dd></div>
          </dl>
          <h3>{t.links}</h3>
          {neighbors.size ? <ul className="neighbors">
            {graph.nodes.filter(({ id }) => neighbors.has(id)).map((node) => (
              <li key={node.id}><button className="neighbor" type="button" onClick={() => setSelected(node.id)}>{node.name}</button></li>
            ))}
          </ul> : <p className="muted">{t.empty}</p>}
          <p><Link href={`/${locale}/assets?asset=${selected.id}`}>{t.open} →</Link></p>
        </> : <p className="muted">{t.select}</p>}
      </section>
    </div>
  );
}
