import type { Asset } from "../api";
import { layerGraph } from "../metrics";
import { TOPO_ICONS, topoColour, type TopoKind } from "../topology-visual";

const kindOf = (k: string): TopoKind =>
  (["server", "router", "switch", "firewall", "vm"].includes(k) ? (k as TopoKind) : "other");

/** Compact rendering of the backend topology, in the same draw.io-style visual language as the
 *  full workspace map (device glyphs, health colours, flowing links). Interactive exploration
 *  lives in the topology workspace. */
export function MiniTopology({ nodes, links, label }: {
  nodes: (Asset & { health?: string })[]; links: { source: string; target: string }[]; label: string;
}) {
  const levels = layerGraph(nodes.map((node) => node.id), links);
  const width = 360;
  const rowHeight = 62;
  const height = Math.max(levels.length, 1) * rowHeight + 14;
  const position = new Map<string, { x: number; y: number }>();
  levels.forEach((level, row) => level.forEach((id, column) => {
    position.set(id, { x: ((column + 1) / (level.length + 1)) * width, y: row * rowHeight + 28 });
  }));
  const byId = new Map(nodes.map((node) => [node.id, node]));
  return (
    <svg className="mini-topology topo-mini" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={label}>
      <title>{label}</title>
      {links.map((link) => {
        const from = position.get(link.source), to = position.get(link.target);
        if (!from || !to) return null;
        const d = `M${from.x} ${from.y} L${to.x} ${to.y}`;
        return (
          <g key={link.source + link.target} className="topo-link">
            <path d={d} className="line" />
            <path d={d} className="flow" />
          </g>
        );
      })}
      {nodes.map((node) => {
        const at = position.get(node.id);
        if (!at) return null;
        const a = byId.get(node.id);
        return (
          <g key={node.id} className="topo-node" transform={`translate(${at.x} ${at.y})`}>
            <circle r="13" fill="var(--surface-2)" stroke={topoColour(a?.health, a?.reachable)} strokeWidth="2.2" />
            <g transform="translate(-8 -8) scale(.67)"><path d={TOPO_ICONS[kindOf(node.kind)]} className="glyph" /></g>
            <text y="27" textAnchor="middle" className="topo-label">{node.name.length > 16 ? node.name.slice(0, 15) + "…" : node.name}</text>
          </g>
        );
      })}
    </svg>
  );
}
