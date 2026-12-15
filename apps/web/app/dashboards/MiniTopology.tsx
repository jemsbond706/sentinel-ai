import type { Asset } from "../api";
import { layerGraph } from "../metrics";

/** Compact static rendering of the backend topology. Interactive exploration lives in the topology workspace. */
export function MiniTopology({ nodes, links, label }: {
  nodes: (Asset & { health?: string })[]; links: { source: string; target: string }[]; label: string;
}) {
  const levels = layerGraph(nodes.map((node) => node.id), links);
  const width = 360;
  const rowHeight = 46;
  const height = Math.max(levels.length, 1) * rowHeight + 10;
  const position = new Map<string, { x: number; y: number }>();
  levels.forEach((level, row) => level.forEach((id, column) => {
    position.set(id, { x: ((column + 1) / (level.length + 1)) * width, y: row * rowHeight + 24 });
  }));
  const byId = new Map(nodes.map((node) => [node.id, node]));
  // Same states as the full map: health when the API gives it, otherwise reachability alone.
  const tone: Record<string, string> = { ok: "var(--c-healthy)", warning: "var(--c-medium)", critical: "var(--c-critical)", down: "var(--c-high)", unknown: "var(--c-muted)" };
  const colour = (node?: Asset & { health?: string }) => node?.health ? tone[node.health] ?? "var(--c-muted)"
    : node?.reachable === null || node?.reachable === undefined ? "var(--c-muted)" : node.reachable ? "var(--c-healthy)" : "var(--c-critical)";
  return (
    <svg className="mini-topology" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={label}>
      <title>{label}</title>
      {links.map((link) => {
        const from = position.get(link.source), to = position.get(link.target);
        return from && to && <line key={link.source + link.target} x1={from.x} y1={from.y} x2={to.x} y2={to.y}
          stroke="var(--border-strong)" strokeWidth="1.2" strokeDasharray="4 3" />;
      })}
      {nodes.map((node) => {
        const at = position.get(node.id);
        return at && (
          <g key={node.id} transform={`translate(${at.x} ${at.y})`}>
            <circle r="8" fill="var(--surface-2)" stroke={colour(byId.get(node.id))} strokeWidth="2.2" />
            <text y="20" textAnchor="middle" className="topo-label">{node.name.length > 16 ? node.name.slice(0, 15) + "…" : node.name}</text>
          </g>
        );
      })}
    </svg>
  );
}
