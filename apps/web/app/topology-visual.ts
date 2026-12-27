// Shared visual language for every network topology view (the full workspace map and the
// dashboard mini-map), so they read as one draw.io-style diagram: same device glyphs, same
// health colours, same link + traffic-flow styling. One source of truth — import, never copy.

export type TopoKind = "server" | "router" | "switch" | "firewall" | "vm" | "other";
export type TopoHealth = "ok" | "warning" | "critical" | "down" | "unknown";

/** 24×24 line-icon paths per device kind, plus the internet cloud and the red-team marker. */
export const TOPO_ICONS: Record<TopoKind | "internet" | "red", string> = {
  firewall: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z M9 12l2 2 4-4",
  router: "M4 14h16v5H4z M8 16.5h.01 M12 16.5h.01 M7 10a7 7 0 0 1 10 0 M9.5 12a3.5 3.5 0 0 1 5 0",
  switch: "M3 8h18v8H3z M7 12h.01 M11 12h.01 M15 12h.01 M19 12h.01",
  server: "M4 4h16v6H4z M4 14h16v6H4z M8 7h.01 M8 17h.01",
  vm: "M3 5h18v11H3z M8 20h8 M12 16v4",
  other: "M12 5a7 7 0 1 0 0 14a7 7 0 1 0 0-14 M12 9v3l2 2",
  internet: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18 M3 12h18 M12 3c3 3.5 3 14.5 0 18 M12 3c-3 3.5-3 14.5 0 18",
  red: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18 M12 7a5 5 0 1 0 0 10a5 5 0 1 0 0-10 M12 11a1 1 0 1 0 0 2a1 1 0 1 0 0-2",
};

/** Health → CSS colour token, identical across all topology renderers. */
export const TOPO_TONE: Record<string, string> = {
  ok: "var(--c-healthy)", warning: "var(--c-medium)", critical: "var(--c-critical)",
  down: "var(--c-high)", unknown: "var(--c-muted)",
};

/** Colour for a node from its health, or reachability when health is absent (mini-map case). */
export const topoColour = (health?: string | null, reachable?: boolean | null): string => {
  if (health) return TOPO_TONE[health] ?? TOPO_TONE.unknown;
  if (reachable === null || reachable === undefined) return TOPO_TONE.unknown;
  return reachable ? TOPO_TONE.ok : TOPO_TONE.critical;
};
