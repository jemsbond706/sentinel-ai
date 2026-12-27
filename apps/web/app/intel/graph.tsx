"use client";

import { useMemo, useRef, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from "react";
import { useWords } from "./kit";

export type GNode = { id: string; label: string; kind: string; tone?: "good" | "bad" | "warn" | "mute" | ""; square?: boolean };
export type GEdge = { from: string; to: string; soft?: boolean; word?: string };
type Spot = { x: number; y: number };
const glyph: Record<string, string> = { firewall: "FW", router: "RT", switch: "SW", server: "SR", vm: "VM", internet: "NET", service: "BIZ", application: "APP", database: "DB", storage: "ST", ups: "UPS", rack: "RK", pdu: "PDU", utility: "~", generator: "GEN", ats: "ATS", crac: "AC", crah: "AC", precision_ac: "AC", chiller: "CH", fan: "FAN", battery: "BAT", power: "PW", vpn: "VPN", vlan: "VL", container: "CT", datacenter: "DC", ip: "IP", user: "ID", incident: "INC", finding: "VUL", unit: "ORG", indicator: "TI", technique: "ATT", asset: "DEV", other: "•" };
const ROWS = [["internet", "power", "utility", "generator"], ["ats", "ups", "battery", "datacenter"], ["pdu", "precision_ac", "crac", "crah", "chiller", "fan"], ["rack"], ["firewall", "router", "vpn"], ["switch", "vlan"], ["server", "vm", "other", "container"], ["database", "storage"], ["application", "service"]];

/** Rows by role, from the internet down to the business. The same input always gives the same picture. */
export function layered(nodes: GNode[]): Map<string, Spot> {
  const out = new Map<string, Spot>();
  let y = 0;
  for (const kinds of ROWS) {
    const row = nodes.filter((n) => kinds.includes(n.kind));
    for (let i = 0; i < row.length; i += 14) { const part = row.slice(i, i + 14); part.forEach((n, x) => out.set(n.id, { x: (x - (part.length - 1) / 2) * 92, y })); y += 88; }
  }
  return out;
}
/** Springs, settled before the first drawing, starting from a circle: no movement on screen and no chance involved. */
export function springs(nodes: GNode[], edges: GEdge[]): Map<string, Spot> {
  const at = new Map(nodes.map((n, i) => [n.id, { x: Math.cos(i * 2.4) * 40 * Math.sqrt(i + 1), y: Math.sin(i * 2.4) * 40 * Math.sqrt(i + 1) }]));
  const all = [...at.values()];
  for (let step = 0; step < 220; step++) {
    const heat = 14 * (1 - step / 220), move = all.map(() => ({ x: 0, y: 0 }));
    for (let i = 0; i < all.length; i++) for (let j = i + 1; j < all.length; j++) { const dx = all[i].x - all[j].x, dy = all[i].y - all[j].y, d2 = Math.max(dx * dx + dy * dy, 25), f = 9000 / d2, d = Math.sqrt(d2); move[i].x += (dx / d) * f; move[i].y += (dy / d) * f; move[j].x -= (dx / d) * f; move[j].y -= (dy / d) * f; }
    const index = new Map([...at.keys()].map((k, i) => [k, i]));
    for (const e of edges) { const i = index.get(e.from), j = index.get(e.to); if (i === undefined || j === undefined) continue; const dx = all[j].x - all[i].x, dy = all[j].y - all[i].y, d = Math.max(Math.hypot(dx, dy), 1), f = (d - 105) * 0.09; move[i].x += (dx / d) * f; move[i].y += (dy / d) * f; move[j].x -= (dx / d) * f; move[j].y -= (dy / d) * f; }
    all.forEach((p, i) => { const d = Math.max(Math.hypot(move[i].x, move[i].y), 0.01), k = Math.min(d, heat) / d; p.x += move[i].x * k - p.x * 0.004; p.y += move[i].y * k - p.y * 0.004; });
  }
  return at;
}

export function Graph({ nodes, edges, spots, chosen, onChoose, onOpen, legend, tools, pulse }: { nodes: GNode[]; edges: GEdge[]; spots: Map<string, Spot>; chosen?: string | null; onChoose?: (id: string) => void; onOpen?: (id: string) => void; legend?: ReactNode; tools?: ReactNode; pulse?: { from?: string; to?: string } | null }) {
  const { t } = useWords();
  const box = useMemo(() => { const p = [...spots.values()]; const x = p.map((q) => q.x), y = p.map((q) => q.y); const l = Math.min(...x, -120) - 70, u = Math.min(...y, -60) - 45; return { x: l, y: u, w: Math.max(...x, 120) + 70 - l, h: Math.max(...y, 60) + 55 - u }; }, [spots]);
  const [view, setView] = useState<{ k: number; dx: number; dy: number }>({ k: 1, dx: 0, dy: 0 });
  const drag = useRef<{ x: number; y: number; moved: boolean } | null>(null), ref = useRef<SVGSVGElement>(null);
  const zoom = (f: number) => setView((v) => ({ ...v, k: Math.min(Math.max(v.k * f, 0.4), 8) }));
  const w = box.w / view.k, h = box.h / view.k;
  const move = (e: PointerEvent<SVGSVGElement>) => { const d = drag.current, el = ref.current; if (!d || !el) return; const scale = Math.max(w / el.clientWidth, h / el.clientHeight), x = e.clientX - d.x, y = e.clientY - d.y; if (!d.moved && Math.hypot(x, y) < 4) return; if (!d.moved) el.setPointerCapture(e.pointerId); drag.current = { x: e.clientX, y: e.clientY, moved: true }; setView((v) => ({ ...v, dx: v.dx - x * scale, dy: v.dy - y * scale })); };
  const key = (id: string) => (e: KeyboardEvent) => { if (e.key === "Enter") { e.preventDefault(); onChoose?.(id); } if (e.key === " ") { e.preventDefault(); onOpen?.(id); } };
  const from = pulse?.from ? spots.get(pulse.from) : undefined, to = pulse?.to ? spots.get(pulse.to) : undefined;
  return <div className="in-graph">
    <svg ref={ref} viewBox={`${box.x + (box.w - w) / 2 + view.dx} ${box.y + (box.h - h) / 2 + view.dy} ${w} ${h}`} role="group" aria-label={t("graph")} onPointerDown={(e) => { drag.current = { x: e.clientX, y: e.clientY, moved: false }; }} onPointerMove={move} onPointerUp={() => { drag.current = null; }} onPointerLeave={() => { drag.current = null; }}>
      {edges.map((e, i) => { const a = spots.get(e.from), b = spots.get(e.to); return a && b ? <g key={i}><line className={`edge${e.soft ? " soft" : ""}`} x1={a.x} y1={a.y} x2={b.x} y2={b.y} />{e.word && nodes.length <= 45 && <text className="edge-word" x={(a.x + b.x) / 2} y={(a.y + b.y) / 2}>{e.word}</text>}</g> : null; })}
      {from && to && <line className="pulse" x1={from.x} y1={from.y} x2={to.x} y2={to.y} />}{to && <circle className="pulse" cx={to.x} cy={to.y} r={24} />}
      {nodes.map((n) => { const p = spots.get(n.id); return p ? <g key={n.id} className={`node ${n.tone ?? ""}${chosen === n.id ? " on" : ""}`} transform={`translate(${p.x} ${p.y})`} tabIndex={0} role="button" aria-label={`${n.label}, ${t(n.kind)}`} onClick={() => onChoose?.(n.id)} onDoubleClick={() => onOpen?.(n.id)} onKeyDown={key(n.id)}>
        {n.square ? <rect x={-17} y={-13} width={34} height={26} rx={4} /> : <circle r={16} />}<text className="glyph" y={3.5}>{glyph[n.kind] ?? n.kind.slice(0, 3).toUpperCase()}</text><text y={30}>{n.label.length > 17 ? `${n.label.slice(0, 16)}…` : n.label}</text><title>{n.label}</title></g> : null; })}
    </svg>
    <div className="in-graph-tools">{tools}<button type="button" className="btn small" aria-label="+" onClick={() => zoom(1.35)}>+</button><button type="button" className="btn small" aria-label="−" onClick={() => zoom(1 / 1.35)}>−</button><button type="button" className="btn small" onClick={() => setView({ k: 1, dx: 0, dy: 0 })}>1:1</button></div>
    {legend && <div className="in-legend">{legend}</div>}
  </div>;
}
