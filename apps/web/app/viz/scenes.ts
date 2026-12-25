import type { Body, Floor, Tone3, Wire } from "./space";

type Spot = { x: number; y: number };
/** Devices by role on storeys: the outside world on top, the business at the bottom. The plan is the flat map's own. */
const STOREY: Record<string, number> = { internet: 4, power: 4, utility: 4, generator: 4, firewall: 3, router: 3, vpn: 3, ups: 3, ats: 3, switch: 2, vlan: 2, pdu: 2, datacenter: 2, server: 1, vm: 1, storage: 1, database: 1, container: 1, rack: 1, chiller: 2, crac: 2, crah: 2, precision_ac: 2, fan: 2, battery: 3, application: 0, service: 0 };
const NAMES: Record<string, [string, string, string]> = { 4: ["Tashqi tarmoq va elektr", "Внешняя сеть и питание", "Outside and power"], 3: ["Chegara", "Периметр", "Edge"], 2: ["Kommutatsiya", "Коммутация", "Switching"], 1: ["Serverlar", "Серверы", "Servers"], 0: ["Xizmatlar", "Сервисы", "Services"] };
export function network(nodes: { id: string; label: string; kind: string; tone: Tone3; note?: string; quiet?: boolean }[], links: Wire[], spots: Map<string, Spot>, lang: 0 | 1 | 2): { bodies: Body[]; wires: Wire[]; floors: Floor[] } {
  const known = nodes.filter((n) => spots.has(n.id));
  const xs = known.map((n) => spots.get(n.id)!.x), ys = known.map((n) => spots.get(n.id)!.y);
  const mx = (Math.min(...xs) + Math.max(...xs)) / 2, my = (Math.min(...ys) + Math.max(...ys)) / 2;
  const width = Math.max(Math.max(...xs) - Math.min(...xs) + 160, 320);
  // The flat map already uses height for the role. Here height is the storey, so depth keeps only a third of it.
  const depth = Math.max((Math.max(...ys) - Math.min(...ys)) * 0.35 + 140, 200), used = [...new Set(known.map((n) => STOREY[n.kind] ?? 1))].sort((a, b) => a - b), gap = Math.max(width, depth) * 0.24;
  const bodies = known.map((n): Body => { const p = spots.get(n.id)!, tall = n.kind === "server" || n.kind === "rack" ? 58 : 30; return { id: n.id, label: n.label, x: p.x - mx, z: (p.y - my) * 0.35, y: used.indexOf(STOREY[n.kind] ?? 1) * gap, w: 56, d: 56, h: tall, tone: n.tone, note: n.note, quiet: n.quiet }; });
  return { bodies, wires: links, floors: used.map((s, i) => ({ x: 0, z: 0, w: width, d: depth, y: i * gap, label: NAMES[s][lang] })) };
}

/** Bars on a plate: two groups as the sides, the figure as the height. Heights are true to zero and the number is written on top. */
export function bars(rows: { a: string; b: string; v: number }[], color: (b: string) => string, text: (v: number) => string): { bodies: Body[]; floors: Floor[]; as: string[]; bs: string[] } {
  const as = [...new Set(rows.map((r) => r.a))], bs = [...new Set(rows.map((r) => r.b))], top = Math.max(...rows.map((r) => r.v), 1), high = Math.max(as.length, bs.length, 4) * 0.75;
  const x = (i: number) => (i - (as.length - 1) / 2) * 1.3, z = (i: number) => (i - (bs.length - 1) / 2) * 1.3, w = as.length * 1.3 + 0.4, d = bs.length * 1.3 + 0.4;
  return {
    as, bs, floors: [{ x: 0, z: 0, w, d }],
    bodies: [
      ...rows.filter((r) => r.v > 0).map((r): Body => ({ id: `${r.a}\n${r.b}`, label: text(r.v), x: x(as.indexOf(r.a)), z: z(bs.indexOf(r.b)), y: 0, w: 0.9, d: 0.9, h: (r.v / top) * high, color: color(r.b), note: `${r.a} · ${r.b}: ${text(r.v)}` })),
      ...as.map((a, i): Body => ({ id: `a:${a}`, label: a, x: x(i), z: d / 2 + 0.55, y: 0, w: 0.02, d: 0.02, h: 0.001, tone: "mute", loud: true })),
      ...bs.map((b, i): Body => ({ id: `b:${b}`, label: b, x: w / 2 + 0.8, z: z(i), y: 0, w: 0.02, d: 0.02, h: 0.001, tone: "mute", loud: true })),
    ],
  };
}

export type HallData = {
  rooms: { id: string; name: string }[]; racks: { id: string; room_id: string; name: string; units: number; items: { asset_id: string; name: string; position: number; height: number; reachable: boolean | null }[] }[];
  equipment: { id: string; room_id: string; rack_id: string | null; name: string; kind: string; state: string; section: string }[];
};
export const toneOf = (state: string): Tone3 => state === "critical" ? "bad" : state === "high" ? "warn" : state === "good" ? "good" : "mute";
const PLACE = ["utility", "ats", "generator", "ups", "pdu", "chiller", "crac"];
/** A room with its racks in rows and every device at its real unit; power stands on the left, cooling on the right. */
export function hall(d: HallData, room: string | null, note: { device: (up: boolean | null) => string; kind: (kind: string, state: string) => string }): { bodies: Body[]; wires: Wire[]; floors: Floor[] } {
  const bodies: Body[] = [], floors: Floor[] = [], U = 0.0445, PER = 8;
  let shift = 0;
  for (const r of d.rooms.filter((x) => !room || x.id === room)) {
    const racks = d.racks.filter((x) => x.room_id === r.id), free = d.equipment.filter((e) => e.room_id === r.id && !e.rack_id).sort((a, b) => PLACE.indexOf(a.kind) - PLACE.indexOf(b.kind) || a.name.localeCompare(b.name));
    const cool = free.filter((e) => e.section === "cooling"), power = free.filter((e) => !cool.includes(e));
    const rows = Math.max(Math.ceil(racks.length / PER), 1), across = Math.max(Math.min(racks.length, PER), 1) * 0.8, deep = Math.max(rows * 2.4, Math.max(power.length, cool.length) * 1.1, 3) + 1, wide = across + 5;
    floors.push({ x: shift + wide / 2, z: 0, w: wide, d: deep, label: r.name });
    racks.forEach((rack, i) => {
      const x = shift + 2.9 + (i % PER) * 0.8, z = (Math.floor(i / PER) - (rows - 1) / 2) * 2.4, inside = d.equipment.filter((e) => e.rack_id === rack.id), worst = inside.map((e) => toneOf(e.state));
      const down = rack.items.some((q) => q.reachable === false);
      bodies.push({ id: `rack:${rack.id}`, label: rack.name, x, z, y: 0, w: 0.62, d: 1.05, h: rack.units * U + 0.1, shell: true, tone: worst.includes("bad") || down ? "bad" : worst.includes("warn") ? "warn" : undefined, loud: true });
      for (const q of rack.items) bodies.push({ id: q.asset_id, label: q.name, x, z, y: 0.05 + (q.position - 1) * U, w: 0.52, d: 0.9, h: q.height * U * 0.88, tone: q.reachable === null ? "mute" : q.reachable ? "good" : "bad", note: `U${q.position}. ${note.device(q.reachable)}`, quiet: q.reachable !== false });
      inside.forEach((e, n) => bodies.push({ id: e.id, label: e.name, x: x + (n % 2 ? 0.27 : -0.27), z: z + 0.42, y: 0.1, w: 0.05, d: 0.05, h: rack.units * U * 0.9, tone: toneOf(e.state), note: note.kind(e.kind, e.state), quiet: toneOf(e.state) === "good" }));
    });
    const side = (list: typeof free, x: number) => list.forEach((e, i) => bodies.push({ id: e.id, label: e.name, x, z: (i - (list.length - 1) / 2) * 1.1, y: 0, w: 0.9, d: 0.8, h: e.kind.endsWith("sensor") ? 0.25 : 1.3, tone: toneOf(e.state), note: note.kind(e.kind, e.state) }));
    side(power, shift + 1); side(cool, shift + wide - 1);
    shift += wide + 1.5;
  }
  for (const b of bodies) b.x -= shift / 2;
  for (const f of floors) f.x -= shift / 2;
  return { bodies, wires: [], floors };
}
