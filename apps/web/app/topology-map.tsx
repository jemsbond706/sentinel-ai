"use client";

import dynamic from "next/dynamic";
import Link from "next/link";
import { ScopedLink } from "./monitoring/ScopedLink";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import type { Locale } from "./messages";
import { addLink, removeLink, resetLayout, restoreLinks, saveLayout } from "./topology-actions";
import { topologyCopy } from "./topology-copy";
import { TOPO_ICONS } from "./topology-visual";
import { network } from "./viz/scenes";
import type { Tone3 } from "./viz/space";

const Space = dynamic(() => import("./viz/space").then((m) => m.Space), { ssr: false });
const TONE3: Record<string, Tone3> = { ok: "good", warning: "warn", critical: "bad", down: "bad", unknown: "mute" };

export type Health = "ok" | "warning" | "critical" | "down" | "unknown";
type Kind = "server" | "router" | "switch" | "firewall" | "vm" | "other";
export type Problem = {
  kind: "alert" | "incident" | "vulnerability" | "attack"; id?: string; ref?: string; severity: string; title: string | null;
  status?: string; overdue?: boolean; acknowledged?: boolean; source?: string; count?: number; at: string | null;
};
export type MapNode = {
  id: string; name: string; address: string; kind: Kind; simulated: boolean; reachable: boolean | null; latency_ms: number | null;
  observed_at: string | null; x: number | null; y: number | null; alerts: number; incidents: number; vulns: number; attacks: number;
  attackers: number; problems: Problem[]; pentest: string[]; health: Health;
};
export type MapLink = { source: string; target: string; kind: "manual" | "inferred"; label: string };
export type Engagement = {
  id: string; ref: string; title: string; state: "planned" | "active" | "reporting"; lead: string; assets: string[];
  findings: { id: string; asset_id: string | null; title: string; severity: string; created_at: string }[];
  events: { action: string; detail: string; at: string }[];
};
export type MapData = { nodes: MapNode[]; links: MapLink[]; simulated: boolean; truncated: boolean; pentest: Engagement[]; role: "admin" | "viewer" };

type Point = { x: number; y: number };
const GAP_X = 140, GAP_Y = 160, R = 24;
const HEALTH_ORDER: Health[] = ["critical", "down", "warning", "unknown", "ok"];
const rank = (h: Health) => HEALTH_ORDER.indexOf(h);
const KIND_RANK: Record<Kind, number> = { firewall: 0, router: 1, switch: 2, server: 3, vm: 3, other: 4 };
const fill = (t: string, v: Record<string, string | number>) => t.replace(/\{(\w+)\}/g, (_, k: string) => String(v[k] ?? ""));
/** The LAN segment a device sits in: /24 for IPv4, the first four groups (/64) for IPv6. Same rule as the API. */
const subnetOf = (address: string) => address.includes(":") ? `${address.split(":").slice(0, 4).join(":")}::/64` : `${address.split(".").slice(0, 3).join(".")}.0/24`;
type Group = { id: string; net: string; members: MapNode[]; head: MapNode; health: Health; problems: number };
const bad = (h?: Health) => h === "critical" || h === "down";

/** Layered tree layout: core at the top, gateways, switches, then endpoints; unlinked devices in a row below. */
function autoLayout(nodes: MapNode[], links: MapLink[]): Record<string, Point> {
  const adj = new Map<string, string[]>(nodes.map((n) => [n.id, []]));
  for (const l of links) { adj.get(l.source)?.push(l.target); adj.get(l.target)?.push(l.source); }
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const order = [...nodes].sort((a, b) => KIND_RANK[a.kind] - KIND_RANK[b.kind] || (adj.get(b.id)!.length - adj.get(a.id)!.length) || a.address.localeCompare(b.address, undefined, { numeric: true }));
  const pos: Record<string, Point> = {};
  const seen = new Set<string>();
  let cursor = 0, maxDepth = 0;
  for (const root of order) {
    if (seen.has(root.id) || !adj.get(root.id)!.length) continue;
    const children = new Map<string, string[]>();
    const depth = new Map<string, number>([[root.id, 0]]);
    const queue = [root.id];
    seen.add(root.id);
    while (queue.length) {
      const id = queue.shift()!;
      const next = adj.get(id)!.filter((c) => !seen.has(c))
        .sort((a, b) => KIND_RANK[byId.get(a)!.kind] - KIND_RANK[byId.get(b)!.kind] || byId.get(a)!.address.localeCompare(byId.get(b)!.address, undefined, { numeric: true }));
      for (const c of next) { seen.add(c); depth.set(c, depth.get(id)! + 1); queue.push(c); }
      children.set(id, next);
    }
    const place = (id: string): number => {
      const kids = children.get(id) ?? [];
      const x = kids.length ? kids.map(place).reduce((a, b) => a + b, 0) / kids.length : cursor++ * GAP_X;
      const d = depth.get(id)!;
      maxDepth = Math.max(maxDepth, d);
      pos[id] = { x, y: d * GAP_Y };
      return x;
    };
    place(root.id);
    cursor += 1; // gap between separate trees
  }
  const loose = order.filter((n) => !seen.has(n.id));
  const perRow = 8;
  loose.forEach((n, i) => { pos[n.id] = { x: (i % perRow) * GAP_X, y: (maxDepth + 1.4 + Math.floor(i / perRow)) * GAP_Y }; });
  return pos;
}

const ICONS = TOPO_ICONS;

type Step = { stage: 0 | 1 | 2 | 3 | 4; text: string; probe?: string; finding?: string; scope?: boolean };

function timeline(e: Engagement, names: Map<string, string>, t: (typeof topologyCopy)["en"]): Step[] {
  const p = t.pentest.step;
  const steps: Step[] = [{ stage: 0, text: fill(p.created, { ref: e.ref, title: e.title }) }];
  steps.push({ stage: 1, scope: true, text: e.assets.length ? fill(p.scope, { n: e.assets.length }) : p.noScope });
  const tested = new Set<string>();
  for (const f of [...e.findings].sort((a, b) => a.created_at.localeCompare(b.created_at))) {
    if (f.asset_id && !tested.has(f.asset_id)) {
      tested.add(f.asset_id);
      steps.push({ stage: 2, probe: f.asset_id, text: fill(p.probe, { name: names.get(f.asset_id) ?? "—" }) });
    }
    steps.push({ stage: 3, probe: f.asset_id ?? undefined, finding: f.id,
      text: fill(p.finding, { name: f.asset_id ? names.get(f.asset_id) ?? "—" : e.title, severity: (t.severity as Record<string, string>)[f.severity] ?? f.severity, title: f.title }) });
  }
  for (const id of e.assets) if (!tested.has(id)) steps.push({ stage: 2, probe: id, text: fill(p.probe, { name: names.get(id) ?? "—" }) });
  for (const ev of e.events.filter((v) => v.action === "state")) steps.push({ stage: ev.detail.includes("reporting") || ev.detail.includes("closed") ? 4 : 2, text: fill(p.state, { state: ev.detail }) });
  if (e.state === "reporting") steps.push({ stage: 4, text: fill(p.done, { n: e.findings.length }) });
  return steps;
}

export function TopologyMap({ locale, data, alertRefs }: { locale: Locale; data: MapData; alertRefs: Record<string, string> }) {
  const t = topologyCopy[locale];
  const router = useRouter();
  const admin = data.role === "admin";
  const svg = useRef<SVGSVGElement>(null);

  const auto = useMemo(() => autoLayout(data.nodes, data.links), [data.nodes, data.links]);
  const [moved, setMoved] = useState<Record<string, Point>>({});
  // The view follows what is drawn until the user pans or zooms; "fit", folding a network or a pentest reset it.
  const [manualView, setManualView] = useState<{ x: number; y: number; w: number; h: number } | null>(null);
  const pos = useCallback((n: MapNode): Point => moved[n.id] ?? (n.x !== null && n.y !== null ? { x: n.x, y: n.y } : auto[n.id] ?? { x: 0, y: 0 }), [moved, auto]);
  const byId = useMemo(() => new Map(data.nodes.map((n) => [n.id, n])), [data.nodes]);
  const names = useMemo(() => new Map(data.nodes.map((n) => [n.id, n.name])), [data.nodes]);

  // Networks: the devices of one subnet sit in one box, which collapses into a single node.
  const groups = useMemo<Group[]>(() => {
    const bySubnet = new Map<string, MapNode[]>();
    for (const n of data.nodes) bySubnet.set(subnetOf(n.address), [...(bySubnet.get(subnetOf(n.address)) ?? []), n]);
    return [...bySubnet.entries()].filter(([, members]) => members.length > 1).map(([net, members]) => ({
      id: `g:${net}`, net, members,
      head: [...members].sort((a, b) => KIND_RANK[a.kind] - KIND_RANK[b.kind] || a.address.localeCompare(b.address, undefined, { numeric: true }))[0],
      health: [...members].sort((a, b) => rank(a.health) - rank(b.health))[0].health,
      problems: members.reduce((sum, n) => sum + n.problems.length, 0),
    }));
  }, [data.nodes]);
  const groupById = useMemo(() => new Map(groups.map((g) => [g.id, g])), [groups]);
  const groupOf = useMemo(() => new Map(groups.flatMap((g) => g.members.map((n) => [n.id, g] as const))), [groups]);
  // Big networks open with the quiet subnets folded; a subnet with trouble always stays open.
  const [collapsed, setCollapsed] = useState<Set<string>>(() =>
    new Set(data.nodes.length > 40 ? groups.filter((g) => g.health === "ok" || g.health === "unknown").map((g) => g.id) : []));
  const folded = (id: string) => { const g = groupOf.get(id); return g && collapsed.has(g.id) ? g : undefined; };
  const repOf = (id: string) => folded(id)?.id ?? id;
  const toggleGroup = (id: string, open?: boolean) => {
    setCollapsed((c) => {
      const next = new Set(c);
      if (open ?? next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
    setManualView(null);
  };

  const worstNode = useMemo(() => [...data.nodes].sort((a, b) => rank(a.health) - rank(b.health))[0], [data.nodes]);
  const [selected, setSelected] = useState<string | null>(worstNode && worstNode.health !== "ok" && worstNode.health !== "unknown" ? worstNode.id : null);
  const [editing, setEditing] = useState(false);
  const [solid, setSolid] = useState(false);
  const [linkFrom, setLinkFrom] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [filter, setFilter] = useState<Health | null>(null);
  const [layers, setLayers] = useState({ problems: false, labels: true, attacks: true, flow: true });

  // Pentest replay
  const [sample, setSample] = useState<Engagement | null>(null);
  const engagement = data.pentest[0] ?? sample ?? undefined;
  const startSample = () => {
    const targets = [...data.nodes].sort((a, b) => KIND_RANK[b.kind] - KIND_RANK[a.kind]).slice(0, 4);
    const sev = ["high", "medium", "critical"];
    const at = (i: number) => new Date(Date.UTC(2026, 0, 1, 10, i)).toISOString();
    setSample({ id: "sample", ref: "PT-DEMO", title: t.pentest.sampleTitle, state: "active", lead: "—", events: [],
      assets: targets.map((n) => n.id),
      findings: targets.slice(0, 3).map((n, i) => ({ id: `sample-${i}`, asset_id: n.id, title: t.pentest.sampleFindings[i], severity: sev[i], created_at: at(i) })) });
    setStepIndex(0); setPlaying(true); setManualView(null);
  };
  const steps = useMemo(() => (engagement ? timeline(engagement, names, t) : []), [engagement, names, t]);
  const [playing, setPlaying] = useState(false);
  const [stepIndex, setStepIndex] = useState(-1);
  const [speed, setSpeed] = useState(1);
  useEffect(() => {
    if (!playing) return;
    if (stepIndex >= steps.length - 1) { setPlaying(false); return; }
    const timer = window.setTimeout(() => setStepIndex((i) => i + 1), 1700 / speed);
    return () => window.clearTimeout(timer);
  }, [playing, stepIndex, steps.length, speed]);
  const step = stepIndex >= 0 ? steps[stepIndex] : undefined;
  const replaying = stepIndex >= 0;
  const shownFindings = useMemo(() => new Set(steps.slice(0, stepIndex + 1).map((s) => s.finding).filter(Boolean) as string[]), [steps, stepIndex]);
  const scopeShown = engagement && (!replaying ? engagement.state === "active" : steps.slice(0, stepIndex + 1).some((s) => s.scope));

  // Geometry
  const at = (id: string): Point => {
    const g = groupById.get(id) ?? folded(id);
    if (g) return pos(g.head);
    const n = byId.get(id);
    return n ? pos(n) : { x: 0, y: 0 };
  };
  // Fit what is drawn: open devices plus one point per folded network.
  const points = [...data.nodes.filter((n) => !folded(n.id)).map(pos), ...groups.filter((g) => collapsed.has(g.id)).map((g) => pos(g.head))];
  const xs = points.length ? points.map((p) => p.x) : [0], ys = points.length ? points.map((p) => p.y) : [0];
  const minX = Math.min(...xs), maxX = Math.max(...xs), minY = Math.min(...ys), maxY = Math.max(...ys);
  const attacked = layers.attacks ? data.nodes.filter((n) => n.attacks > 0) : [];
  const internet: Point = { x: (minX + maxX) / 2, y: minY - GAP_Y };
  const red: Point = { x: minX - GAP_X * 1.6, y: (minY + maxY) / 2 };
  const bounds = useMemo(() => {
    const xs = [minX, maxX, ...(attacked.length ? [internet.x] : []), ...(engagement ? [red.x] : [])];
    const ys = [minY, maxY, ...(attacked.length ? [internet.y] : []), ...(engagement ? [red.y] : [])];
    const pad = 90;
    // Never zoom in so far that one or two devices fill the whole screen.
    const w = Math.max(Math.max(...xs) - Math.min(...xs) + pad * 2, 600), h = Math.max(Math.max(...ys) - Math.min(...ys) + pad * 2.4, 400);
    const cx = (Math.max(...xs) + Math.min(...xs)) / 2, cy = (Math.max(...ys) + Math.min(...ys)) / 2 + pad * 0.2;
    return { x: cx - w / 2, y: cy - h / 2, w, h };
  }, [minX, maxX, minY, maxY, attacked.length, internet.x, internet.y, engagement, red.x, red.y]);
  const view = manualView ?? bounds;
  const setView = (update: (v: typeof bounds) => typeof bounds) => setManualView((v) => update(v ?? bounds));
  const fit = () => setManualView(null);

  const toSvg = (event: { clientX: number; clientY: number }): Point => {
    const el = svg.current; const ctm = el?.getScreenCTM();
    if (!el || !ctm) return { x: 0, y: 0 };
    const p = new DOMPoint(event.clientX, event.clientY).matrixTransform(ctm.inverse());
    return { x: p.x, y: p.y };
  };
  const zoom = (factor: number, at?: Point) => setView((v) => {
    const c = at ?? { x: v.x + v.w / 2, y: v.y + v.h / 2 };
    const w = Math.min(Math.max(v.w * factor, 200), 20000), h = v.h * (w / v.w);
    return { x: c.x - (c.x - v.x) * (w / v.w), y: c.y - (c.y - v.y) * (h / v.h), w, h };
  });
  useEffect(() => {
    const el = svg.current; if (!el) return;
    const onWheel = (e: WheelEvent) => { e.preventDefault(); zoom(e.deltaY > 0 ? 1.12 : 1 / 1.12, toSvg(e)); };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  });

  // Pointer: pan the background, drag a device in edit mode, click to select or link.
  const drag = useRef<{ kind: "pan" | "node"; id?: string; start: Point; origin: Point; moved: boolean } | null>(null);
  const flash = (text: string, ms = 2200) => { setToast(text); window.setTimeout(() => setToast(null), ms); };

  // Live: the map reloads every 30 s (not while editing or dragging); a device that just broke is selected.
  useEffect(() => {
    if (editing) return;
    const timer = window.setInterval(() => { if (document.visibilityState === "visible" && !drag.current) router.refresh(); }, 30000);
    return () => window.clearInterval(timer);
  }, [editing, router]);
  const updatedAt = useMemo(() => ({ data, at: new Date() }), [data]).at;
  const previous = useRef(new Map(data.nodes.map((n) => [n.id, n.health])));
  useEffect(() => {
    const fresh = data.nodes.filter((n) => bad(n.health) && previous.current.has(n.id) && !bad(previous.current.get(n.id)));
    previous.current = new Map(data.nodes.map((n) => [n.id, n.health]));
    if (!fresh.length) return;
    flash(fill(t.live.newProblem, { name: fresh.map((n) => n.name).join(", ") }), 8000);
    const g = groupOf.get(fresh[0].id);
    if (g) toggleGroup(g.id, true);
    setSelected(fresh[0].id);
  }, [data]); // eslint-disable-line react-hooks/exhaustive-deps -- react to new data only
  const onBackgroundDown = (e: ReactPointerEvent) => {
    (e.target as Element).setPointerCapture?.(e.pointerId);
    drag.current = { kind: "pan", start: { x: e.clientX, y: e.clientY }, origin: { x: view.x, y: view.y }, moved: false };
  };
  const onNodeDown = (e: ReactPointerEvent, node: MapNode) => {
    e.stopPropagation();
    (e.currentTarget as Element).setPointerCapture?.(e.pointerId);
    drag.current = { kind: "node", id: node.id, start: toSvg(e), origin: pos(node), moved: false };
  };
  const onMove = (e: ReactPointerEvent) => {
    const d = drag.current; if (!d) return;
    if (d.kind === "pan") {
      const scale = view.w / (svg.current?.clientWidth || 1);
      const dx = (e.clientX - d.start.x) * scale, dy = (e.clientY - d.start.y) * scale;
      if (Math.abs(dx) + Math.abs(dy) > 2) d.moved = true;
      setView((v) => ({ ...v, x: d.origin.x - dx, y: d.origin.y - dy }));
    } else if (editing && d.id) {
      const p = toSvg(e);
      const next = { x: d.origin.x + p.x - d.start.x, y: d.origin.y + p.y - d.start.y };
      if (Math.abs(p.x - d.start.x) + Math.abs(p.y - d.start.y) > 3) d.moved = true;
      if (d.moved) setMoved((m) => ({ ...m, [d.id!]: next }));
    }
  };
  const onUp = async () => {
    const d = drag.current; drag.current = null;
    if (!d) return;
    if (d.kind === "pan") { if (!d.moved) { setSelected(null); setLinkFrom(null); } return; }
    const node = d.id ? byId.get(d.id) : undefined; if (!node) return;
    if (d.moved && editing) {
      const p = moved[node.id] ?? pos(node);
      flash((await saveLayout([{ asset_id: node.id, x: p.x, y: p.y }])) ? t.tools.saved : t.tools.failed);
      return;
    }
    if (editing && admin) {
      if (!linkFrom) { setLinkFrom(node.id); setSelected(node.id); return; }
      if (linkFrom !== node.id) {
        const ok = await addLink(linkFrom, node.id);
        flash(ok ? t.tools.saved : t.tools.failed);
        if (ok) router.refresh();
      }
      setLinkFrom(null);
      return;
    }
    setSelected(node.id);
  };
  const onLinkClick = async (l: MapLink) => {
    if (!editing || !admin) return;
    const ok = await removeLink(l.source, l.target);
    flash(ok ? t.tools.saved : t.tools.failed);
    if (ok) router.refresh();
  };
  const arrange = async () => {
    const ok = await resetLayout(); setMoved({});
    flash(ok ? t.tools.saved : t.tools.failed);
    if (ok) { router.refresh(); fit(); }
  };
  const restore = async () => {
    const ok = await restoreLinks();
    flash(ok ? t.tools.saved : t.tools.failed);
    if (ok) router.refresh();
  };

  const counts = HEALTH_ORDER.map((h) => ({ h, n: data.nodes.filter((n) => n.health === h).length }));
  const troubled = data.nodes.filter((n) => n.health !== "ok" && n.health !== "unknown").sort((a, b) => rank(a.health) - rank(b.health) || b.problems.length - a.problems.length);
  const visible = (n: MapNode) => (!filter || n.health === filter) && (!layers.problems || n.health !== "ok");
  const current = selected ? byId.get(selected) : undefined;
  const neighbours = current ? data.links.filter((l) => l.source === current.id || l.target === current.id).map((l) => byId.get(l.source === current.id ? l.target : l.source)).filter(Boolean) as MapNode[] : [];
  const focus = (n: MapNode) => {
    const g = folded(n.id); if (g) toggleGroup(g.id, true);
    setSelected(n.id); const p = pos(n); setView((v) => ({ ...v, x: p.x - v.w / 2, y: p.y - v.h / 2 }));
  };
  const currentGroup = selected ? groupById.get(selected) : undefined;
  // Links between what is drawn: a link into a folded network ends at its node; links inside it disappear.
  const shownLinks: (MapLink & { a: string; b: string })[] = [];
  const seenLinks = new Set<string>();
  for (const l of data.links) {
    const a = repOf(l.source), b = repOf(l.target);
    const key = a < b ? `${a}|${b}` : `${b}|${a}`;
    if (a !== b && !seenLinks.has(key)) { seenLinks.add(key); shownLinks.push({ ...l, a, b }); }
  }
  const box = (g: Group) => {
    const ps = g.members.map(pos);
    const x0 = Math.min(...ps.map((p) => p.x)) - 72, x1 = Math.max(...ps.map((p) => p.x)) + 72;
    const y0 = Math.min(...ps.map((p) => p.y)) - 62, y1 = Math.max(...ps.map((p) => p.y)) + 58;
    return { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
  };

  // The same devices, links, filter and choice as the flat map, on storeys by role.
  const scene = solid && !editing ? network(
    data.nodes.map((n) => ({ id: n.id, label: n.name, kind: n.kind, tone: TONE3[n.health], quiet: !layers.labels || (data.nodes.length > 60 && (n.health === "ok" || n.health === "unknown")), note: `${n.address} · ${t.health[n.health]}${n.problems.length ? ` · ${n.problems.length}` : ""}` })).filter((n) => { const node = byId.get(n.id); return node && visible(node); }),
    data.links.map((l) => ({ from: l.source, to: l.target, soft: l.kind === "inferred", tone: byId.get(l.source)?.reachable === false || byId.get(l.target)?.reachable === false ? "bad" as const : undefined })),
    new Map(data.nodes.map((n) => [n.id, pos(n)])), locale === "uz" ? 0 : locale === "ru" ? 1 : 2) : null;

  if (!data.nodes.length) {
    return <div className="topo-empty panel"><p>{t.empty}</p><Link className="btn primary" href={`/${locale}/assets`}>{t.addDevices}</Link></div>;
  }

  return (
    <div className={`topo${editing ? " is-editing" : ""}`}>
      {/* Left: the state of the whole network and what to show */}
      <aside className="topo-side topo-left" aria-label={t.summary}>
        <section className="topo-card">
          <h2>{t.summary}</h2>
          <p className="topo-total"><b>{data.nodes.length}</b> {t.devices}</p>
          <div className="topo-stack" role="img" aria-label={counts.map((c) => `${t.health[c.h]} ${c.n}`).join(", ")}>
            {counts.filter((c) => c.n).map((c) => <i key={c.h} className={`h-${c.h}`} style={{ flexGrow: c.n }} />)}
          </div>
          <ul className="topo-legend" role="list">
            {counts.map((c) => (
              <li key={c.h}><button type="button" className={filter === c.h ? "on" : ""} aria-pressed={filter === c.h} onClick={() => setFilter(filter === c.h ? null : c.h)}>
                <i className={`dot h-${c.h}`} aria-hidden="true" />{t.health[c.h]}<b>{c.n}</b></button></li>
            ))}
          </ul>
        </section>
        <section className="topo-card">
          <h2>{t.problemsTitle}</h2>
          {troubled.length ? <ul className="topo-trouble" role="list">{troubled.slice(0, 8).map((n) => (
            <li key={n.id}><button type="button" onClick={() => focus(n)} aria-current={selected === n.id ? "true" : undefined}>
              <i className={`dot h-${n.health}`} aria-hidden="true" /><span><b>{n.name}</b><small>{t.health[n.health]} · {n.problems.length || ""}</small></span></button></li>
          ))}</ul> : <p className="muted small">{t.noProblems}</p>}
        </section>
        <section className="topo-card">
          <h2>{t.layers.title}</h2>
          {(["problems", "labels", "attacks", "flow"] as const).map((key) => (
            <label key={key} className="topo-toggle"><input type="checkbox" checked={layers[key]} onChange={(e) => setLayers((l) => ({ ...l, [key]: e.target.checked }))} />{t.layers[key]}</label>
          ))}
          <ul className="topo-keys" role="list" aria-label={t.legend}>
            <li><i className="key-line manual" />{t.links.manual}</li>
            <li><i className="key-line inferred" />{t.links.inferred}</li>
            <li><i className="key-line down" />{t.links.down}</li>
          </ul>
        </section>
      </aside>

      {/* Centre: the map */}
      <section className="topo-stage" aria-label={t.title}>
        <div className="topo-tools" role="toolbar" aria-label={t.title}>
          <button type="button" className="icon-btn" onClick={() => zoom(1 / 1.25)} aria-label={t.tools.zoomIn} title={t.tools.zoomIn}>+</button>
          <button type="button" className="icon-btn" onClick={() => zoom(1.25)} aria-label={t.tools.zoomOut} title={t.tools.zoomOut}>−</button>
          <button type="button" className="btn small" onClick={fit}>{t.tools.fit}</button>
          <button type="button" className="btn small" aria-pressed={solid} onClick={() => { setSolid(!solid); setEditing(false); }}>{solid ? "2D" : "3D"}</button>
          {admin ? <>
            <button type="button" className={`btn small${editing ? " primary" : ""}`} aria-pressed={editing} onClick={() => { if (!editing) setCollapsed(new Set()); setEditing(!editing); setSolid(false); setLinkFrom(null); }}>{editing ? t.tools.done : t.tools.edit}</button>
            {editing && <><button type="button" className="btn small" onClick={arrange}>{t.tools.autoLayout}</button>
              <button type="button" className="btn small" onClick={restore}>{t.tools.restoreLinks}</button></>}
          </> : <span className="muted small">{t.tools.viewer}</span>}
          {groups.length > 0 && !editing && (collapsed.size < groups.length
            ? <button type="button" className="btn small" onClick={() => { setCollapsed(new Set(groups.map((g) => g.id))); fit(); }}>{t.groups.collapseAll}</button>
            : <button type="button" className="btn small" onClick={() => { setCollapsed(new Set()); fit(); }}>{t.groups.expandAll}</button>)}
          <span className={`topo-live${editing ? " paused" : ""}`} title={editing ? t.live.paused : undefined}>
            <i aria-hidden="true" />{t.live.label} · <span suppressHydrationWarning>{fill(t.live.updated, { time: updatedAt.toLocaleTimeString(locale) })}</span>
          </span>
          {toast && <span className="topo-toast" role="status">{toast}</span>}
        </div>
        {editing && <p className="topo-hint" role="note">{linkFrom ? fill(t.tools.linkFrom, { name: names.get(linkFrom) ?? "" }) : t.tools.editHint}</p>}
        {data.simulated && <p className="topo-hint synthetic" role="note">{t.simulated}</p>}
        {scene ? <Space bodies={scene.bodies} wires={scene.wires} floors={scene.floors} locale={locale} label={t.title} chosen={selected} onChoose={setSelected} /> :
        <svg ref={svg} className="topo-svg" viewBox={`${view.x} ${view.y} ${view.w} ${view.h}`} preserveAspectRatio="xMidYMid meet"
          onPointerDown={onBackgroundDown} onPointerMove={onMove} onPointerUp={onUp} role="img" aria-label={t.title}>
          <defs>
            <radialGradient id="topo-glow"><stop offset="0" stopColor="currentColor" stopOpacity=".55" /><stop offset="1" stopColor="currentColor" stopOpacity="0" /></radialGradient>
          </defs>
          {groups.filter((g) => !collapsed.has(g.id)).map((g) => {
            const b = box(g);
            return (
              <g key={g.id} className={`topo-group h-${g.health}`}>
                <rect x={b.x} y={b.y} width={b.w} height={b.h} rx="18" className="frame" />
                <text x={b.x + 14} y={b.y + 20} className="label">{fill(t.groups.network, { net: g.net })} · {fill(t.groups.devices, { n: g.members.length })}</text>
                <g className="fold" transform={`translate(${b.x + b.w - 30} ${b.y + 8})`} role="button" tabIndex={0} aria-label={`${t.groups.collapse}: ${g.net}`}
                  onPointerDown={(e) => e.stopPropagation()} onClick={() => toggleGroup(g.id, false)}
                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleGroup(g.id, false); } }}>
                  <rect width="22" height="18" rx="5" /><path d="M6 9h10" />
                </g>
              </g>
            );
          })}
          {shownLinks.map((l) => {
            const a = byId.get(l.a), b = byId.get(l.b);
            const pa = at(l.a), pb = at(l.b);
            const broken = a?.reachable === false || b?.reachable === false;
            const dim = Boolean(a && b && !visible(a) && !visible(b));
            const d = `M${pa.x} ${pa.y} L${pb.x} ${pb.y}`;
            return (
              <g key={`${l.source}-${l.target}`} className={`topo-link ${l.kind}${broken ? " broken" : ""}${dim ? " dim" : ""}`} onClick={() => onLinkClick(l)}>
                <path d={d} className="hit" />
                <path d={d} className="line" />
                {layers.flow && !broken && <path d={d} className="flow" />}
              </g>
            );
          })}
          {attacked.length > 0 && <g className="topo-attacks">
            {attacked.map((n) => {
              const p = at(n.id); const d = `M${internet.x} ${internet.y} L${p.x} ${p.y}`;
              return <g key={n.id}><path d={d} className="attack-line" />
                <circle r="4" className="attack-dot"><animateMotion dur={`${Math.max(0.7, 2.4 - n.attacks / 20)}s`} repeatCount="indefinite" path={d} /></circle></g>;
            })}
            <g transform={`translate(${internet.x} ${internet.y})`} className="topo-virtual internet">
              <circle r={R} /><path d={ICONS.internet} transform="translate(-12 -12)" />
              <text y={R + 18} textAnchor="middle">{t.internet}</text>
            </g>
          </g>}
          {engagement && (replaying || scopeShown) && <g className="topo-pentest">
            <g transform={`translate(${red.x} ${red.y})`} className="topo-virtual redteam">
              <circle r={R} /><path d={ICONS.red} transform="translate(-12 -12)" />
              <text y={R + 18} textAnchor="middle">{t.redTeam}</text>
            </g>
            {step?.probe && byId.get(step.probe) && (() => {
              const p = at(step.probe); const d = `M${red.x} ${red.y} L${p.x} ${p.y}`;
              return <g key={`${stepIndex}`}><path d={d} className="probe-line" />
                <circle r="5" className="probe-dot"><animateMotion dur={`${1.1 / speed}s`} repeatCount="indefinite" path={d} /></circle></g>;
            })()}
          </g>}
          {groups.filter((g) => collapsed.has(g.id)).map((g) => {
            const p = pos(g.head);
            const inScope = Boolean(scopeShown && g.members.some((n) => engagement?.assets.includes(n.id)));
            return (
              <g key={g.id} transform={`translate(${p.x} ${p.y})`} className={`topo-node topo-net h-${g.health}${selected === g.id ? " selected" : ""}`}
                onPointerDown={(e) => e.stopPropagation()} onClick={() => setSelected(g.id)} onDoubleClick={() => toggleGroup(g.id, true)}
                role="button" tabIndex={0} aria-label={`${fill(t.groups.network, { net: g.net })}: ${fill(t.groups.devices, { n: g.members.length })}, ${t.health[g.health]}`}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSelected(g.id); } }}>
                {bad(g.health) && <circle r={R * 2.4} className="halo" />}
                {inScope && <rect x={-R * 1.6 - 9} y={-R - 9} width={R * 3.2 + 18} height={R * 2 + 18} rx="18" className="scope-ring" />}
                <rect x={-R * 1.6} y={-R} width={R * 3.2} height={R * 2} rx="14" className="body" />
                <rect x={-R * 1.6} y={-R} width={R * 3.2} height={R * 2} rx="14" className="ring" />
                <text y="2" textAnchor="middle" className="count">{g.members.length}</text>
                <text y="15" textAnchor="middle" className="unit">{t.devices}</text>
                {g.problems > 0 && <g transform={`translate(${R * 1.6 - 2} ${-R + 2})`} className="badge"><circle r="9" /><text y="3.5" textAnchor="middle">{g.problems}</text></g>}
                <text y={R + 17} textAnchor="middle" className="name">{g.net}</text>
              </g>
            );
          })}
          {data.nodes.filter((n) => !folded(n.id)).map((n) => {
            const p = pos(n);
            const inScope = Boolean(scopeShown && engagement?.assets.includes(n.id));
            const found = engagement?.findings.filter((f) => f.asset_id === n.id && (!replaying || shownFindings.has(f.id))) ?? [];
            const troubledNode = n.health === "critical" || n.health === "down";
            return (
              <g key={n.id} transform={`translate(${p.x} ${p.y})`} className={`topo-node h-${n.health}${selected === n.id ? " selected" : ""}${linkFrom === n.id ? " linking" : ""}${visible(n) ? "" : " dim"}`}
                onPointerDown={(e) => onNodeDown(e, n)} onPointerUp={onUp} role="button" tabIndex={0} aria-label={`${n.name} ${n.address}: ${t.health[n.health]}`}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setSelected(n.id); } }}>
                {troubledNode && <circle r={R * 2.2} className="halo" />}
                {inScope && <circle r={R + 10} className="scope-ring" />}
                <circle r={R} className="body" />
                <circle r={R} className="ring" />
                <path d={ICONS[n.kind]} transform="translate(-12 -12)" className="glyph" />
                {n.problems.length > 0 && <g transform={`translate(${R * 0.75} ${-R * 0.75})`} className="badge"><circle r="9" /><text y="3.5" textAnchor="middle">{n.problems.length}</text></g>}
                {found.map((f, i) => <circle key={f.id} cx={-R - 6} cy={-R + 8 + i * 9} r="4" className={`finding sev-${f.severity}`} />)}
                {layers.labels && <><text y={R + 17} textAnchor="middle" className="name">{n.name}</text>
                  <text y={R + 31} textAnchor="middle" className="addr">{n.address}</text></>}
              </g>
            );
          })}
        </svg>}

        {/* Pentest: stages, caption and controls under the map */}
        <div className="topo-pentest-bar">
          <h2>{t.pentest.title}{engagement && <span className="chip">{engagement.ref} · {t.pentest.states[engagement.state]}</span>}</h2>
          {!engagement ? <div className="pt-none"><p className="muted small">{t.pentest.none} {t.pentest.how}</p>
            <Link className="btn small primary" href={`/${locale}/pentest`}>{t.pentest.center} →</Link>
            <button type="button" className="btn small" onClick={startSample}>{t.pentest.sample}</button></div> : <>
            <ol className="pt-stages" role="list">
              {(["auth", "scope", "testing", "findings", "report"] as const).map((s, i) => (
                <li key={s} className={step ? (i < step.stage ? "done" : i === step.stage ? "now" : "") : ""}>{t.pentest.stages[s]}</li>
              ))}
            </ol>
            <p className="pt-caption" aria-live="polite">{step ? step.text : engagement.title}</p>
            <div className="pt-controls">
              <button type="button" className="btn small primary" onClick={() => {
                if (playing) { setPlaying(false); return; }
                if (stepIndex >= steps.length - 1) setStepIndex(-1);
                setPlaying(true); if (stepIndex < 0 || stepIndex >= steps.length - 1) setStepIndex(0);
              }}>{playing ? t.pentest.pause : stepIndex >= steps.length - 1 && stepIndex >= 0 ? t.pentest.replay : t.pentest.play}</button>
              <label className="small">{t.pentest.speed} <select value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
                {[0.5, 1, 2, 4].map((s) => <option key={s} value={s}>{s}×</option>)}</select></label>
              <progress max={Math.max(steps.length, 1)} value={stepIndex + 1} aria-label={t.pentest.title} />
              <span className="muted small">{sample && engagement === sample ? t.pentest.sampleNote : t.pentest.honest}</span>
              {sample && engagement === sample && <button type="button" className="btn small" onClick={() => { setSample(null); setPlaying(false); setStepIndex(-1); }}>✕</button>}
            </div>
          </>}
        </div>
      </section>

      {/* Right: the selected device and its problems */}
      <aside className="topo-side topo-right" aria-label={current?.name ?? t.selectHint}>
        {currentGroup ? (
          <section className={`topo-card topo-detail h-${currentGroup.health}`}>
            <header><span className={`topo-chip h-${currentGroup.health}`}>{t.groups.worst}: {t.health[currentGroup.health]}</span>
              <h2>{fill(t.groups.network, { net: currentGroup.net })}</h2></header>
            <p className="muted small">{fill(t.groups.devices, { n: currentGroup.members.length })}</p>
            {collapsed.has(currentGroup.id) && <button type="button" className="btn small primary" onClick={() => toggleGroup(currentGroup.id, true)}>{t.groups.expand}</button>}
            <h3>{t.groups.members}</h3>
            <ul className="topo-neighbours" role="list">{[...currentGroup.members].sort((a, b) => rank(a.health) - rank(b.health)).map((n) => (
              <li key={n.id}><button type="button" onClick={() => focus(n)}><i className={`dot h-${n.health}`} aria-hidden="true" />{n.name}<small>{n.address}</small></button></li>
            ))}</ul>
          </section>
        ) : !current ? <section className="topo-card"><p className="muted">{t.selectHint}</p></section> : (
          <section className={`topo-card topo-detail h-${current.health}`}>
            <header><span className={`topo-chip h-${current.health}`}>{t.health[current.health]}</span><h2>{current.name}</h2></header>
            <dl className="topo-kv">
              <div><dt>{t.details.address}</dt><dd><code>{current.address}</code></dd></div>
              <div><dt>{t.details.kind}</dt><dd>{t.kinds[current.kind]}</dd></div>
              <div><dt>{t.details.latency}</dt><dd>{current.latency_ms === null ? "—" : `${current.latency_ms} ms`}</dd></div>
              <div><dt>{t.details.lastCheck}</dt><dd suppressHydrationWarning>{current.observed_at ? new Date(current.observed_at).toLocaleString(locale) : t.details.never}</dd></div>
            </dl>
            {current.pentest.length > 0 && <p className="topo-chip pentest">{t.details.pentest}</p>}
            <h3>{t.details.problems}</h3>
            {current.problems.length === 0 ? <p className="all-clear small"><span aria-hidden="true">✓</span> {t.details.none}</p> : (
              <ul className="topo-problems" role="list">{current.problems.map((p, i) => (
                <li key={`${p.kind}-${p.id ?? i}`} className={`sev-${p.severity}`}>
                  <span className="kind">{p.kind === "alert" ? t.problem.alertKind : t.problem[p.kind]}{p.ref ? ` · ${p.ref}` : ""}{p.overdue ? ` · ${t.problem.overdue}` : ""}</span>
                  <b>{p.kind === "alert" ? t.problem.alert : p.kind === "attack" ? fill(t.problem.attackLine, { count: p.count ?? 0, source: p.source ?? "—" }) : p.title}</b>
                  {p.kind === "attack" && p.title && <small>{p.title}</small>}
                  {p.kind === "alert"
                    ? <ScopedLink locale={locale} target="monitoring" reference={p.id ? alertRefs[p.id] : undefined}>{t.open} →</ScopedLink>
                    : <Link href={"/" + locale + (p.kind === "incident" ? "/incidents/" + p.id : p.kind === "vulnerability" ? "/vulnerabilities?open=" + p.id : "/siem")}>{t.open} →</Link>}
                </li>
              ))}</ul>
            )}
            {neighbours.length > 0 && <><h3>{t.details.connected}</h3>
              <ul className="topo-neighbours" role="list">{neighbours.map((n) => (
                <li key={n.id}><button type="button" onClick={() => focus(n)}><i className={`dot h-${n.health}`} aria-hidden="true" />{n.name}<small>{n.address}</small></button></li>
              ))}</ul></>}
          </section>
        )}
      </aside>
    </div>
  );
}
