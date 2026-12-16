"use client";

import { useMemo, useRef, useState } from "react";
import { DeviceIcon, drawCaption, drawDevice, toKind, vendorName, type DeviceKind } from "./device-icons";
import type { LiveCopy } from "./live-copy";
import { prefersReducedMotion, useCanvas, useFullscreen, useMounted, usePoll } from "./live-hooks";

type DeviceState = "up" | "down" | "stale" | "unknown";
export type SystemFeed = {
  observed_at: string;
  collectors: { id: string; name: string; state: string; alive: boolean; last_seen: string | null; per_minute: number }[];
  devices: { id: string; name: string; kind: string; ip: string; simulated: boolean; vendor: string | null; sys_name: string | null; state: DeviceState; latency_ms: number | null; observed_at: string | null; via: string | null }[];
  sources: { id: string; name: string; asset_id: string | null; enabled: boolean; last_seen: string | null; per_minute: number; alive: boolean }[];
  server_per_minute: number;
  edge: { per_minute: number; attacks_per_minute: number };
  totals: { devices: number; up: number; down: number; stale: number; unknown: number; channels_alive: number; channels: number };
};

type NodeKind = "core" | "internet" | "collector" | "device" | "source";
type MapNode = { id: string; kind: NodeKind; label: string; x: number; y: number; state: DeviceState | "alive" | "dead"; shape: string; vendor?: string | null; detail: string[] };
type Channel = { from: string; to: string; type: "probe" | "logs" | "heartbeat" | "edge"; alive: boolean; warn?: boolean; idle?: boolean; perMinute: number; danger?: number };
type Particle = { channel: number; born: number; danger: boolean };

const COLORS = { probe: "#38bdf8", logs: "#2fe3c4", heartbeat: "#a78bfa", edge: "#fbbf24", down: "#ff4d5e", stale: "#f59e0b", unknown: "#64748b" };
const STATE_COLOR: Record<string, string> = { up: "#34d399", alive: "#a78bfa", down: "#ff4d5e", dead: "#ff4d5e", stale: "#f59e0b", unknown: "#64748b" };
const TRAVEL_MS = 1500;
const height = (width: number, full: boolean) => full ? window.innerHeight - 140 : Math.max(320, Math.min(480, width * 0.46));
// Plain digits: Node and browsers disagree on some locales' decimal format, which would break hydration.
const rate = (n: number) => String(Math.round(n * 10) / 10);

function layout(feed: SystemFeed, t: LiveCopy["system"], width: number, h: number, when: (iso: string | null) => string) {
  const cx = width / 2, cy = h * 0.54;
  const rx = width * 0.42, ry = h * 0.36;
  const nodes: MapNode[] = [{ id: "core", kind: "core", label: t.core, x: cx, y: cy, state: "alive", shape: "core", detail: [] }];
  nodes.push({ id: "internet", kind: "internet", label: t.internet, x: cx, y: h * 0.08, state: feed.edge.per_minute > 0 ? "alive" : "unknown", shape: "cloud", detail: [] });
  const channels: Channel[] = [];
  // Devices sit on the outer ellipse grouped by the collector that checks them; sources without a device join them.
  const groups = new Map<string, SystemFeed["devices"]>();
  // Devices never checked hang directly off Nazar on a grey dotted line: nothing watches them yet.
  for (const d of feed.devices) {
    const key = d.via ?? (d.observed_at ? "server" : "none");
    groups.set(key, [...(groups.get(key) ?? []), d]);
  }
  const loose = feed.sources.filter((s) => !s.asset_id || !feed.devices.some((d) => d.id === s.asset_id));
  const ring = [...groups.entries()].flatMap(([via, list]) => list.map((d) => ({ via, device: d }))) as { via: string; device?: SystemFeed["devices"][number]; source?: SystemFeed["sources"][number] }[];
  ring.push(...loose.map((source) => ({ via: "logs", source })));
  const start = Math.PI * 0.62, span = Math.PI * 1.76; // leave the top free for the Internet link
  const angles = new Map<string, number[]>();
  ring.forEach((item, index) => {
    const angle = start + (ring.length === 1 ? span / 2 : (span * index) / (ring.length - 1));
    const x = cx + rx * Math.cos(angle), y = cy + ry * Math.sin(angle);
    angles.set(item.via, [...(angles.get(item.via) ?? []), angle]);
    if (item.device) {
      const d = item.device;
      nodes.push({ id: d.id, kind: "device", label: d.name, x, y, state: d.state, shape: d.kind, vendor: d.vendor,
        detail: [d.ip, vendorName(d.vendor) ?? "", d.sys_name && d.sys_name !== d.name ? d.sys_name : "", t.state[d.state], d.latency_ms !== null && d.state === "up" ? `${t.latency} ${d.latency_ms} ms` : "", `${t.lastSeen} ${when(d.observed_at)}`] });
    } else if (item.source) {
      const s = item.source;
      nodes.push({ id: "src-" + s.id, kind: "source", label: s.name, x, y, state: s.alive ? "alive" : "dead", shape: "source",
        detail: [t.source, `${s.per_minute}/min`, `${t.lastSeen} ${when(s.last_seen)}`] });
      channels.push({ from: "src-" + s.id, to: "core", type: "logs", alive: s.alive, perMinute: s.per_minute });
    }
  });
  // Collectors sit on the inner ellipse, at the middle of the devices they check.
  const midAngle = (list: number[] | undefined, fallback: number) => list?.length ? list.reduce((a, b) => a + b, 0) / list.length : fallback;
  const hubs = [...feed.collectors.map((c) => ({ id: c.id, name: c.name, alive: c.alive, perMinute: c.per_minute, detail: [t.collector, `${c.per_minute}/min`, `${t.lastSeen} ${when(c.last_seen)}`] }))];
  if (groups.has("server")) hubs.push({ id: "server", name: t.server, alive: feed.server_per_minute > 0, perMinute: feed.server_per_minute, detail: [t.server, `${feed.server_per_minute}/min`] });
  hubs.forEach((hub, index) => {
    const angle = midAngle(angles.get(hub.id), start + (span * (index + 0.5)) / Math.max(1, hubs.length));
    nodes.push({ id: hub.id, kind: "collector", label: hub.name, x: cx + rx * 0.48 * Math.cos(angle), y: cy + ry * 0.5 * Math.sin(angle), state: hub.alive ? "alive" : "dead", shape: "collector", detail: hub.detail });
    channels.push({ from: hub.id, to: "core", type: "heartbeat", alive: hub.alive, perMinute: hub.perMinute });
  });
  for (const d of feed.devices) {
    const via = d.via ?? (d.observed_at ? "server" : "core");
    // A probe goes out from the collector and its answer comes back; a silent collector means silent devices.
    channels.push({ from: via, to: d.id, type: "probe", alive: d.state === "up", warn: d.state === "stale", idle: d.state === "unknown",
      perMinute: d.state === "up" ? 1 : 0 });
  }
  for (const s of feed.sources) {
    if (s.asset_id && feed.devices.some((d) => d.id === s.asset_id)) channels.push({ from: s.asset_id, to: "core", type: "logs", alive: s.alive, perMinute: s.per_minute });
  }
  const edgeTargets = feed.devices.filter((d) => d.kind === "firewall");
  const edgeShare = feed.edge.per_minute / Math.max(1, edgeTargets.length);
  const danger = feed.edge.per_minute ? feed.edge.attacks_per_minute / feed.edge.per_minute : 0;
  if (edgeTargets.length) for (const d of edgeTargets) channels.push({ from: "internet", to: d.id, type: "edge", alive: feed.edge.per_minute > 0, warn: !feed.edge.per_minute, perMinute: edgeShare, danger });
  else channels.push({ from: "internet", to: "core", type: "edge", alive: feed.edge.per_minute > 0, warn: !feed.edge.per_minute, perMinute: feed.edge.per_minute, danger });
  return { nodes, channels };
}

export function SystemMap({ locale, initial, t, common }: { locale: string; initial: SystemFeed; t: LiveCopy["system"]; common: LiveCopy["common"] }) {
  const frame = useRef<HTMLDivElement>(null);
  const { data: feed, failed } = usePoll<SystemFeed>("/api/live/system", initial, 10000);
  const { on: full, toggle } = useFullscreen(frame);
  const mounted = useMounted();
  const [hover, setHover] = useState<MapNode | null>(null);
  const particles = useRef<Particle[]>([]);
  const nextSpawn = useRef<number[]>([]);
  const placed = useRef<{ nodes: MapNode[]; channels: Channel[] }>({ nodes: [], channels: [] });
  const ago = useMemo(() => {
    const format = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
    return (iso: string | null) => {
      if (!iso) return t.never;
      if (!mounted) return "";
      const minutes = Math.round((new Date(iso).getTime() - Date.now()) / 60000);
      return Math.abs(minutes) < 60 ? format.format(minutes, "minute") : Math.abs(minutes) < 2880 ? format.format(Math.round(minutes / 60), "hour") : format.format(Math.round(minutes / 1440), "day");
    };
  }, [locale, mounted, t.never]);

  const { canvas, box } = useCanvas(height, (c, width, h, time) => {
    const { nodes, channels } = layout(feed, t, width, h, ago);
    placed.current = { nodes, channels };
    const at = new Map(nodes.map((n) => [n.id, n]));
    const reduced = prefersReducedMotion();
    c.clearRect(0, 0, width, h);
    const glow = c.createRadialGradient(width / 2, h * 0.54, 10, width / 2, h * 0.54, Math.max(width, h) * 0.6);
    glow.addColorStop(0, "#0d2238"); glow.addColorStop(1, "#050b16");
    c.fillStyle = glow; c.fillRect(0, 0, width, h);
    c.strokeStyle = "rgba(80,130,190,0.07)"; c.lineWidth = 1;
    for (let x = 0; x < width; x += 32) { c.beginPath(); c.moveTo(x, 0); c.lineTo(x, h); c.stroke(); }
    for (let y = 0; y < h; y += 32) { c.beginPath(); c.moveTo(0, y); c.lineTo(width, y); c.stroke(); }

    // Channels: a curve each, coloured by type; a dead channel is a red dashed line with nothing moving on it.
    const curve = (a: MapNode, b: MapNode, bend: number) => {
      const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
      const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
      return { a, b, qx: mx - (dy / len) * len * bend, qy: my + (dx / len) * len * bend };
    };
    const point = (k: ReturnType<typeof curve>, p: number) => ({
      x: (1 - p) ** 2 * k.a.x + 2 * (1 - p) * p * k.qx + p ** 2 * k.b.x,
      y: (1 - p) ** 2 * k.a.y + 2 * (1 - p) * p * k.qy + p ** 2 * k.b.y,
    });
    const curves = channels.map((ch) => {
      const a = at.get(ch.from), b = at.get(ch.to);
      return a && b ? curve(a, b, ch.type === "logs" ? 0.12 : ch.type === "edge" ? -0.08 : 0.04) : null;
    });
    channels.forEach((ch, i) => {
      const k = curves[i];
      if (!k) return;
      c.beginPath(); c.moveTo(k.a.x, k.a.y); c.quadraticCurveTo(k.qx, k.qy, k.b.x, k.b.y);
      const color = ch.alive ? COLORS[ch.type] : ch.idle ? COLORS.unknown : ch.warn ? COLORS.stale : COLORS.down;
      c.strokeStyle = color; c.globalAlpha = ch.alive ? 0.32 : 0.55; c.lineWidth = ch.type === "probe" ? 1 : 1.8;
      c.setLineDash(ch.alive ? [] : ch.warn || ch.idle ? [2, 5] : [6, 5]); c.stroke(); c.setLineDash([]); c.globalAlpha = 1;
      // Spawn: steady flow proportional to the measured rate; an alive channel always shows a slow heartbeat.
      if (ch.alive && !reduced) {
        // Busier channels carry denser traffic; even a quiet live channel keeps a visible pulse.
        const every = ch.type === "probe" ? 1100 : Math.max(140, Math.min(1300, 60000 / Math.max(ch.perMinute, 1)));
        if ((nextSpawn.current[i] ?? 0) < time) {
          particles.current.push({ channel: i, born: time, danger: Math.random() < (ch.danger ?? 0) });
          nextSpawn.current[i] = time + every * (0.7 + Math.random() * 0.6);
        }
      }
    });
    if (particles.current.length > 900) particles.current = particles.current.slice(-900);
    particles.current = particles.current.filter((p) => {
      const k = curves[p.channel], ch = channels[p.channel];
      if (!k || !ch) return false;
      const progress = (time - p.born) / (ch.type === "probe" ? TRAVEL_MS * 0.8 : TRAVEL_MS);
      if (progress > 1) return false;
      const color = p.danger ? COLORS.down : COLORS[ch.type];
      for (let tail = 0; tail < 4; tail++) {
        const q = point(k, Math.max(0, progress - tail * 0.03));
        c.beginPath(); c.arc(q.x, q.y, (ch.type === "probe" ? 1.6 : 2.3) - tail * 0.35, 0, Math.PI * 2);
        c.fillStyle = color; c.globalAlpha = 1 - tail * 0.25; c.fill();
      }
      c.globalAlpha = 1;
      return true;
    });

    // Nodes: a picture of each device, its state as ring and dot, its name and vendor underneath.
    const small = width < 560;
    const labels = nodes.length <= 48;
    for (const n of nodes) {
      const color = STATE_COLOR[n.state] ?? "#94a3b8";
      if (n.kind === "core") {
        const pulse = reduced ? 0.5 : (time % 2400) / 2400;
        const size = small ? 38 : 46;
        c.beginPath(); c.arc(n.x, n.y, size * 0.6 + pulse * 24, 0, Math.PI * 2); c.strokeStyle = `rgba(61,219,194,${0.6 * (1 - pulse)})`; c.lineWidth = 2; c.stroke();
        c.shadowColor = "#3ddbc2"; c.shadowBlur = 18;
        drawDevice(c, "nazar", n.x, n.y, size, "#3ddbc2", { fill: "#0b2a33", icon: "#3ddbc2" });
        c.shadowBlur = 0;
        c.font = "800 13px system-ui, sans-serif"; c.textAlign = "center"; c.fillStyle = "#d9f7f1"; c.fillText(n.label, n.x, n.y + size / 2 + 16);
        continue;
      }
      if (n.kind === "internet") {
        const live = n.state === "alive";
        drawDevice(c, "internet", n.x, n.y, small ? 30 : 36, live ? COLORS.edge : COLORS.unknown, { icon: live ? "#fde68a" : "#94a3b8" });
        c.font = "700 12px system-ui, sans-serif"; c.textAlign = "left"; c.fillStyle = "#e5edf7"; c.fillText(n.label, n.x + (small ? 20 : 24), n.y + 4);
        continue;
      }
      const kind: DeviceKind = n.kind === "collector" ? "collector" : n.kind === "source" ? "source" : toKind(n.shape);
      const size = (n.kind === "collector" ? 36 : 32) * (small ? 0.75 : 1);
      if ((n.state === "down" || n.state === "dead") && !reduced) {
        const pulse = (time % 1400) / 1400;
        c.beginPath(); c.arc(n.x, n.y, size * 0.6 + pulse * 14, 0, Math.PI * 2); c.strokeStyle = `rgba(255,77,94,${1 - pulse})`; c.lineWidth = 1.5; c.stroke();
      }
      drawDevice(c, kind, n.x, n.y, size, n.kind === "collector" ? (n.state === "alive" ? "#a78bfa" : COLORS.down) : color, {
        dot: n.kind === "device" ? color : undefined, dashed: n.state === "unknown",
        icon: n.state === "unknown" ? "#8090a6" : n.kind === "collector" ? "#ddd3ff" : "#e6eef9",
      });
      if (labels || hover?.id === n.id) drawCaption(c, n.x, n.y + size / 2 + 13, n.label, n.vendor ?? null, small ? 11 : 16);
    }
  });

  const onMove = (event: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    const x = event.clientX - rect.left, y = event.clientY - rect.top;
    const near = placed.current.nodes.find((n) => n.kind !== "core" && Math.hypot(n.x - x, n.y - y) < 16) ?? null;
    setHover((current) => (current?.id === near?.id ? current : near));
  };
  const k = feed.totals;
  const logs = feed.sources.reduce((sum, s) => sum + s.per_minute, 0);
  const empty = !feed.devices.length && !feed.sources.length && !feed.collectors.length;
  return (
    <section ref={frame} className={`live-map system-map${full ? " is-full" : ""}`} aria-labelledby="system-map-title">
      <header className="live-map-head">
        <div><h2 id="system-map-title">{t.title}</h2><p>{t.subtitle}</p></div>
        <div className="live-map-tools">
          <span className="live-badge"><span className="dot" aria-hidden="true" />{common.live}</span>
          <button type="button" className="chip" onClick={toggle}>{full ? common.exitFullscreen : common.fullscreen}</button>
        </div>
      </header>
      {failed && <p className="map-note" role="status">{common.error}</p>}
      <div ref={box} className="live-map-canvas">
        <canvas ref={canvas} onPointerMove={onMove} onPointerLeave={() => setHover(null)}
          role="img" aria-label={`${t.title}: ${k.up}/${k.devices} ${t.kpi.up.toLowerCase()}, ${k.channels_alive}/${k.channels} ${t.kpi.channels.toLowerCase()}`} />
        {hover && (
          <div className="map-tip" style={{ left: hover.x, top: hover.y }} role="status">
            <strong>{hover.label}</strong>
            {hover.detail.filter(Boolean).map((line) => <span key={line}>{line}</span>)}
          </div>
        )}
        {empty && <p className="map-empty-over">{t.empty}</p>}
      </div>
      <ul className="map-legend" aria-label={t.title}>
        {(["server", "router", "switch", "firewall", "vm", "other", "collector", "source"] as const).map((kind) => (
          <li key={kind} className="icon"><DeviceIcon kind={kind} size={16} />{t.kinds[kind]}</li>
        ))}
      </ul>
      <ul className="map-legend" aria-label={t.legend.probe}>
        {(["probe", "logs", "heartbeat", "edge"] as const).map((type) => <li key={type}><span style={{ background: COLORS[type] }} />{t.legend[type]}</li>)}
        <li><span className="dashed" />{t.legend.down}</li>
        <li><span className="dot-ok" />{t.state.up}</li>
        <li><span className="dot-bad" />{t.state.down}</li>
      </ul>
      <dl className="map-counters">
        <div><dt>{t.kpi.devices}</dt><dd>{k.devices}</dd></div>
        <div className="ok"><dt>{t.kpi.up}</dt><dd>{k.up}</dd></div>
        <div className="bad"><dt>{t.kpi.down}</dt><dd>{k.down}</dd></div>
        <div className="warn"><dt>{t.kpi.silent}</dt><dd>{k.stale + k.unknown}</dd></div>
        <div><dt>{t.kpi.channels}</dt><dd>{k.channels_alive}/{k.channels}</dd></div>
        <div className="logs"><dt>{t.kpi.logs}</dt><dd>{rate(logs)}{common.perMinute}</dd></div>
        <div className="edge"><dt>{t.kpi.edge}</dt><dd>{rate(feed.edge.per_minute)}{common.perMinute}</dd></div>
      </dl>
      <p className="map-foot">{t.note}</p>
    </section>
  );
}
