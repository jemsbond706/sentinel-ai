"use client";

import Link from "next/link";
import { useRef, useState } from "react";
import { DeviceIcon, drawDevice, toKind, vendorName, VENDOR_COLORS } from "./device-icons";
import type { LiveCopy } from "./live-copy";
import { prefersReducedMotion, useCanvas, useFullscreen, usePoll } from "./live-hooks";

type Severity = "critical" | "high" | "medium" | "low" | "info";
export type RedTarget = {
  id: string; name: string; kind: string; ip: string; vendor: string | null; in_scope: boolean; last_tested: string | null;
  days_since_test: number | null; active: boolean; findings: Record<Severity, number>; worst: Severity | null; device: string;
};
export type RedFeed = {
  observed_at: string; targets: RedTarget[]; hostnames: string[];
  totals: { assets: number; in_scope: number; out_of_scope: number; tested_90d: number; never_tested: number;
    active_engagements: number; web_scans_30d: number; web_scans_running: number; scopes: number; findings: Record<Severity, number> };
};

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR: Record<Severity, string> = { critical: "#ff2d55", high: "#ff7a1a", medium: "#ffd23f", low: "#7dd3fc", info: "#c4b5fd" };
const KINDS = ["firewall", "router", "switch", "server", "vm", "other", "hostname"] as const;
const SWEEP_MS = 5200;
const height = (width: number, full: boolean) => full ? window.innerHeight - 140 : Math.max(400, Math.min(720, width * 0.74));

function hash(text: string) {
  let h = 2166136261;
  for (const ch of text) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
  return ((h >>> 0) % 10000) / 10000;
}

/** Ring 0-3 inside the scope by how long ago the target was tested; ring 4 is outside the scope. */
function ringOf(t: RedTarget) {
  if (!t.in_scope) return 4;
  const d = t.days_since_test;
  return d === null ? 3 : d <= 7 ? 0 : d <= 30 ? 1 : d <= 90 ? 2 : 3;
}

type Blip = { id: string; label: string; kind: string; vendor: string | null; x: number; y: number; angle: number; color: string; hollow: boolean; outside: boolean; active: boolean; target?: RedTarget };

export function RedRadar({ locale, initial, t, common }: { locale: string; initial: RedFeed; t: LiveCopy["red"]; common: LiveCopy["common"] }) {
  const frame = useRef<HTMLDivElement>(null);
  const { data: feed, failed } = usePoll<RedFeed>("/api/live/red", initial, 15000);
  const { on: full, toggle } = useFullscreen(frame);
  const [hover, setHover] = useState<Blip | null>(null);
  const placed = useRef<Blip[]>([]);
  const layout = useRef<{ feed: RedFeed; width: number; h: number; blips: Blip[] } | null>(null);

  const { canvas, box } = useCanvas(height, (c, width, h, time) => {
    const cx = width / 2, cy = h / 2;
    const outer = Math.min(width * 0.42, h * 0.41);
    const radius = outer * 0.84; // the scope edge; outside it lies what is not authorized
    const reduced = prefersReducedMotion();
    const sweep = reduced ? -Math.PI / 2 : ((time % SWEEP_MS) / SWEEP_MS) * Math.PI * 2 - Math.PI / 2;
    c.clearRect(0, 0, width, h);
    const bg = c.createRadialGradient(cx, cy, 0, cx, cy, Math.max(width, h) * 0.7);
    bg.addColorStop(0, "#2a0710"); bg.addColorStop(0.55, "#12040a"); bg.addColorStop(1, "#070205");
    c.fillStyle = bg; c.fillRect(0, 0, width, h);

    // Sectors by asset kind, rings by days since the last test.
    c.save(); c.translate(cx, cy);
    for (let i = 1; i <= 4; i++) {
      c.beginPath(); c.arc(0, 0, (radius * i) / 4, 0, Math.PI * 2);
      c.strokeStyle = i === 4 ? "rgba(255,70,90,0.55)" : "rgba(255,70,90,0.22)"; c.lineWidth = i === 4 ? 1.6 : 1; c.stroke();
      // Ring labels sit on a quiet diagonal, away from the sector names.
      const la = -Math.PI * 0.62, lr = (radius * i) / 4 - 4;
      c.font = "600 10px ui-monospace, monospace"; c.fillStyle = "rgba(255,150,160,0.75)"; c.textAlign = "right";
      c.fillText(t.rings[i - 1], Math.cos(la) * lr, Math.sin(la) * lr);
    }
    c.beginPath(); c.arc(0, 0, outer, 0, Math.PI * 2); c.setLineDash([3, 6]); c.strokeStyle = "rgba(160,160,170,0.35)"; c.stroke(); c.setLineDash([]);
    KINDS.forEach((kind, i) => {
      const a = (i / KINDS.length) * Math.PI * 2 - Math.PI / 2;
      c.beginPath(); c.moveTo(0, 0); c.lineTo(Math.cos(a) * outer, Math.sin(a) * outer); c.strokeStyle = "rgba(255,70,90,0.12)"; c.stroke();
      const mid = a + Math.PI / KINDS.length;
      c.font = "700 10px system-ui, sans-serif"; c.textAlign = "center"; c.fillStyle = "rgba(255,190,195,0.75)";
      // Sector names sit outside the radar, where no target can cover them.
      const lx = Math.cos(mid) * (outer + 16), ly = Math.sin(mid) * (outer + 16);
      c.textAlign = Math.abs(Math.cos(mid)) < 0.25 ? "center" : Math.cos(mid) > 0 ? "left" : "right";
      c.fillText(t.kinds[kind].toUpperCase(), lx, ly + 4);
    });
    // Sweep beam with a fading tail.
    for (let i = 0; i < 28; i++) {
      const a = sweep - i * 0.022;
      c.beginPath(); c.moveTo(0, 0); c.arc(0, 0, radius, a - 0.022, a);
      c.fillStyle = `rgba(255,45,85,${0.22 * (1 - i / 28)})`; c.fill();
    }
    c.beginPath(); c.moveTo(0, 0); c.lineTo(Math.cos(sweep) * radius, Math.sin(sweep) * radius); c.strokeStyle = "rgba(255,90,110,0.9)"; c.lineWidth = 1.5; c.stroke();
    c.restore();

    // Blips. Their layout (with the O(n²) spreading below) changes only with the data or the canvas size, so it is
    // computed once per feed and size, not on every animation frame.
    let blips: Blip[];
    const cached = layout.current;
    if (cached && cached.feed === feed && cached.width === width && cached.h === h) {
      blips = cached.blips;
    } else {
      blips = [];
      const place = (id: string, kind: string, ring: number) => {
        const sector = Math.max(0, KINDS.indexOf(kind as (typeof KINDS)[number]));
        const width_ = (Math.PI * 2) / KINDS.length;
        const angle = sector * width_ - Math.PI / 2 + width_ * (0.12 + 0.76 * hash(id));
        const inner = ring === 4 ? radius * 1.04 : Math.max(radius * 0.14, (radius * ring) / 4 + 8);
        const outerR = ring === 4 ? outer - 6 : (radius * (ring + 1)) / 4 - 8;
        const r = inner + (outerR - inner) * hash(id + "r");
        return { angle, x: cx + Math.cos(angle) * r, y: cy + Math.sin(angle) * r };
      };
      for (const target of feed.targets) {
        const ring = ringOf(target);
        const p = place(target.id, ["firewall", "router", "switch", "server", "vm"].includes(target.kind) ? target.kind : "other", ring);
        blips.push({ id: target.id, label: target.name, kind: target.kind, vendor: target.vendor, ...p, outside: ring === 4, active: target.active, target,
          color: target.worst ? SEV_COLOR[target.worst] : ring === 4 ? "#8b8b95" : "#ffd5da", hollow: target.last_tested === null });
      }
      for (const name of feed.hostnames) {
        blips.push({ id: "h-" + name, label: name, kind: "hostname", vendor: null, ...place(name, "hostname", 3), outside: false, active: false, color: "#ffd5da", hollow: true });
      }
      // Spread blips that would sit on top of each other along their ring, so every target stays readable.
      for (let pass = 0; pass < 10; pass++) {
        for (let i = 0; i < blips.length; i++) for (let j = i + 1; j < blips.length; j++) {
          const a = blips[i], b = blips[j];
          if (Math.hypot(a.x - b.x, a.y - b.y) > 40) continue;
          for (const [blip, dir] of [[a, -1], [b, 1]] as const) {
            const r = Math.hypot(blip.x - cx, blip.y - cy);
            blip.angle += dir * (16 / Math.max(r, 20));
            blip.x = cx + Math.cos(blip.angle) * r; blip.y = cy + Math.sin(blip.angle) * r;
          }
        }
      }
      layout.current = { feed, width, h, blips };
    }
    placed.current = blips;
    for (const b of blips) {
      // Like a real radar, a blip flares when the beam passes and fades until the next turn.
      const behind = ((sweep - b.angle) % (Math.PI * 2) + Math.PI * 2) % (Math.PI * 2);
      const glow = b.outside ? 0.35 : reduced ? 0.9 : Math.max(0.28, 1 - behind / (Math.PI * 1.6));
      c.globalAlpha = glow;
      // Each target is a small picture of the device; its frame takes the colour of the worst finding.
      const size = (width < 560 ? 17 : 21) + (b.target?.worst === "critical" ? 3 : 0);
      if (!b.hollow && !b.outside) { c.shadowColor = b.color; c.shadowBlur = 14 * glow; }
      drawDevice(c, b.kind === "hostname" ? "hostname" : toKind(b.kind), b.x, b.y, size, b.color, {
        fill: b.outside ? "#141418" : "#22060d", icon: b.outside ? "#8b8b95" : "#ffe3e7", dashed: b.hollow, alpha: glow });
      c.shadowBlur = 0; c.globalAlpha = glow;
      if (b.active) {
        const s = 16 + (reduced ? 0 : Math.sin(time / 260) * 2);
        c.strokeStyle = "#ff2d55"; c.lineWidth = 1.6; c.globalAlpha = 1;
        for (const [dx, dy] of [[-1, -1], [1, -1], [1, 1], [-1, 1]]) {
          c.beginPath(); c.moveTo(b.x + dx * s, b.y + dy * (s - 4)); c.lineTo(b.x + dx * s, b.y + dy * s); c.lineTo(b.x + dx * (s - 4), b.y + dy * s); c.stroke();
        }
      }
      if (blips.length <= 40 || hover?.id === b.id) {
        // Labels point away from the centre, so neighbours on opposite sides never cover each other.
        const left = b.x < cx;
        c.font = "500 10.5px ui-monospace, monospace"; c.textAlign = left ? "right" : "left"; c.fillStyle = b.outside ? "rgba(170,170,180,0.8)" : "rgba(255,220,224,0.92)";
        c.globalAlpha = Math.max(glow, 0.6); const max = width < 560 ? 11 : 18;
        c.fillText(b.label.length > max ? b.label.slice(0, max - 1) + "…" : b.label, b.x + (left ? -15 : 15), b.y + (b.vendor ? -1 : 3.5));
        if (b.vendor) {
          c.font = "800 9px system-ui, sans-serif"; c.fillStyle = b.outside ? "#8b8b95" : VENDOR_COLORS[b.vendor] ?? "#ffb3bd";
          c.fillText((vendorName(b.vendor) ?? "").toUpperCase(), b.x + (left ? -15 : 15), b.y + 10);
        }
      }
      c.globalAlpha = 1;
    }
    // Operator at the centre.
    c.beginPath(); c.arc(cx, cy, 11, 0, Math.PI * 2); c.fillStyle = "#3b0a14"; c.fill(); c.strokeStyle = "#ff2d55"; c.lineWidth = 2; c.stroke();
    c.beginPath(); c.arc(cx, cy, 4, 0, Math.PI * 2); c.fillStyle = "#ff2d55"; c.fill();
    c.font = "800 11px system-ui, sans-serif"; c.textAlign = "center"; c.fillStyle = "#ffd5da"; c.fillText(t.operator.toUpperCase(), cx, cy - 18);
    c.font = "700 10px system-ui, sans-serif"; c.fillStyle = "rgba(190,190,200,0.75)"; c.fillText(t.outside.toUpperCase(), cx, cy + outer - 6);
  });

  const onMove = (event: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    const x = event.clientX - rect.left, y = event.clientY - rect.top;
    const near = placed.current.find((b) => Math.hypot(b.x - x, b.y - y) < 12) ?? null;
    setHover((current) => (current?.id === near?.id ? current : near));
  };
  const when = (target: RedTarget) => target.days_since_test === null ? t.neverTested : target.days_since_test === 0 ? t.today : t.daysAgo.replace("{d}", String(target.days_since_test));
  const weight = (x: RedTarget) => (x.findings.critical * 100 + x.findings.high * 30) + (x.days_since_test === null ? 50 : Math.min(x.days_since_test, 365) / 4);
  const priority = feed.targets
    .filter((x) => x.in_scope && !x.active && (x.days_since_test === null || x.days_since_test > 90 || x.findings.critical || x.findings.high))
    .sort((a, b) => weight(b) - weight(a)).slice(0, 7);
  const k = feed.totals;
  const open = SEVERITIES.reduce((sum, s) => sum + k.findings[s], 0);
  return (
    <section ref={frame} className={`live-map red-radar${full ? " is-full" : ""}`} aria-labelledby="red-radar-title">
      <header className="live-map-head">
        <div><h2 id="red-radar-title">{t.title}</h2><p>{t.subtitle}</p></div>
        <div className="live-map-tools">
          <span className="live-badge red"><span className="dot" aria-hidden="true" />{common.live}</span>
          <button type="button" className="chip" onClick={toggle}>{full ? common.exitFullscreen : common.fullscreen}</button>
        </div>
      </header>
      {failed && <p className="map-note" role="status">{common.error}</p>}
      {k.scopes === 0 && <p className="map-note" role="note">{t.noScope}</p>}
      <div className="radar-body">
        <div ref={box} className="live-map-canvas">
          <canvas ref={canvas} onPointerMove={onMove} onPointerLeave={() => setHover(null)} role="img"
            aria-label={`${t.title}: ${k.in_scope} ${t.kpi.inScope.toLowerCase()}, ${k.never_tested} ${t.kpi.never.toLowerCase()}`} />
          {hover && (
            <div className="map-tip" style={{ left: hover.x, top: hover.y }} role="status">
              <strong>{hover.label}</strong>
              {hover.target ? <>
                <span>{hover.target.ip}{hover.target.vendor ? ` · ${vendorName(hover.target.vendor)}` : ""} · {hover.target.in_scope ? t.kpi.inScope : t.outside}</span>
                <span>{when(hover.target)}{hover.target.active ? ` · ${t.activeTest}` : ""}</span>
                {SEVERITIES.filter((s) => hover.target!.findings[s]).map((s) => <span key={s}>{t.severity[s]}: {hover.target!.findings[s]}</span>)}
              </> : <span>{t.kinds.hostname}</span>}
            </div>
          )}
        </div>
        <aside className="radar-side" aria-labelledby="red-priority">
          <h3 id="red-priority">{t.priority}</h3>
          <p className="map-period">{t.priorityHint}</p>
          {priority.length ? <ol className="radar-targets">
            {priority.map((x) => (
              <li key={x.id}>
                <span className="radar-icon" style={{ borderColor: x.worst ? SEV_COLOR[x.worst] : "#ffd5da" }}><DeviceIcon kind={toKind(x.kind)} size={16} /></span>
                <div>
                  <Link href={`/${locale}/pentest`}>{x.name}</Link>
                  <span>{x.ip}{x.vendor ? ` · ${vendorName(x.vendor)}` : ""} · {when(x)}{x.worst ? ` · ${t.severity[x.worst]}` : ""}</span>
                </div>
              </li>
            ))}
          </ol> : <p className="map-empty">{k.in_scope ? t.none : t.noScope}</p>}
          <ul className="map-legend vertical">
            {SEVERITIES.slice(0, 4).map((s) => <li key={s}><span style={{ background: SEV_COLOR[s] }} />{t.severity[s]}</li>)}
            <li className="icon"><DeviceIcon kind="server" size={15} />{t.legendDevice}</li>
            <li><span className="hollow" />{t.neverTested}</li>
            <li><span className="bracket" />{t.activeTest}</li>
          </ul>
        </aside>
      </div>
      <dl className="map-counters">
        <div><dt>{t.kpi.inScope}</dt><dd>{k.in_scope}</dd></div>
        <div className="muted"><dt>{t.kpi.outside}</dt><dd>{k.out_of_scope}</dd></div>
        <div className="ok"><dt>{t.kpi.tested}</dt><dd>{k.tested_90d}</dd></div>
        <div className="warn"><dt>{t.kpi.never}</dt><dd>{k.never_tested}</dd></div>
        <div className="bad"><dt>{t.kpi.active}</dt><dd>{k.active_engagements}</dd></div>
        <div className="bad"><dt>{t.kpi.findings}</dt><dd>{open}</dd></div>
      </dl>
      <p className="map-foot">{t.rule}</p>
    </section>
  );
}
