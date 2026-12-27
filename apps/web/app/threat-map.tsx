"use client";

import { geoEquirectangular, geoGraticule10, geoInterpolate, geoMercator, geoNaturalEarth1, geoOrthographic, geoPath, type GeoProjection } from "d3-geo";
import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { useFullscreen } from "./live-hooks";
import { DeviceIcon, toKind, vendorName, VENDOR_COLORS } from "./device-icons";
import { feature, mesh } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import world from "world-atlas/countries-110m.json";
import type { ThreatMapCopy } from "./threat-map-copy";

export type Severity = "critical" | "high" | "medium" | "low";
export type GeoEvent = {
  id: number; occurred_at: string; severity: Severity; name: string; action: string | null; ip: string;
  dst_port: number | null; country: string | null; city: string | null; lat: number; lon: number; demo?: boolean;
};
export type GeoFeed = {
  hours: number; home: { name: string; lat: number; lon: number };
  geoip: { type: string; description: string | null } | null;
  totals: Record<Severity | "total" | "unlocated", number>;
  countries: ({ country: string; events: number } & Record<Severity, number>)[];
  events: GeoEvent[]; last_id: number;
  targets?: { ip: string; name: string | null; kind: string | null; vendor: string | null; events: number; serious: number; blocked: number }[];
};

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const COLORS: Record<Severity, string> = { critical: "#ff4d5e", high: "#ff8a3d", medium: "#ffc53d", low: "#2fe3c4" };
const FLIGHT_MS = 1600;
// Invented demo origins (city centres). Demo events use documentation addresses and are never sent anywhere.
const DEMO: [string, string, number, number][] = [
  ["US", "New York", 40.71, -74.0], ["BR", "São Paulo", -23.55, -46.63], ["DE", "Frankfurt", 50.11, 8.68],
  ["NL", "Amsterdam", 52.37, 4.9], ["CN", "Shanghai", 31.23, 121.47], ["IN", "Mumbai", 19.08, 72.88],
  ["RU", "Moscow", 55.75, 37.62], ["SG", "Singapore", 1.35, 103.82], ["NG", "Lagos", 6.52, 3.38],
  ["KR", "Seoul", 37.57, 126.98], ["TR", "Istanbul", 41.01, 28.98], ["IR", "Tehran", 35.69, 51.39],
  ["VN", "Hanoi", 21.03, 105.85], ["FR", "Paris", 48.86, 2.35], ["KZ", "Almaty", 43.24, 76.89], ["JP", "Tokyo", 35.68, 139.69],
];
const DEMO_NAMES = ["SSH brute force", "Port scan", "RDP brute force", "SMB exploit attempt", "Web SQL injection", "DNS amplification"];

type Flight = { event: GeoEvent; start: number };
const noSubscription = () => () => {};
const topology = world as unknown as Topology<{ countries: GeometryCollection }>;
const land = feature(topology, topology.objects.countries);
const borders = mesh(topology, topology.objects.countries, (a, b) => a !== b);

function demoEvent(id: number): GeoEvent {
  const [country, city, lat, lon] = DEMO[Math.floor(Math.random() * DEMO.length)];
  const roll = Math.random();
  return {
    id, occurred_at: new Date().toISOString(), severity: roll < 0.15 ? "critical" : roll < 0.45 ? "high" : roll < 0.8 ? "medium" : "low",
    name: DEMO_NAMES[Math.floor(Math.random() * DEMO_NAMES.length)], action: null, ip: `198.51.100.${id % 250}`,
    dst_port: [22, 80, 443, 445, 3389, 8291][Math.floor(Math.random() * 6)], country, city, lat, lon, demo: true,
  };
}

const emptyTotals = { total: 0, unlocated: 0, critical: 0, high: 0, medium: 0, low: 0 };

// Geo map appearance the user can pick: a flat projection (or the spinning globe) and a colour theme.
export const MAP_VIEWS = ["natural", "globe", "mercator", "equirect"] as const;
export type MapView = (typeof MAP_VIEWS)[number];
const FLAT_PROJECTION: Record<Exclude<MapView, "globe">, () => GeoProjection> = {
  natural: geoNaturalEarth1, mercator: geoMercator, equirect: geoEquirectangular,
};
export const MAP_THEMES = ["midnight", "slate", "mono", "ocean", "neon"] as const;
export type MapTheme = (typeof MAP_THEMES)[number];
type Palette = { bg: string; sphere: string; grat: string; land: string; border: string };
const THEME: Record<MapTheme, Palette> = {
  midnight: { bg: "#050c19", sphere: "#06101f", grat: "rgba(90,140,200,0.08)", land: "#11233b", border: "rgba(110,160,220,0.22)" },
  slate: { bg: "#0b0f14", sphere: "#111820", grat: "rgba(160,170,190,0.07)", land: "#1d2731", border: "rgba(150,165,185,0.26)" },
  mono: { bg: "#0a0a0a", sphere: "#101010", grat: "rgba(200,200,200,0.06)", land: "#242424", border: "rgba(200,200,200,0.24)" },
  ocean: { bg: "#021018", sphere: "#042233", grat: "rgba(80,200,230,0.09)", land: "#07354a", border: "rgba(90,210,235,0.3)" },
  neon: { bg: "#06010f", sphere: "#0a0320", grat: "rgba(150,80,230,0.1)", land: "#180a3a", border: "rgba(190,120,255,0.32)" },
};

// The inhabited band of the map: Antarctica and the far north would only shrink the picture.
const BAND = { type: "MultiPoint" as const, coordinates: Array.from({ length: 37 }, (_, i) => -180 + i * 10).flatMap((lon) => [[lon, -56], [lon, 78]]) };

export function ThreatMap({ locale, initial, t, demo, fullscreenLabels }: {
  locale: string; initial: GeoFeed; t: ThreatMapCopy; demo: boolean; fullscreenLabels?: { on: string; off: string };
}) {
  const frame = useRef<HTMLElement>(null);
  const { on: full, toggle } = useFullscreen(frame);
  const canvas = useRef<HTMLCanvasElement>(null);
  const wrapper = useRef<HTMLDivElement>(null);
  const flights = useRef<Flight[]>([]);
  // Survive pause and resume: a resumed map asks only for events it has not shown yet.
  const since = useRef(initial.last_id);
  const demoId = useRef(1);
  const [view, setView] = useState<MapView>("natural");
  const [theme, setTheme] = useState<MapTheme>("midnight");
  const [paused, setPaused] = useState(false);
  const globe = view === "globe";
  const [feed, setFeed] = useState<GeoEvent[]>(() => (demo ? [] : initial.events.slice(-8).reverse()));
  const [totals, setTotals] = useState(() => (demo ? emptyTotals : initial.totals));
  const [countries, setCountries] = useState(() => (demo ? [] : initial.countries));
  const [targets, setTargets] = useState(() => (demo ? [] : initial.targets ?? []));
  const regions = useMemo(() => {
    try { return new Intl.DisplayNames([locale], { type: "region" }); } catch { return null; }
  }, [locale]);
  // False on the server and during hydration, so locale-dependent text never mismatches.
  const mounted = useSyncExternalStore(noSubscription, () => true, () => false);
  const countryName = (code: string | null) => {
    if (!code || code === "—") return t.unknown;
    if (!mounted || !/^[A-Z]{2}$/.test(code)) return code;
    try { return regions?.of(code) ?? code; } catch { return code; }
  };
  const home = initial.home;

  useEffect(() => {
    if (demo) return;
    const now = performance.now();
    flights.current = initial.events.slice(-40).map((event, index) => ({ event, start: now + index * 120 }));
  }, [initial.events, demo]);

  useEffect(() => {
    if (paused) return;
    const push = (events: GeoEvent[]) => {
      if (!events.length) return;
      const now = performance.now();
      const spacing = Math.min(250, 2800 / events.length);
      flights.current.push(...events.map((event, index) => ({ event, start: now + index * spacing })));
      if (flights.current.length > 400) flights.current = flights.current.slice(-400);
      setFeed((current) => {
        const shown = new Set(current.map((event) => event.id));
        return [...events].reverse().filter((event) => !shown.has(event.id)).concat(current).slice(0, 8);
      });
    };
    const timer = window.setInterval(async () => {
      if (demo) {
        const events = Array.from({ length: 1 + Math.floor(Math.random() * 3) }, () => demoEvent(demoId.current++));
        push(events);
        setTotals((current) => {
          const next = { ...current, total: current.total + events.length };
          for (const event of events) next[event.severity] += 1;
          return next;
        });
        setCountries((current) => {
          const next = current.map((row) => ({ ...row }));
          for (const event of events) {
            const code = event.country ?? "—";
            let row = next.find((r) => r.country === code);
            if (!row) next.push(row = { country: code, events: 0, critical: 0, high: 0, medium: 0, low: 0 });
            row.events += 1;
            row[event.severity] += 1;
          }
          return next.sort((a, b) => b.events - a.events);
        });
        return;
      }
      try {
        const response = await fetch(`/api/threat-map?hours=${initial.hours}&since=${since.current}`, { cache: "no-store" });
        if (!response.ok) return;
        const data: GeoFeed = await response.json();
        since.current = Math.max(since.current, data.last_id);
        push(data.events);
        setTotals(data.totals);
        setCountries(data.countries);
        setTargets(data.targets ?? []);
      } catch { /* keep the last picture when the network drops */ }
    }, demo ? 700 : 5000);
    return () => window.clearInterval(timer);
  }, [demo, paused, initial.hours]);

  useEffect(() => {
    const element = canvas.current;
    const box = wrapper.current;
    if (!element || !box) return;
    const context = element.getContext("2d");
    if (!context) return;
    let frame = 0, width = 0, height = 0;
    let projection: GeoProjection = geoNaturalEarth1();
    const resize = () => {
      const ratio = window.devicePixelRatio || 1;
      width = box.clientWidth;
      height = document.fullscreenElement ? window.innerHeight - 150
        : Math.round(Math.max(globe ? 340 : 300, Math.min(globe ? 520 : 460, width * (globe ? 0.5 : 0.42))));
      element.width = Math.round(width * ratio);
      element.height = Math.round(height * ratio);
      element.style.height = `${height}px`;
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
      projection = globe
        ? geoOrthographic().scale(height * 0.46).translate([width / 2, height / 2]).clipAngle(90).rotate([-home.lon, -home.lat * 0.6])
        : FLAT_PROJECTION[view]().fitExtent([[6, 6], [width - 6, height - 6]], BAND);
    };
    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(box);
    document.addEventListener("fullscreenchange", resize);
    const graticule = geoGraticule10();
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const to: [number, number] = [home.lon, home.lat];

    const palette = THEME[theme];
    const draw = (time: number) => {
      if (globe && !reduced) {
        const [lambda, phi] = projection.rotate();
        projection.rotate([lambda + 0.04, phi]);
      }
      const path = geoPath(projection, context);
      context.clearRect(0, 0, width, height);
      context.fillStyle = palette.bg; context.fillRect(0, 0, width, height);
      context.beginPath(); path({ type: "Sphere" }); context.fillStyle = palette.sphere; context.fill();
      context.beginPath(); path(graticule); context.strokeStyle = palette.grat; context.lineWidth = 0.6; context.stroke();
      context.beginPath(); path(land); context.fillStyle = palette.land; context.fill();
      context.beginPath(); path(borders); context.strokeStyle = palette.border; context.lineWidth = 0.5; context.stroke();

      const alive: Flight[] = [];
      for (const flight of flights.current) {
        const age = time - flight.start;
        if (age < 0) { alive.push(flight); continue; }
        if (age > FLIGHT_MS + 900) continue;
        alive.push(flight);
        const { event } = flight;
        const color = COLORS[event.severity];
        const from: [number, number] = [event.lon, event.lat];
        const interpolate = geoInterpolate(from, to);
        const progress = Math.min(1, reduced ? 1 : age / FLIGHT_MS);
        const tail = Math.max(0, progress - 0.35);
        const points = Array.from({ length: 24 }, (_, index) => interpolate(tail + (progress - tail) * index / 23));
        context.beginPath(); path({ type: "LineString", coordinates: points });
        const a = projection(points[0]), b = projection(points[23]);
        if (a && b) {
          const gradient = context.createLinearGradient(a[0], a[1], b[0], b[1]);
          gradient.addColorStop(0, "rgba(0,0,0,0)"); gradient.addColorStop(1, color);
          context.strokeStyle = gradient;
        } else context.strokeStyle = color;
        context.lineWidth = event.severity === "critical" ? 2.4 : 1.8; context.lineCap = "round"; context.stroke();
        const origin = projection(from), head = projection(interpolate(progress));
        if (origin && progress < 1) {
          context.beginPath(); context.arc(origin[0], origin[1], 2.2, 0, Math.PI * 2);
          context.fillStyle = color; context.globalAlpha = 0.7; context.fill(); context.globalAlpha = 1;
        }
        if (head && progress < 1) {
          context.beginPath(); context.arc(head[0], head[1], 2.6, 0, Math.PI * 2);
          context.fillStyle = "#fff"; context.shadowColor = color; context.shadowBlur = 12; context.fill(); context.shadowBlur = 0;
        }
        if (progress >= 1) {
          const impact = projection(to);
          if (impact) {
            const fade = Math.min(1, (age - FLIGHT_MS) / 900);
            context.beginPath(); context.arc(impact[0], impact[1], 4 + fade * 18, 0, Math.PI * 2);
            context.strokeStyle = color; context.globalAlpha = Math.max(0, 1 - fade); context.lineWidth = 2; context.stroke(); context.globalAlpha = 1;
          }
        }
      }
      flights.current = alive;
      const site = projection(to);
      if (site) {
        const pulse = (time % 2000) / 2000;
        context.beginPath(); context.arc(site[0], site[1], 5 + pulse * 14, 0, Math.PI * 2);
        context.strokeStyle = `rgba(61,219,194,${1 - pulse})`; context.lineWidth = 2; context.stroke();
        context.beginPath(); context.arc(site[0], site[1], 4.5, 0, Math.PI * 2); context.fillStyle = "#3ddbc2"; context.fill();
        context.font = "600 12px system-ui, sans-serif"; context.fillStyle = "#d9f7f1";
        context.fillText(home.name, site[0] + 9, site[1] - 8);
      }
      frame = requestAnimationFrame(draw);
    };
    frame = requestAnimationFrame(draw);
    return () => { cancelAnimationFrame(frame); observer.disconnect(); document.removeEventListener("fullscreenchange", resize); };
  }, [view, globe, theme, home.lat, home.lon, home.name]);

  const clock = mounted ? new Intl.DateTimeFormat(locale, { timeStyle: "medium" }) : null;
  return (
    <section ref={frame} className={`threat-map${full ? " is-full" : ""}`} aria-label={t.title}>
      <div className="map-stage">
        <div className="map-hud">
          <div className="chips" role="group" aria-label={t.title}>
            <label className="map-select"><span className="sr-only">{t.projection}</span>
              <select value={view} onChange={(e) => setView(e.target.value as MapView)} aria-label={t.projection}>
                {MAP_VIEWS.map((v) => <option key={v} value={v}>{t.views[v]}</option>)}
              </select>
            </label>
            <label className="map-select"><span className="sr-only">{t.style}</span>
              <select value={theme} onChange={(e) => setTheme(e.target.value as MapTheme)} aria-label={t.style}>
                {MAP_THEMES.map((m) => <option key={m} value={m}>{t.themes[m]}</option>)}
              </select>
            </label>
            <button type="button" className="chip" onClick={() => setPaused((value) => !value)}>{paused ? t.resume : t.pause}</button>
          </div>
          <div className="chips">
            <span className={`live-badge${demo ? " demo" : ""}`}><span className="dot" aria-hidden="true" />{demo ? t.demo : paused ? t.paused : t.live}</span>
            {fullscreenLabels && <button type="button" className="chip" onClick={toggle}>{full ? fullscreenLabels.off : fullscreenLabels.on}</button>}
          </div>
        </div>
        <div ref={wrapper} className="map-canvas">
          <canvas ref={canvas} role="img" aria-label={`${t.title}: ${totals.total} ${t.total.toLowerCase()}`} />
        </div>
        {demo && <p className="map-note" role="note">{t.demoNote}</p>}
        <dl className="map-counters">
          <div><dt>{t.total}</dt><dd>{totals.total.toLocaleString("en-US").replaceAll(",", " ")}</dd></div>
          {SEVERITIES.map((s) => <div key={s} className={`sev-${s}`}><dt>{t.severity[s]}</dt><dd>{totals[s].toLocaleString("en-US").replaceAll(",", " ")}</dd></div>)}
          {!demo && totals.unlocated > 0 && <div><dt>{t.unlocated}</dt><dd>{totals.unlocated.toLocaleString("en-US").replaceAll(",", " ")}</dd></div>}
        </dl>
      </div>
      <div className="map-side">
        <section className="map-panel" aria-labelledby="map-sources">
          <h2 id="map-sources">{t.topSources}</h2>
          <p className="map-period">{t.period.replace("{h}", String(initial.hours))}</p>
          {!countries.length ? <p className="map-empty">{t.empty}</p> : <ol className="country-list">
            {countries.slice(0, 8).map((row) => (
              <li key={row.country}>
                <span>{countryName(row.country)}</span>
                <span className="country-bar" aria-hidden="true">
                  {SEVERITIES.map((s) => <span key={s} className={`sev-${s}`} style={{ width: `${(row[s] / row.events) * 100}%` }} />)}
                </span>
                <strong>{row.events.toLocaleString("en-US").replaceAll(",", " ")}</strong>
              </li>
            ))}
          </ol>}
        </section>
        <section className="map-panel" aria-labelledby="map-feed">
          <h2 id="map-feed">{t.feed}</h2>
          {!feed.length ? <p className="map-empty">{t.empty}</p> : <ul className="event-feed">
            {feed.map((event) => (
              <li key={`${event.demo ? "d" : "r"}${event.id}`}>
                <span className={`feed-dot sev-${event.severity}`} aria-hidden="true" />
                <div>
                  <p><strong>{event.name}</strong> · {event.city ?? countryName(event.country)} → {home.name}</p>
                  <span>{t.severity[event.severity]} · {event.ip}{event.dst_port !== null ? ` · ${t.port} ${event.dst_port}` : ""}{clock ? ` · ${clock.format(new Date(event.occurred_at))}` : ""}</span>
                </div>
              </li>
            ))}
          </ul>}
        </section>
        <section className="map-panel" aria-labelledby="map-targets">
          <h2 id="map-targets">{t.targets}</h2>
          <p className="map-period">{t.period.replace("{h}", String(initial.hours))}</p>
          {!targets.length ? <p className="map-empty">{t.empty}</p> : <ol className="country-list targets">
            {targets.slice(0, 8).map((row) => (
              <li key={row.ip}>
                <span title={row.ip} className="target-name">
                  <span className="target-icon"><DeviceIcon kind={toKind(row.kind ?? "other")} size={15} /></span>
                  <span>{row.name ?? row.ip}{row.vendor && <em style={{ color: VENDOR_COLORS[row.vendor] }}>{vendorName(row.vendor)}</em>}</span>
                </span>
                <span className="country-bar" aria-hidden="true">
                  <span className="sev-critical" style={{ width: `${(row.serious / row.events) * 100}%` }} />
                  <span className="sev-low" style={{ width: `${(1 - row.serious / row.events) * 100}%` }} />
                </span>
                <strong>{row.events.toLocaleString("en-US").replaceAll(",", " ")}</strong>
                <small>{t.blocked.replace("{n}", String(row.blocked))}</small>
              </li>
            ))}
          </ol>}
        </section>
      </div>
    </section>
  );
}
