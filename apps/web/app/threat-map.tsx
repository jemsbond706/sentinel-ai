"use client";

import { geoGraticule10, geoInterpolate, geoNaturalEarth1, geoOrthographic, geoPath, type GeoProjection } from "d3-geo";
import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { feature, mesh } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import world from "world-atlas/countries-110m.json";

export type GeoEvent = {
  id: number; received_at: string; action: "allow" | "deny" | "threat"; src: string; dst: string;
  dst_port: number | null; src_country: string | null; src_city: string | null; src_lat: number; src_lon: number;
  dst_country: string | null; dst_city: string | null; dst_lat: number; dst_lon: number; simulated: boolean;
};
export type GeoFeed = {
  site: { site_name: string; site_lat: number; site_lon: number };
  events: GeoEvent[];
  countries: { country: string; city: string | null; deny: number; threat: number; allow: number; simulated: boolean }[];
  totals: { total: number; deny: number; threat: number; allow: number; unlocated: number };
  geoip: { type: string; description: string | null } | null;
};
type Labels = {
  map: string; globe: string; live: string; demo: string; demoNote: string; deny: string; threat: string; allow: string;
  total: string; topSources: string; feed: string; paused: string; pause: string; resume: string; empty: string;
  simulated: string; port: string; period: string;
};

const COLORS = { deny: "#ff4d5e", threat: "#ffb020", allow: "#2fe3c4" } as const;
const FLIGHT_MS = 1600;
const DEMO_CITIES: [string, string, number, number][] = [
  ["US", "New York", 40.71, -74.0], ["BR", "Sao Paulo", -23.55, -46.63], ["DE", "Frankfurt", 50.11, 8.68],
  ["NL", "Amsterdam", 52.37, 4.9], ["CN", "Shanghai", 31.23, 121.47], ["IN", "Mumbai", 19.08, 72.88],
  ["RU", "Moscow", 55.75, 37.62], ["SG", "Singapore", 1.35, 103.82], ["NG", "Lagos", 6.52, 3.38],
  ["KR", "Seoul", 37.57, 126.98], ["TR", "Istanbul", 41.01, 28.98], ["IR", "Tehran", 35.69, 51.39],
  ["VN", "Hanoi", 21.03, 105.85], ["FR", "Paris", 48.86, 2.35], ["UA", "Kyiv", 50.45, 30.52],
  ["KZ", "Almaty", 43.24, 76.89], ["JP", "Tokyo", 35.68, 139.69], ["GB", "London", 51.51, -0.13],
];

type Flight = { event: GeoEvent; start: number };
const subscribeNothing = () => () => {};

const topology = world as unknown as Topology<{ countries: GeometryCollection }>;
const land = feature(topology, topology.objects.countries);
const borders = mesh(topology, topology.objects.countries, (a, b) => a !== b);

function demoEvent(id: number, site: GeoFeed["site"]): GeoEvent {
  const [country, city, lat, lon] = DEMO_CITIES[Math.floor(Math.random() * DEMO_CITIES.length)];
  const roll = Math.random();
  const action = roll < 0.6 ? "deny" : roll < 0.8 ? "threat" : "allow";
  return {
    id, received_at: new Date().toISOString(), action, src: `198.51.100.${id % 250}`, dst: "192.0.2.10",
    dst_port: [22, 23, 80, 443, 445, 3389, 8291][Math.floor(Math.random() * 7)], src_country: country, src_city: city,
    src_lat: lat, src_lon: lon, dst_country: null, dst_city: site.site_name, dst_lat: site.site_lat, dst_lon: site.site_lon,
    simulated: true,
  };
}

export function ThreatMap({ locale, initial, labels, demo }: {
  locale: string; initial: GeoFeed; labels: Labels; demo: boolean;
}) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const wrapper = useRef<HTMLDivElement>(null);
  const flights = useRef<Flight[]>([]);
  const [mode, setMode] = useState<"map" | "globe">("map");
  const [paused, setPaused] = useState(false);
  const [feed, setFeed] = useState<GeoEvent[]>(() => initial.events.slice(-14).reverse());
  const [counts, setCounts] = useState(() => demo ? { total: 0, deny: 0, threat: 0, allow: 0 } : initial.totals);
  const [countries, setCountries] = useState(initial.countries);
  const regionNames = useMemo(() => {
    try { return new Intl.DisplayNames([locale], { type: "region" }); } catch { return null; }
  }, [locale]);
  // False during server render and hydration, true in the browser afterwards,
  // so locale-dependent text (country names, clock) never mismatches.
  const mounted = useSyncExternalStore(subscribeNothing, () => true, () => false);
  const place = (city: string | null, country: string | null) =>
    city ?? (country ? countryName(country) : initial.site.site_name);
  const countryName = (code: string | null) => {
    if (!code || code === "—") return "—";
    if (code === "SIM") return labels.simulated;
    if (!mounted) return code;
    try { return regionNames?.of(code) ?? code; } catch { return code; }
  };

  // Seed the animation with recent events, staggered so they do not all fly at once.
  useEffect(() => {
    const now = performance.now();
    flights.current = initial.events.slice(-40).map((event, index) => ({ event, start: now + index * 120 }));
  }, [initial.events]);

  // Live feed from the API, or a clearly labelled synthetic demo.
  useEffect(() => {
    if (paused) return;
    let since = initial.events.at(-1)?.id ?? 0;
    let demoId = 1;
    const push = (events: GeoEvent[]) => {
      if (!events.length) return;
      const now = performance.now();
      const spacing = Math.min(250, 2800 / events.length);
      flights.current.push(...events.map((event, index) => ({ event, start: now + index * spacing })));
      if (flights.current.length > 400) flights.current = flights.current.slice(-400);
      setFeed((current) => [...events].reverse().concat(current).slice(0, 14));
      if (demo) {
        setCounts((current) => {
          const next = { ...current, total: current.total + events.length };
          for (const event of events) next[event.action] += 1;
          return next;
        });
      }
    };
    const timer = window.setInterval(async () => {
      if (demo) {
        push(Array.from({ length: 1 + Math.floor(Math.random() * 3) }, () => demoEvent(demoId++, initial.site)));
        return;
      }
      try {
        const response = await fetch(`/geo-feed?since=${since}`, { cache: "no-store" });
        if (!response.ok) return;
        const data: GeoFeed = await response.json();
        if (data.events.length) since = data.events.at(-1)!.id;
        push(data.events);
        setCounts(data.totals);
        setCountries(data.countries);
      } catch { /* keep the last picture on network errors */ }
    }, demo ? 700 : 3000);
    return () => window.clearInterval(timer);
  }, [demo, paused, initial]);

  // Drawing loop.
  useEffect(() => {
    const element = canvas.current;
    const box = wrapper.current;
    if (!element || !box) return;
    const context = element.getContext("2d");
    if (!context) return;
    let frame = 0;
    let width = 0;
    let height = 0;
    let projection: GeoProjection = geoNaturalEarth1();
    const resize = () => {
      const ratio = window.devicePixelRatio || 1;
      width = box.clientWidth;
      height = Math.max(260, Math.round(width * (mode === "globe" ? 0.75 : 0.52)));
      element.width = Math.round(width * ratio);
      element.height = Math.round(height * ratio);
      element.style.height = `${height}px`;
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
      projection = mode === "globe"
        ? geoOrthographic().scale(height * 0.46).translate([width / 2, height / 2]).clipAngle(90)
          .rotate([-initial.site.site_lon, -initial.site.site_lat * 0.6])
        : geoNaturalEarth1().fitExtent([[8, 8], [width - 8, height - 8]], { type: "Sphere" });
    };
    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(box);
    const graticule = geoGraticule10();
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    const draw = (time: number) => {
      if (mode === "globe" && !reduced) {
        const [lambda, phi] = projection.rotate();
        projection.rotate([lambda + 0.04, phi]);
      }
      const path = geoPath(projection, context);
      context.clearRect(0, 0, width, height);
      context.beginPath(); path({ type: "Sphere" });
      context.fillStyle = "#06101f"; context.fill();
      context.beginPath(); path(graticule);
      context.strokeStyle = "rgba(90,140,200,0.08)"; context.lineWidth = 0.6; context.stroke();
      context.beginPath(); path(land);
      context.fillStyle = "#11233b"; context.fill();
      context.beginPath(); path(borders);
      context.strokeStyle = "rgba(110,160,220,0.22)"; context.lineWidth = 0.5; context.stroke();

      const site = projection([initial.site.site_lon, initial.site.site_lat]);
      const alive: Flight[] = [];
      for (const flight of flights.current) {
        const age = time - flight.start;
        if (age < 0) { alive.push(flight); continue; }
        if (age > FLIGHT_MS + 900) continue;
        alive.push(flight);
        const { event } = flight;
        const color = COLORS[event.action];
        const from: [number, number] = [event.src_lon, event.src_lat];
        const to: [number, number] = [event.dst_lon, event.dst_lat];
        const interpolate = geoInterpolate(from, to);
        const progress = Math.min(1, age / FLIGHT_MS);
        const tail = Math.max(0, progress - 0.35);
        const points = Array.from({ length: 24 }, (_, index) => interpolate(tail + (progress - tail) * index / 23));
        context.beginPath(); path({ type: "LineString", coordinates: points });
        const gradientEnd = projection(points[23]);
        const gradientStart = projection(points[0]);
        if (gradientEnd && gradientStart) {
          const gradient = context.createLinearGradient(gradientStart[0], gradientStart[1], gradientEnd[0], gradientEnd[1]);
          gradient.addColorStop(0, "rgba(0,0,0,0)");
          gradient.addColorStop(1, color);
          context.strokeStyle = gradient;
        } else context.strokeStyle = color;
        context.lineWidth = 1.8; context.lineCap = "round"; context.stroke();
        const head = projection(interpolate(progress));
        const origin = projection(from);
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
            const fade = (age - FLIGHT_MS) / 900;
            context.beginPath(); context.arc(impact[0], impact[1], 4 + fade * 18, 0, Math.PI * 2);
            context.strokeStyle = color; context.globalAlpha = 1 - fade; context.lineWidth = 2; context.stroke(); context.globalAlpha = 1;
          }
        }
      }
      flights.current = alive;
      if (site) {
        const pulse = (time % 2000) / 2000;
        context.beginPath(); context.arc(site[0], site[1], 5 + pulse * 14, 0, Math.PI * 2);
        context.strokeStyle = `rgba(61,219,194,${1 - pulse})`; context.lineWidth = 2; context.stroke();
        context.beginPath(); context.arc(site[0], site[1], 4.5, 0, Math.PI * 2);
        context.fillStyle = "#3ddbc2"; context.fill();
        context.font = "600 12px system-ui, sans-serif"; context.fillStyle = "#d9f7f1";
        context.fillText(initial.site.site_name, site[0] + 9, site[1] - 8);
      }
      frame = requestAnimationFrame(draw);
    };
    frame = requestAnimationFrame(draw);
    return () => { cancelAnimationFrame(frame); observer.disconnect(); };
  }, [mode, initial.site]);

  const clock = new Intl.DateTimeFormat(locale, { timeStyle: "medium" });
  const time = { format: (value: Date) => mounted ? clock.format(value) : "" };
  return (
    <div className="threat-map">
      <div className="map-stage">
        <div className="map-hud">
          <div className="chips" role="group" aria-label={labels.map}>
            <button type="button" className="chip" aria-pressed={mode === "map"} onClick={() => setMode("map")}>{labels.map}</button>
            <button type="button" className="chip" aria-pressed={mode === "globe"} onClick={() => setMode("globe")}>{labels.globe}</button>
            <button type="button" className="chip" onClick={() => setPaused((value) => !value)}>{paused ? labels.resume : labels.pause}</button>
          </div>
          <span className={`live-badge ${demo ? "demo" : ""}`}><span className="dot online" aria-hidden="true" />{demo ? labels.demo : paused ? labels.paused : labels.live}</span>
        </div>
        <div ref={wrapper} className="map-canvas">
          <canvas ref={canvas} role="img" aria-label={`${labels.map}: ${counts.total} ${labels.total.toLowerCase()}`} />
        </div>
        {demo && <p className="map-note">{labels.demoNote}</p>}
        <dl className="map-counters">
          <div><dt>{labels.total}</dt><dd>{counts.total.toLocaleString(locale)}</dd></div>
          <div className="deny"><dt>{labels.deny}</dt><dd>{counts.deny.toLocaleString(locale)}</dd></div>
          <div className="threat"><dt>{labels.threat}</dt><dd>{counts.threat.toLocaleString(locale)}</dd></div>
          <div className="allow"><dt>{labels.allow}</dt><dd>{counts.allow.toLocaleString(locale)}</dd></div>
        </dl>
      </div>
      <div className="map-side">
        <section className="map-panel" aria-labelledby="top-sources">
          <h2 id="top-sources">{labels.topSources}</h2>
          <p className="map-period">{labels.period}</p>
          {!countries.length ? <p className="map-empty">{labels.empty}</p> : <ol className="country-list">
            {countries.slice(0, 8).map((row) => {
              const total = row.deny + row.threat + row.allow;
              return (
                <li key={row.country}>
                  <span>{countryName(row.country)}</span>
                  <span className="country-bar" aria-hidden="true">
                    <span className="deny" style={{ width: `${row.deny / total * 100}%` }} />
                    <span className="threat" style={{ width: `${row.threat / total * 100}%` }} />
                    <span className="allow" style={{ width: `${row.allow / total * 100}%` }} />
                  </span>
                  <strong>{total}</strong>
                </li>
              );
            })}
          </ol>}
        </section>
        <section className="map-panel" aria-labelledby="live-feed">
          <h2 id="live-feed">{labels.feed}</h2>
          {!feed.length ? <p className="map-empty">{labels.empty}</p> : <ul className="event-feed" aria-live="off">
            {feed.map((event) => (
              <li key={`${event.id}-${event.received_at}`}>
                <span className={`feed-dot ${event.action}`} aria-hidden="true" />
                <div>
                  <p><strong>{labels[event.action]}</strong> · {place(event.src_city, event.src_country)} → {place(event.dst_city, event.dst_country)}</p>
                  <span>{event.src}{event.dst_port ? ` · ${labels.port} ${event.dst_port}` : ""} · {time.format(new Date(event.received_at))}{event.simulated ? ` · ${labels.simulated}` : ""}</span>
                </div>
              </li>
            ))}
          </ul>}
        </section>
      </div>
    </div>
  );
}
