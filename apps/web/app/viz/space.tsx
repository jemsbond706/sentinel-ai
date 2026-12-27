"use client";

import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent as ReactPointerEvent, type ReactNode } from "react";
import type { Locale } from "../messages";
import "./space.css";

/** What stands in the scene. `x`, `z` are the middle of the footprint, `y` the bottom; sizes are in the same unit. */
export type Body = { id: string; label: string; x: number; y: number; z: number; w: number; h: number; d: number; tone?: Tone3; color?: string; note?: string; shell?: boolean; loud?: boolean; quiet?: boolean };
export type Tone3 = "good" | "warn" | "bad" | "info" | "mute";
export type Wire = { from: string; to: string; tone?: Tone3; soft?: boolean };
export type Floor = { x: number; z: number; w: number; d: number; y?: number; label?: string };
const TONES: Record<Tone3, string> = { good: "--c-healthy", warn: "--c-medium", bad: "--c-critical", info: "--c-info", mute: "--c-muted" };
const WORDS: Record<Locale, Record<"left" | "right" | "closer" | "farther" | "top" | "reset" | "how" | "no" | "loading", string>> = {
  uz: { left: "Chapga burish", right: "O‘ngga burish", closer: "Yaqinlashtirish", farther: "Uzoqlashtirish", top: "Tepadan", reset: "Boshlang‘ich", how: "Sudrab aylantiring, g‘ildirak bilan yaqinlashtiring. Klaviatura: strelkalar, + va −.", no: "Bu brauzerda 3D ishlamaydi. 2D ko‘rinishdan foydalaning.", loading: "3D yuklanmoqda" },
  ru: { left: "Повернуть влево", right: "Повернуть вправо", closer: "Приблизить", farther: "Отдалить", top: "Сверху", reset: "Исходный вид", how: "Вращайте перетаскиванием, масштаб колесом. Клавиатура: стрелки, + и −.", no: "В этом браузере 3D не работает. Используйте вид 2D.", loading: "Загрузка 3D" },
  en: { left: "Turn left", right: "Turn right", closer: "Closer", farther: "Farther", top: "From above", reset: "First view", how: "Drag to turn, wheel to zoom. Keyboard: arrows, + and −.", no: "3D does not work in this browser. Use the 2D view.", loading: "Loading 3D" },
};
const TOOLS = [["↶", "left"], ["↷", "right"], ["+", "closer"], ["−", "farther"], ["▣", "top"], ["⟲", "reset"]] as const;
type View = { turn: number; tilt: number; far: number; px: number; pz: number };
const START: View = { turn: -0.6, tilt: 0.75, far: 1, px: 0, pz: 0 };
const bound = (v: number, a: number, b: number) => Math.min(Math.max(v, a), b);

/** Any CSS colour the theme uses, as plain red, green and blue. */
function rgb(host: Element, name: string): [number, number, number] {
  const value = name.startsWith("--") ? getComputedStyle(host).getPropertyValue(name).trim() : name;
  const pen = Object.assign(document.createElement("canvas"), { width: 1, height: 1 }).getContext("2d", { willReadFrequently: true });
  if (!pen) return [128, 128, 128];
  pen.fillStyle = "#808080"; pen.fillStyle = value || "#808080"; pen.fillRect(0, 0, 1, 1);
  const [r, g, b] = pen.getImageData(0, 0, 1, 1).data;
  return [r, g, b];
}

type Api = { draw: (view: View) => void; pick: (x: number, y: number) => string | null; stop: () => void };

/**
 * One scene. It draws only when something changes, so a still picture costs nothing. Names stand beside the bodies as
 * ordinary text; the colour of a state always comes with its word in the list or panel next to the scene.
 */
export function Space({ bodies, wires = [], floors = [], locale, label, chosen, onChoose, tools, children, className = "" }: {
  bodies: Body[]; wires?: Wire[]; floors?: Floor[]; locale: Locale; label: string; chosen?: string | null; onChoose?: (id: string) => void; tools?: ReactNode; children?: ReactNode; className?: string;
}) {
  const t = WORDS[locale];
  const host = useRef<HTMLDivElement>(null), names = useRef<HTMLDivElement>(null), api = useRef<Api | null>(null), view = useRef<View>({ ...START });
  const [state, setState] = useState<"loading" | "ready" | "none">("loading"), [over, setOver] = useState<string | null>(null), [theme, setTheme] = useState(0);
  const drag = useRef<{ x: number; y: number; moved: boolean; pan: boolean } | null>(null), touches = useRef(new Map<number, { x: number; y: number }>()), spread = useRef(0);
  const live = useRef({ chosen, over });
  useEffect(() => { live.current = { chosen, over }; api.current?.draw(view.current); }, [chosen, over]);
  useEffect(() => {
    const watch = new MutationObserver(() => setTheme((n) => n + 1));
    watch.observe(document.documentElement, { attributeFilter: ["data-theme", "data-zone"] });
    return () => watch.disconnect();
  }, []);
  // The same data gives the same scene: a refresh with nothing new does not rebuild it.
  const shape = useMemo(() => JSON.stringify([bodies, wires, floors]), [bodies, wires, floors]);

  useEffect(() => {
    let gone = false;
    const element = host.current!, words = names.current!;
    const [bodies, wires, floors] = JSON.parse(shape) as [Body[], Wire[], Floor[]];
    void import("three").then((T) => {
      if (gone) return;
      let renderer: InstanceType<typeof T.WebGLRenderer>;
      try { renderer = new T.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" }); } catch { setState("none"); return; }
      const canvas = renderer.domElement;
      canvas.setAttribute("aria-hidden", "true");
      element.prepend(canvas);
      const paint = (name: string) => { const [r, g, b] = rgb(element, name); return new T.Color().setRGB(r / 255, g / 255, b / 255, T.SRGBColorSpace); };
      const scene = new T.Scene(), camera = new T.PerspectiveCamera(38, 1, 0.1, 100000);
      scene.add(new T.HemisphereLight(0xffffff, 0x8899aa, 2.1));
      const sun = new T.DirectionalLight(0xffffff, 1.6); sun.position.set(0.6, 1.4, 0.9); scene.add(sun);
      const trash: { dispose: () => void }[] = [];
      const keep = <X extends { dispose: () => void }>(x: X) => { trash.push(x); return x; };

      const all = [...bodies, ...floors.map((f) => ({ x: f.x, z: f.z, w: f.w, d: f.d, y: f.y ?? 0, h: 0 }))];
      const low = { x: Math.min(...all.map((b) => b.x - b.w / 2)), y: Math.min(0, ...all.map((b) => b.y)), z: Math.min(...all.map((b) => b.z - b.d / 2)) };
      const top = { x: Math.max(...all.map((b) => b.x + b.w / 2)), y: Math.max(1, ...all.map((b) => b.y + b.h)), z: Math.max(...all.map((b) => b.z + b.d / 2)) };
      const mid = { x: (low.x + top.x) / 2, y: (low.y + top.y) / 2, z: (low.z + top.z) / 2 }, size = Math.max(Math.hypot(top.x - low.x, top.y - low.y, top.z - low.z), 1);

      for (const f of floors) {
        const plate = new T.Mesh(keep(new T.PlaneGeometry(f.w, f.d)), keep(new T.MeshLambertMaterial({ color: paint("--surface-2"), side: T.DoubleSide, transparent: true, opacity: floors.length > 1 && floors.some((x) => (x.y ?? 0) > 0) ? 0.4 : 0.9, depthWrite: false })));
        plate.rotation.x = -Math.PI / 2; plate.position.set(f.x, (f.y ?? 0) - size * 0.0015, f.z); scene.add(plate);
        const edge = new T.LineSegments(keep(new T.EdgesGeometry(plate.geometry)), keep(new T.LineBasicMaterial({ color: paint("--border-strong") })));
        edge.rotation.x = -Math.PI / 2; edge.position.copy(plate.position); scene.add(edge);
      }
      const cube = keep(new T.BoxGeometry(1, 1, 1)), solid = bodies.filter((b) => !b.shell), shells = bodies.filter((b) => b.shell);
      const place = new T.Matrix4(), none = new T.Quaternion(), color = (b: Body) => paint(b.color ?? TONES[b.tone ?? "info"]);
      const mesh = new T.InstancedMesh(cube, keep(new T.MeshLambertMaterial()), Math.max(solid.length, 1));
      mesh.count = solid.length;
      solid.forEach((b, i) => { place.compose(new T.Vector3(b.x, b.y + b.h / 2, b.z), none, new T.Vector3(b.w, Math.max(b.h, size * 0.002), b.d)); mesh.setMatrixAt(i, place); mesh.setColorAt(i, color(b)); });
      scene.add(mesh); trash.push(mesh);
      // A rack or a room is only its edges, so what is inside stays visible.
      for (const b of shells) {
        const box = new T.LineSegments(keep(new T.EdgesGeometry(cube)), keep(new T.LineBasicMaterial({ color: b.tone ? color(b) : paint("--text-2") })));
        box.scale.set(b.w, b.h, b.d); box.position.set(b.x, b.y + b.h / 2, b.z); scene.add(box);
      }
      const byId = new Map(bodies.map((b) => [b.id, b])), centre = (b: Body) => new T.Vector3(b.x, b.y + b.h / 2, b.z);
      for (const [soft, tone] of [[false, undefined], [true, undefined], [false, "bad"], [false, "warn"], [true, "bad"], [true, "warn"]] as const) {
        const ends = wires.filter((w) => Boolean(w.soft) === soft && (w.tone === "bad" || w.tone === "warn" ? w.tone : undefined) === tone).flatMap((w) => { const a = byId.get(w.from), b = byId.get(w.to); return a && b ? [centre(a), centre(b)] : []; });
        if (!ends.length) continue;
        const paintIt = paint(tone ? TONES[tone] : "--border-strong");
        const lines = new T.LineSegments(keep(new T.BufferGeometry().setFromPoints(ends)), keep(soft ? new T.LineDashedMaterial({ color: paintIt, dashSize: size * 0.012, gapSize: size * 0.01 }) : new T.LineBasicMaterial({ color: paintIt })));
        if (soft) lines.computeLineDistances();
        scene.add(lines);
      }
      const ring = new T.LineSegments(keep(new T.EdgesGeometry(cube)), keep(new T.LineBasicMaterial({ color: paint("--text") }))); ring.visible = false; scene.add(ring);

      const tags = new Map(bodies.filter((b) => b.label).map((b) => { const el = document.createElement("span"); el.textContent = b.label.length > 26 ? `${b.label.slice(0, 25)}…` : b.label; el.dataset.tone = b.tone ?? ""; el.hidden = true; words.append(el); return [b.id, el] as const; }));
      const plates = floors.filter((f) => f.label).map((f) => { const el = document.createElement("span"); el.className = "plate"; el.textContent = f.label!; words.append(el); return [f, el] as const; });
      const hits = [...solid, ...shells], ray = new T.Raycaster(), spot = new T.Vector3(), hitBox = new T.Box3();
      const corners = [low.x, top.x].flatMap((x) => [low.y, top.y].flatMap((y) => [low.z, top.z].map((z) => new T.Vector3(x, y, z))));
      const aim = (v: View, far: number, eye: InstanceType<typeof T.Vector3>) => { camera.position.set(eye.x + far * Math.cos(v.tilt) * Math.sin(v.turn), eye.y + far * Math.sin(v.tilt), eye.z + far * Math.cos(v.tilt) * Math.cos(v.turn)); camera.lookAt(eye); camera.updateMatrixWorld(); };
      // The distance and the shift at which the whole scene fills the first view; kept until the box changes its shape.
      let fitted = { key: "", far: 1, x: 0, y: 0 };
      const fit = (w: number, h: number) => {
        const key = `${w}x${h}`;
        if (fitted.key !== key) {
          let far = size * 2, x = 0, y = 0;
          camera.clearViewOffset(); camera.near = size / 1000; camera.far = size * 50; camera.updateProjectionMatrix();
          for (let i = 0; i < 6; i++) {
            aim(START, far, new T.Vector3(mid.x, mid.y, mid.z));
            const seen = corners.map((c) => c.clone().project(camera)), xs = seen.map((c) => c.x), ys = seen.map((c) => c.y);
            x = (Math.min(...xs) + Math.max(...xs)) / 2; y = (Math.min(...ys) + Math.max(...ys)) / 2;
            far *= Math.max((Math.max(...xs) - Math.min(...xs)) / 1.8, (Math.max(...ys) - Math.min(...ys)) / 1.62);
          }
          fitted = { key, far, x, y };
        }
        return fitted.far;
      };
      let asked = 0;
      const draw = (v: View) => {
        cancelAnimationFrame(asked);
        asked = requestAnimationFrame(() => {
          const w = element.clientWidth, h = element.clientHeight;
          if (w < 10 || h < 10) return;
          renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2)); renderer.setSize(w, h, false);
          camera.aspect = w / h;
          const far = fit(w, h) * v.far;
          camera.near = Math.max(far / 500, 0.01); camera.far = far * 10 + size * 4; camera.setViewOffset(w, h, (fitted.x * w) / 2 / v.far, (-fitted.y * h) / 2 / v.far, w, h);
          const eye = new T.Vector3(mid.x + v.px * size, mid.y, mid.z + v.pz * size);
          aim(v, far, eye);
          const { chosen, over } = live.current, marked = byId.get(over ?? chosen ?? "");
          ring.visible = Boolean(marked);
          if (marked) { ring.scale.set(marked.w * 1.06, marked.h * 1.06 + size * 0.004, marked.d * 1.06); ring.position.copy(centre(marked)); }
          renderer.render(scene, camera);
          // The most important names first; a name that would cover another one waits until there is room.
          const taken: [number, number, number, number][] = [], order = (b: Body) => b.id === over ? 0 : b.id === chosen ? 1 : b.loud ? 2 : b.tone === "bad" ? 3 : b.tone === "warn" ? 4 : b.quiet ? 9 : 5;
          const show = (el: HTMLElement, x: number, y: number, long: number) => { const half = long * 3.6 + 6, box: [number, number, number, number] = [x - half, y - 16, x + half, y + 2]; if (box[0] < -half || box[2] > w + half || y < 8 || y > h || taken.some((o) => box[0] < o[2] && box[2] > o[0] && box[1] < o[3] && box[3] > o[1])) { el.hidden = true; return; } taken.push(box); el.hidden = false; el.style.transform = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px) translate(-50%, -100%)`; };
          for (const [f, el] of plates) { spot.set(f.x - f.w * 0.42, f.y ?? 0, f.z + f.d / 2).project(camera); if (spot.z > 1) el.hidden = true; else show(el, ((spot.x + 1) / 2) * w, ((1 - spot.y) / 2) * h + 16, el.textContent!.length); }
          for (const b of [...bodies].sort((a, z) => order(a) - order(z))) {
            const el = tags.get(b.id); if (!el) continue;
            if (b.quiet && b.id !== over && b.id !== chosen) { el.hidden = true; continue; }
            spot.set(b.x, b.y + b.h, b.z).project(camera);
            if (spot.z > 1) el.hidden = true; else show(el, ((spot.x + 1) / 2) * w, ((1 - spot.y) / 2) * h - 3, el.textContent!.length);
          }
        });
      };
      const pick = (x: number, y: number) => {
        ray.setFromCamera(new T.Vector2((x / element.clientWidth) * 2 - 1, 1 - (y / element.clientHeight) * 2), camera);
        let best: string | null = null, near = Infinity;
        for (const b of hits) {
          hitBox.min.set(b.x - b.w / 2, b.y, b.z - b.d / 2); hitBox.max.set(b.x + b.w / 2, b.y + Math.max(b.h, size * 0.004), b.z + b.d / 2);
          const got = ray.ray.intersectBox(hitBox, spot);
          // Something inside a frame is meant before the frame around it.
          if (got) { const d = got.distanceTo(ray.ray.origin) + (b.shell ? size : 0); if (d < near) { near = d; best = b.id; } }
        }
        return best;
      };
      const watch = new ResizeObserver(() => draw(view.current)); watch.observe(element);
      api.current = { draw, pick, stop: () => { cancelAnimationFrame(asked); watch.disconnect(); trash.forEach((x) => x.dispose()); renderer.dispose(); renderer.forceContextLoss(); canvas.remove(); words.replaceChildren(); } };
      setState("ready"); draw(view.current);
    }, () => { if (!gone) setState("none"); });
    return () => { gone = true; api.current?.stop(); api.current = null; };
  }, [shape, theme]);

  const go = (change: Partial<View>) => { const v = { ...view.current, ...change }; view.current = { ...v, tilt: bound(v.tilt, 0.08, 1.55), far: bound(v.far, 0.15, 3), px: bound(v.px, -1, 1), pz: bound(v.pz, -1, 1) }; api.current?.draw(view.current); };
  const slide = (dx: number, dy: number) => { const v = view.current, k = v.far / Math.max(host.current!.clientHeight, 1), c = Math.cos(v.turn), s = Math.sin(v.turn); go({ px: v.px - (dx * c + dy * s) * k, pz: v.pz + (dx * s - dy * c) * k }); };
  useEffect(() => {
    const element = host.current!;
    const wheel = (e: WheelEvent) => { e.preventDefault(); go({ far: view.current.far * (e.deltaY > 0 ? 1.12 : 1 / 1.12) }); };
    element.addEventListener("wheel", wheel, { passive: false });
    return () => element.removeEventListener("wheel", wheel);
  }, []);
  const local = (e: ReactPointerEvent) => { const box = host.current!.getBoundingClientRect(); return [e.clientX - box.left, e.clientY - box.top] as const; };
  const down = (e: ReactPointerEvent) => { touches.current.set(e.pointerId, { x: e.clientX, y: e.clientY }); spread.current = 0; drag.current = { x: e.clientX, y: e.clientY, moved: false, pan: e.shiftKey || e.button === 1 || e.button === 2 }; };
  const move = (e: ReactPointerEvent) => {
    const d = drag.current;
    if (!d) { if (e.pointerType === "mouse") { const id = api.current?.pick(...local(e)) ?? null; if (id !== over) setOver(id); } return; }
    if (touches.current.has(e.pointerId)) touches.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (touches.current.size > 1) { const [a, b] = [...touches.current.values()], wide = Math.hypot(a.x - b.x, a.y - b.y); if (spread.current) go({ far: view.current.far * (spread.current / Math.max(wide, 1)) }); spread.current = wide; d.moved = true; return; }
    const dx = e.clientX - d.x, dy = e.clientY - d.y;
    if (!d.moved && Math.hypot(dx, dy) < 5) return;
    if (!d.moved) host.current!.setPointerCapture(e.pointerId);
    drag.current = { ...d, x: e.clientX, y: e.clientY, moved: true };
    if (d.pan) slide(dx, dy); else go({ turn: view.current.turn - dx * 0.008, tilt: view.current.tilt + dy * 0.006 });
  };
  const up = (e: ReactPointerEvent) => { const d = drag.current; touches.current.delete(e.pointerId); if (touches.current.size) return; drag.current = null; if (d && !d.moved) { const id = api.current?.pick(...local(e)); if (id) onChoose?.(id); } };
  const press = (what: (typeof TOOLS)[number][1]) => { const v = view.current; go(what === "left" ? { turn: v.turn - 0.35 } : what === "right" ? { turn: v.turn + 0.35 } : what === "closer" ? { far: v.far / 1.25 } : what === "farther" ? { far: v.far * 1.25 } : what === "top" ? { tilt: 1.55, turn: 0 } : START); };
  const key = (e: KeyboardEvent) => {
    if (e.target !== e.currentTarget) return;
    const v = view.current, act: Record<string, () => void> = { ArrowLeft: () => go({ turn: v.turn - 0.15 }), ArrowRight: () => go({ turn: v.turn + 0.15 }), ArrowUp: () => go({ tilt: v.tilt + 0.1 }), ArrowDown: () => go({ tilt: v.tilt - 0.1 }), "+": () => go({ far: v.far / 1.2 }), "=": () => go({ far: v.far / 1.2 }), "-": () => go({ far: v.far * 1.2 }), "0": () => go(START) };
    if (act[e.key]) { e.preventDefault(); act[e.key](); }
  };
  const shown = bodies.find((b) => b.id === (over ?? chosen));
  return <div className={`sp ${className}`} data-state={state}>
    <div ref={host} className="sp-stage" tabIndex={0} role="application" aria-label={`${label}. ${t.how}`} onPointerDown={down} onPointerMove={move} onPointerUp={up} onPointerCancel={(e) => { touches.current.delete(e.pointerId); drag.current = null; }} onPointerLeave={() => setOver(null)} onKeyDown={key} onContextMenu={(e) => e.preventDefault()}>
      <div ref={names} className="sp-names" aria-hidden="true" />
      {state === "loading" && <p className="sp-word" role="status">{t.loading}…</p>}{state === "none" && <p className="sp-word" role="status">{t.no}</p>}
    </div>
    <div className="sp-tools" role="toolbar" aria-label={label}>{tools}
      {TOOLS.map(([sign, what]) => <button key={what} type="button" aria-label={t[what]} title={t[what]} onClick={() => press(what)}>{sign}</button>)}</div>
    {shown?.note && <p className="sp-note"><b>{shown.label}</b> {shown.note}</p>}{children}
  </div>;
}
