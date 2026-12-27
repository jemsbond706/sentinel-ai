"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { when } from "../boards/format";
import { Graph, layered, type GNode } from "./graph";
import { Box, Go, Mark, Page, Pairs, useLoad, useWords } from "./kit";

type Item = { id: string | number; at: string; kind: "event" | "state" | "incident" | "change"; name: string; severity: string; device: string | null; src_ip?: string | null; dst_ip?: string | null; subject?: string | null; action?: string | null; category?: string; message?: string; clock?: "late" | "ahead" | null };
type Answer = { items: Item[]; nodes: { id: string; name: string; kind: string; address: string; reachable: boolean | null }[]; total_events: number; left_out: number; start: string; end: string };
const SPEEDS = [0.5, 1, 2, 5, 10, 50], LEVELS = ["information", "low", "medium", "high", "critical"];
const local = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
/** 1x plays the whole period in two minutes, so an hour and a week are both watchable. */
const BASE = 120;

export function Replay({ from, to }: { from: string; to: string }) {
  const { t } = useWords();
  const [range, setRange] = useState<{ a: string; z: string } | null>(from && to ? { a: from, z: to } : null), [level, setLevel] = useState("low");
  const [draft, setDraft] = useState({ a: "", z: "" });
  useEffect(() => { queueMicrotask(() => { const now = Date.now(); const a = from ? new Date(from) : new Date(now - 86_400_000), z = to ? new Date(to) : new Date(now); setDraft({ a: local(a), z: local(z) }); if (!from) setRange({ a: a.toISOString(), z: z.toISOString() }); }); }, [from, to]);
  const load = useLoad<Answer>(range ? `/replay?start=${encodeURIComponent(range.a)}&end=${encodeURIComponent(range.z)}&severity=${level}` : null);
  return <Page title={t("replay")} note={t("replay_note")} tools={<form className="in-row" onSubmit={(e) => { e.preventDefault(); setRange({ a: new Date(draft.a).toISOString(), z: new Date(draft.z).toISOString() }); }}>
    <label className="nz-inline">{t("from")}<input type="datetime-local" required value={draft.a} onChange={(e) => setDraft({ ...draft, a: e.target.value })} /></label><label className="nz-inline">{t("to")}<input type="datetime-local" required value={draft.z} onChange={(e) => setDraft({ ...draft, z: e.target.value })} /></label>
    <label className="nz-inline">{t("at_least")}<select value={level} onChange={(e) => setLevel(e.target.value)}>{LEVELS.map((l) => <option key={l} value={l}>{t(l)}</option>)}</select></label><button className="btn small primary">{t("load")}</button></form>} load={load}>
    {load.data && <Player key={`${load.data.start}${load.data.end}${level}`} data={load.data} />}</Page>;
}

function Player({ data }: { data: Answer }) {
  const { t } = useWords();
  const start = Date.parse(data.start), end = Date.parse(data.end), length = end - start;
  const [clock, setClock] = useState(start), [playing, setPlaying] = useState(false), [speed, setSpeed] = useState(1), [kinds, setKinds] = useState<string[]>([]), [marks, setMarks] = useState<number[]>([]), [picked, setPicked] = useState<number | null>(null);
  const box = useRef<HTMLDivElement>(null), list = useRef<HTMLUListElement>(null);
  const items = useMemo(() => data.items.filter((i) => !kinds.length || kinds.includes(i.kind)), [data, kinds]);
  const times = useMemo(() => items.map((i) => Date.parse(i.at)), [items]);
  // The last item that has happened by now (binary search: this runs on every frame).
  const upTo = useCallback((at: number) => { let lo = 0, hi = times.length; while (lo < hi) { const m = (lo + hi) >> 1; if (times[m] <= at) lo = m + 1; else hi = m; } return lo - 1; }, [times]);
  const index = upTo(clock), current = picked ?? index, one = items[current];
  useEffect(() => {
    if (!playing) return;
    let last = performance.now(), frame = 0, shown = last;
    let at = clock;
    const tick = (now: number) => { at += ((now - last) / 1000) * (length / BASE) * speed; last = now; if (at >= end) { setClock(end); setPlaying(false); return; } if (now - shown > 80) { shown = now; setClock(at); } frame = requestAnimationFrame(tick); };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the clock only seeds the start; following it would restart the loop on every frame
  }, [playing, speed, length, end]);
  useEffect(() => { list.current?.querySelector('[aria-current="true"]')?.scrollIntoView({ block: "nearest" }); }, [current]);
  const jump = (n: number) => { const i = Math.min(Math.max(n, 0), items.length - 1); if (!items.length) return; setPlaying(false); setPicked(null); setClock(times[i]); setPicked(i); };
  const seek = (at: number) => { setPicked(null); setClock(at); };
  const play = () => { setPicked(null); if (clock >= end) setClock(start); setPlaying(!playing); };
  const state = useMemo(() => { const s = new Map(data.nodes.map((n) => [n.id, n.reachable])); for (const i of data.items) { if (Date.parse(i.at) > clock) break; if (i.kind === "state") s.set(String(i.id), i.name === "up"); } return s; }, [data, clock]);
  const nodes: GNode[] = data.nodes.slice(0, 120).map((n) => { const up = state.get(n.id); return { id: n.id, label: n.name, kind: n.kind, tone: up === null || up === undefined ? "mute" : up ? "good" : "bad" }; });
  const spots = useMemo(() => layered(data.nodes.slice(0, 120).map((n) => ({ id: n.id, label: n.name, kind: n.kind }))), [data]);
  const node = (name?: string | null, ip?: string | null) => data.nodes.find((n) => (name && n.name.toLowerCase() === name.toLowerCase()) || (ip && n.address === ip))?.id;
  const label = (i: Item) => i.kind === "state" ? `${i.device}: ${t(i.name)}` : i.kind === "change" ? `${i.device}: ${t(i.name === "created" ? "created_" : i.name)}` : i.name;
  // Three hundred rows around the current one are enough to scroll; the whole list can hold thousands.
  const first = Math.max(0, current - 150), near = items.slice(first, first + 300);
  const bars = useMemo(() => { const n = 120, out = Array.from({ length: n }, () => ({ all: 0, bad: 0 })); items.forEach((i, k) => { const b = out[Math.min(n - 1, Math.floor(((times[k] - start) / length) * n))]; b.all++; if (["critical", "high"].includes(i.severity)) b.bad++; }); return out; }, [items, times, start, length]);
  const top = Math.max(...bars.map((b) => b.all), 1);
  if (!data.items.length) return <p className="nz-state">{t("empty_period")}</p>;
  return <div className="in-replay" ref={box}>
    <Box title={`${t("events")}: ${index + 1}/${items.length}`}><div className="in-row">{["event", "state", "incident", "change"].map((k) => <button key={k} type="button" className="btn small" aria-pressed={kinds.includes(k)} onClick={() => { setPicked(null); setKinds(kinds.includes(k) ? kinds.filter((x) => x !== k) : [...kinds, k]); }}>{t(k === "state" ? "alerts" : k === "change" ? "changes" : k === "event" ? "attacks" : "incidents")}</button>)}</div>
      <ul className="in-list" ref={list}>{near.map((i, n) => { const at = first + n; return <li key={`${i.kind}${i.id}${i.at}`}><button type="button" aria-current={at === current} onClick={() => jump(at)}><span><Mark value={i.severity} label={label(i)} /></span><small>{when(i.at, true)}{i.clock && ` · ${t(i.clock)}`}</small></button></li>; })}</ul></Box>
    <div><Graph nodes={nodes} edges={[]} spots={spots} chosen={one ? node(one.device) ?? null : null} pulse={one && clock - times[current] < length / 40 ? { from: node(null, one.src_ip), to: node(one.device, one.dst_ip) } : null} legend={["up", "down", "unknown"].map((k) => <Mark key={k} value={k} />)} /></div>
    <Box title={one ? label(one) : t("details")}>{!one ? <p className="muted">{t("select_event")}</p> : <><Pairs items={[[t("time"), when(one.at, true)], [t("severity"), <Mark key="s" value={one.severity} />], [t("device"), one.device], [t("source"), one.src_ip], ["→", one.dst_ip], [t("username"), one.subject], [t("action"), one.kind === "event" ? one.action : null]]} />{one.clock && <p><Mark value="" tone="warn" label={t(one.clock)} /></p>}{one.message && <pre className="in-raw">{one.message}</pre>}
      <p className="in-row">{one.kind === "event" && <Go to={`/investigate?kind=event&value=${one.id}`}>{t("investigate")}</Go>}{one.kind === "incident" && <Go to={`/incidents/${one.id}`}>{t("open")}</Go>}</p></>}</Box>
    <div className="in-time in-box"><div>
      <svg viewBox="0 0 1200 56" preserveAspectRatio="none" aria-hidden="true" onClick={(e) => { const r = e.currentTarget.getBoundingClientRect(); seek(start + ((e.clientX - r.left) / r.width) * length); }}>{bars.map((b, i) => <g key={i}><rect x={i * 10 + 1} width={8} y={54 - (b.all / top) * 48} height={(b.all / top) * 48} fill="var(--s1)" opacity={0.6} /><rect x={i * 10 + 1} width={8} y={54 - (b.bad / top) * 48} height={(b.bad / top) * 48} fill="var(--c-critical)" /></g>)}
        {items.map((i, k) => i.kind === "event" ? null : <line key={k} x1={((times[k] - start) / length) * 1200} x2={((times[k] - start) / length) * 1200} y1={0} y2={7} stroke={i.kind === "incident" ? "var(--c-critical)" : i.kind === "change" ? "var(--accent-2)" : i.name === "up" ? "var(--c-healthy)" : "var(--c-medium)"} strokeWidth={3} />)}
        {marks.map((m) => <line key={m} x1={((m - start) / length) * 1200} x2={((m - start) / length) * 1200} y1={0} y2={56} stroke="var(--c-medium)" strokeDasharray="3 3" strokeWidth={2} />)}<line x1={((clock - start) / length) * 1200} x2={((clock - start) / length) * 1200} y1={0} y2={56} stroke="var(--text)" strokeWidth={2} /></svg>
      <input type="range" aria-label={t("time")} min={start} max={end} step={1000} value={clock} aria-valuetext={when(clock, true)} onChange={(e) => seek(Number(e.target.value))} />
      <div className="in-row"><button type="button" className="btn small" onClick={() => jump(current - 1)} disabled={current <= 0} aria-label={t("previous_event")}>⏮</button><button type="button" className="btn small primary" onClick={play}>{t(playing ? "pause" : "play")}</button><button type="button" className="btn small" onClick={() => { setPlaying(false); seek(start); }}>{t("stop")}</button><button type="button" className="btn small" onClick={() => jump(current + 1)} disabled={current >= items.length - 1} aria-label={t("next_event")}>⏭</button>
        <label className="nz-inline">{t("speed")}<select value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>{SPEEDS.map((s) => <option key={s} value={s}>{s}x</option>)}</select></label><b className="mono">{when(clock, true)}</b><span className="nz-gap" />{data.left_out > 0 && <Mark value="" tone="warn" label={t("left_out", { n: data.left_out })} />}
        {marks.map((m) => <button key={m} type="button" className="btn small" onClick={() => seek(m)}>⚑ {when(m, true)}</button>)}<button type="button" className="btn small" onClick={() => setMarks([...new Set([...marks, Math.round(clock)])].slice(-6))}>{t("bookmark")}</button><button type="button" className="btn small" onClick={() => { if (document.fullscreenElement) void document.exitFullscreen(); else void box.current?.requestFullscreen(); }}>{t("fullscreen")}</button></div></div></div>
  </div>;
}
