"use client";

import dynamic from "next/dynamic";
import { useMemo, useState } from "react";
import { nz, NzError } from "../nz";
import { hall, rackCounts, rackDeviceState } from "../viz/scenes";
import { Act, At, Box, Dialog, Figures, Form, Go, Lines, Mark, Page, Pairs, Table, Tabs, useLoad, useWords, type FieldShape, type Tone } from "./kit";

const Space = dynamic(() => import("../viz/space").then((m) => m.Space), { ssr: false, loading: () => <div className="nz-skeleton" style={{ height: "20rem" }} /> });

type Reading = { value: number | null; at: string | null; fresh: boolean; unit: string; source: string | null; origin: string; state: string };
type Unit = { origin: string | null; id: string; room_id: string; rack_id: string | null; kind: string; name: string; model: string; asset_id: string | null; meters: string | null; section: string; state: string; readings: Record<string, Reading> };
type Rack = { id: string; room_id: string; name: string; units: number; max_kw: number | null; used: number; temperature: number | null; power: number | null; items: { rack_id: string; asset_id: string; position: number; height: number; name: string; kind: string; address: string; reachable: boolean | null; observed_at: string | null }[] };
type Alarm = { origin: string; id: string; equipment_id: string; name: string; room: string; metric: string; severity: string; value: number; opened_at: string; cleared_at: string | null; acknowledged_at: string | null };
type Source = { id: string; name: string; protocol: string; host: string; port: number; enabled: boolean; synthetic: boolean; link: string; last_ok_at: string | null; last_reading_at: string | null; last_error: string | null; failures: number };
type Figure = { value: number | null; missing: string | null } & Record<string, unknown>;
type Centre = { at: string | null; rooms: { id: string; name: string; unit: string | null }[]; racks: Rack[]; equipment: Unit[]; alarms: Alarm[]; kpi: Record<string, Figure>; energy: { day: string; kwh: number }[]; trial: { kpi: Record<string, Figure>; energy: { day: string; kwh: number }[] } | null; sources: Source[]; can_edit: boolean; can_configure: boolean; can_acknowledge: boolean };
type Limits = Record<"low_critical" | "low_warning" | "high_warning" | "high_critical", number | null>;
type Point = { metric: string; source_id: string; source: string; address: Record<string, unknown>; scale: number; shift: number; states: Record<string, number> | null; value: number | null; at: string | null } & Limits;
type Catalog = { sections: Record<string, string[]>; metrics: Record<string, { unit: string; limits: Limits; state: boolean }>; protocols: Record<string, { port: number; needs: string[] }>; profiles: Record<string, { protocol: string; kind: string; source: string; points: Record<string, unknown>[] }>; secrets_ready: boolean };
type Ahead = { origin: string; id: string; name: string; metric: string; unit: string; state: string; hours: number; days: number; current: number | null; error?: number; per_day?: number; confidence?: number; limit?: { key: string; value: number; days: number; earliest: number; latest: number }; path?: { day: number; value: number; low: number; high: number }[]; history: [number, number][] };

/** “Load” of a UPS is a share of its power, not the loading of a file. */
export const metricKey = (metric: string) => metric === "load" ? "load_share" : metric;
/** Readings that are a state, not an amount. */
const SWITCH = new Set(["battery_fault", "cooling_fault", "cooling_running", "disk_ok", "door_open", "fire_alarm", "generator_running", "health_ok", "mains_present", "on_battery", "psu_ok", "smoke", "water_leak"]);
const linkTone: Record<string, Tone> = { receiving: "good", confirmed: "info", synthetic: "info", stale: "warn", error: "bad", not_connected: "" };
const KPI: [string, string, (v: number) => Tone][] = [["pue", "", (v) => v <= 1.6 ? "good" : v <= 2 ? "warn" : "bad"], ["power_availability", "%", (v) => v >= 99.9 ? "good" : v >= 99 ? "warn" : "bad"], ["cooling_availability", "%", (v) => v >= 99.9 ? "good" : v >= 99 ? "warn" : "bad"], ["battery", "%", (v) => v > 50 ? "good" : v > 20 ? "warn" : "bad"], ["hottest", " °C", (v) => v < 27 ? "good" : v < 32 ? "warn" : "bad"], ["rack_space", "%", (v) => v < 80 ? "" : v < 95 ? "warn" : "bad"], ["rack_power", "%", (v) => v < 80 ? "" : v < 95 ? "warn" : "bad"], ["cooling_redundancy", "", (v) => v > 1 ? "good" : v === 1 ? "warn" : "bad"]];
export const useReading = () => {
  const { t } = useWords();
  return (r: Reading | undefined) => !r || r.value === null ? "—" : r.unit ? `${r.value} ${r.unit}` : r.value ? t("yes") : t("no");
};
/** A small word beside anything that was not measured in the building. */
function Tag({ origin }: { origin: string | null | undefined }) {
  const { t } = useWords();
  return !origin || origin === "production" ? null : <> <small className="in-tag">{t(origin === "synthetic" ? "trial_data" : origin === "mixed" ? "origin_mixed" : "origin_unknown")}</small></>;
}
const stateMark = (state: string) => state === "good" ? "good" : state;

export function DataCenter({ start }: { start: string }) {
  const { t, locale } = useWords(), show = useReading();
  const load = useLoad<Centre>("/datacenter"), cat = useLoad<Catalog>("/datacenter/catalog");
  const [tab, setTab] = useState(start || "hall"), [room, setRoom] = useState(""), [flat, setFlat] = useState(false), [open, setOpen] = useState<string | null>(null), [form, setForm] = useState<string | null>(null), [token, setToken] = useState<{ path: string; token: string } | null>(null), [source, setSource] = useState<string | null>(null);
  const d = load.data;
  // Real figures first. Those of a simulator are shown when asked for, or when there is nothing else, and say so.
  const [side, setSide] = useState<"production" | "synthetic" | null>(null);
  const measured = d?.equipment.some((e) => Object.values(e.readings).some((r) => r.origin === "production"));
  const trial = d?.trial && (side ?? (measured ? "production" : "synthetic")) === "synthetic" ? d.trial : null;
  const kpi = trial?.kpi ?? d?.kpi ?? {}, energy = trial?.energy ?? d?.energy ?? [];
  const scene = useMemo(() => d ? hall(d, room || null, { device: (state) => t(state), kind: (kind, state) => `${t(kind)}. ${t(state)}` }) : null, [d, room, t]);
  const choose = (id: string) => { const rack = d?.racks.find((r) => `rack:${r.id}` === id); if (rack) setOpen(id); else if (d?.equipment.some((e) => e.id === id)) setOpen(id); else { const inside = d?.racks.find((r) => r.items.some((i) => i.asset_id === id)); if (inside) setOpen(`rack:${inside.id}`); } };
  const active = d?.alarms.filter((a) => !a.cleared_at) ?? [];
  const rows = (section: string) => d?.equipment.filter((e) => e.section === section) ?? [];
  const list = (section: string) => {
    const units = rows(section), metrics = Object.keys(cat.data?.metrics ?? {}).filter((m) => units.some((u) => u.readings[m])).slice(0, 7);
    return <Box title={t(section === "environment" ? "environment" : section)}><Table rows={units} id={(u) => u.id} onRow={(u) => setOpen(u.id)} columns={[{ key: "n", label: t("name"), cell: (u) => <>{u.name}<Tag origin={u.origin} /></> }, { key: "k", label: t("kind"), cell: (u) => t(u.kind) }, { key: "s", label: t("state"), cell: (u) => <Mark value={stateMark(u.state)} tone={u.state === "good" ? "good" : u.state === "unknown" ? "" : undefined} /> }, ...metrics.map((m) => ({ key: m, label: t(metricKey(m)), cell: (u: Unit) => { const r = u.readings[m]; return r ? <span className={r.state === "critical" ? "in-bad" : r.state === "high" ? "in-warn" : r.fresh ? undefined : "muted"} title={r.fresh ? undefined : t("why_stale")}>{show(r)}</span> : "—"; } })), { key: "a", label: t("last_update"), cell: (u) => <At value={Object.values(u.readings).map((r) => r.at).filter(Boolean).sort().at(-1)} /> }]} /></Box>;
  };
  const alarms = <Box title={`${t("alarms")} (${active.length})`}><Table size={8} rows={d?.alarms ?? []} id={(a) => a.id} onRow={(a) => setOpen(a.equipment_id)} columns={[{ key: "n", label: t("equipment"), cell: (a) => <>{a.name}<Tag origin={a.origin} /></> }, { key: "m", label: t("metric"), cell: (a) => `${t(metricKey(a.metric))}: ${SWITCH.has(a.metric) ? t(a.value ? "yes" : "no") : a.value}` }, { key: "s", label: t("severity"), cell: (a) => a.cleared_at ? <Mark value="yes" label={t("cleared")} /> : <Mark value={a.severity} /> }, { key: "o", label: t("since"), cell: (a) => <At value={a.opened_at} /> }, { key: "x", label: "", cell: (a) => a.acknowledged_at ? <span className="muted">{t("acknowledged")}</span> : d?.can_acknowledge && !a.cleared_at ? <Act path={`/datacenter/alarms/${a.id}/acknowledge`} done={load.reload}>{t("acknowledge")}</Act> : null }]} /></Box>;
  const after = () => { setForm(null); load.reload(); };
  const chosen = open?.startsWith("rack:") ? d?.racks.find((r) => `rack:${r.id}` === open) : undefined, unit = d?.equipment.find((e) => e.id === open);
  return <Page title={t("dc_title")} note={t("dc_note")} load={load} tools={d && tab === "hall" ? <><label className="nz-inline">{t("room")}<select value={room} onChange={(e) => setRoom(e.target.value)}><option value="">{t("all_rooms")}</option>{d.rooms.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}</select></label><button type="button" className="btn small" aria-pressed={!flat} onClick={() => setFlat(!flat)}>{t(flat ? "view_3d" : "view_2d")}</button></> : undefined}>{d && <>
    {d.trial && <div className={trial ? "in-trial" : "in-note"} role="group" aria-label={t("origin_col")}>{(["production", "synthetic"] as const).map((s) => <button key={s} type="button" className="btn small" aria-pressed={(s === "synthetic") === !!trial} onClick={() => setSide(s)}>{t(s === "synthetic" ? "trial_data" : "real_data")}</button>)} {trial && t("trial_note")}</div>}
    <Figures items={KPI.map(([key, unit, tone]) => { const f = kpi[key]; return { label: t(`kpi_${key}`), value: f.value === null ? <span className="muted" style={{ fontSize: ".8rem", fontWeight: 400 }}>{t(`why_${f.missing}`)}</span> : `${f.value}${unit}`, tone: f.value === null ? "" : tone(f.value) }; })} />
    <Tabs value={tab} onChange={setTab} items={[["hall", t("hall")], ["power", t("power")], ["cooling", t("cooling")], ["environment", t("environment")], ["server_room", t("server_room")], ["forecast", t("forecast")], ["sources", t("sources")], ...(d.can_edit ? [["setup", t("setup")] as [string, string]] : [])]} />
    {tab === "hall" && <p className="muted">{t("as_of")}: <At value={d.at} /></p>}
    {tab === "hall" && (!d.rooms.length ? <Box><p>{t("empty_hall")}</p></Box> : <div className="in-split">
      {flat || !scene ? <Box title={t("racks")}><Table rows={d.racks.filter((r) => !room || r.room_id === room)} id={(r) => r.id} onRow={(r) => setOpen(`rack:${r.id}`)} columns={[{ key: "n", label: t("name"), cell: (r) => r.name }, { key: "r", label: t("room"), cell: (r) => d.rooms.find((x) => x.id === r.room_id)?.name }, { key: "u", label: "U", cell: (r) => `${r.used}/${r.units}` }, { key: "p", label: t("power"), cell: (r) => r.power === null ? "—" : `${r.power}${r.max_kw ? ` / ${r.max_kw}` : ""} kW` }, { key: "t", label: t("temperature"), cell: (r) => r.temperature === null ? "—" : `${r.temperature} °C` }, { key: "d", label: t("state"), cell: (r) => { const c = rackCounts(r.items, d.at); return (["up", "down", "stale", "unknown"] as const).map((state) => `${t(state)}: ${c[state] ?? "—"}`).join(" · "); } }]} /></Box>
        : <Space bodies={scene.bodies} wires={scene.wires} floors={scene.floors} locale={locale} label={t("hall")} chosen={open} onChoose={choose} className="is-hall" />}
      {alarms}</div>)}
    {tab === "power" && <div className="in-grid">{list("power")}{energy.length > 0 && <Box title={`${t("energy")}, kWh`}><Lines series={[{ name: "kWh", values: energy.map((e) => e.kwh) }]} labels={energy.map((e) => e.day)} max={Math.max(...energy.map((e) => e.kwh))} /></Box>}</div>}
    {["cooling", "environment", "server_room"].includes(tab) && list(tab)}
    {tab === "forecast" && <Forecast />}
    {tab === "sources" && <Box title={t("sources")} tools={d.can_configure && <button type="button" className="btn small primary" onClick={() => setForm("source")}>{t("add_source")}</button>}><Table rows={d.sources} id={(s) => s.id} onRow={(s) => setSource(s.id)} columns={[{ key: "n", label: t("name"), cell: (s) => <>{s.name}{s.synthetic && <> <small className="muted">({t("link_synthetic")})</small></>}</> }, { key: "p", label: t("protocol"), cell: (s) => s.protocol }, { key: "h", label: t("host"), cell: (s) => s.host ? `${s.host}:${s.port}` : "—" }, { key: "l", label: t("link"), cell: (s) => <Mark value={s.link} tone={linkTone[s.link]} label={t(`link_${s.link}`)} /> }, { key: "r", label: t("last_update"), cell: (s) => <At value={s.last_reading_at} /> }, { key: "e", label: t("last_error"), cell: (s) => s.last_error ? t(`e_${s.last_error}`) : "—", wide: true }]} /></Box>}
    {tab === "setup" && <div className="in-grid">
      <Box title={`${t("racks")} (${d.racks.length})`} tools={<><button type="button" className="btn small" onClick={() => setForm("room")}>{t("add_room")}</button><button type="button" className="btn small" disabled={!d.rooms.length} onClick={() => setForm("rack")}>{t("add_rack")}</button></>}><Table rows={d.racks} id={(r) => r.id} onRow={(r) => setOpen(`rack:${r.id}`)} columns={[{ key: "n", label: t("name"), cell: (r) => r.name }, { key: "r", label: t("room"), cell: (r) => d.rooms.find((x) => x.id === r.room_id)?.name }, { key: "u", label: "U", cell: (r) => `${r.used}/${r.units}` }]} /></Box>
      <Box title={`${t("equipment")} (${d.equipment.length})`} tools={<button type="button" className="btn small" disabled={!d.rooms.length} onClick={() => setForm("equipment")}>{t("add_equipment")}</button>}><Table rows={d.equipment} id={(e) => e.id} onRow={(e) => setOpen(e.id)} columns={[{ key: "n", label: t("name"), cell: (e) => e.name }, { key: "k", label: t("kind"), cell: (e) => t(e.kind) }, { key: "r", label: t("room"), cell: (e) => d.rooms.find((x) => x.id === e.room_id)?.name }]} /></Box></div>}
    {chosen && <RackDialog rack={chosen} centre={d} onClose={() => setOpen(null)} reload={load.reload} />}
    {unit && cat.data && <UnitDialog unit={unit} centre={d} cat={cat.data} onClose={() => setOpen(null)} reload={load.reload} />}
    {form && form !== "source" && <Setup what={form} centre={d} cat={cat.data} onClose={() => setForm(null)} done={after} />}
    {(form === "source" || source) && cat.data && <SourceDialog key={source ?? "new"} id={source} cat={cat.data} edit={d.can_configure} onClose={() => { setForm(null); setSource(null); }} done={(made) => { if (made?.token) setToken(made as { path: string; token: string }); setForm(null); setSource(null); load.reload(); }} />}
    {token && <Dialog title={t("token_once")} onClose={() => setToken(null)}><p>{t("push_address", { path: token.path })}</p><pre className="in-raw">{token.token}</pre></Dialog>}</>}</Page>;
}

function Setup({ what, centre, cat, onClose, done }: { what: string; centre: Centre; cat: Catalog | null; onClose: () => void; done: () => void }) {
  const { t } = useWords();
  const assets = useLoad<{ rows: { id: string; name: string }[] }>(what === "equipment" ? "/passport?size=100&sort=name" : null);
  const rooms = centre.rooms.map((r): [string, string] => [r.id, r.name]);
  const fields: FieldShape[] = what === "room" ? [{ name: "name", label: t("name"), required: true, most: 120 }]
    : what === "rack" ? [{ name: "room_id", label: t("room"), type: "select", options: rooms }, { name: "name", label: t("name"), required: true, most: 80 }, { name: "units", label: t("units_u"), type: "number", value: "42", min: 1, max: 60, required: true }, { name: "max_kw", label: t("max_kw"), type: "number", min: 0, max: 200 }]
    : [{ name: "room_id", label: t("room"), type: "select", options: rooms }, { name: "kind", label: t("kind"), type: "select", options: Object.values(cat?.sections ?? {}).flat().map((k): [string, string] => [k, t(k)]) }, { name: "name", label: t("name"), required: true, most: 120 }, { name: "model", label: t("model"), most: 120 }, { name: "rack_id", label: t("rack"), type: "select", options: [["", "—"], ...centre.racks.map((r): [string, string] => [r.id, r.name])] }, { name: "asset_id", label: t("device_link"), type: "select", options: [["", "—"], ...(assets.data?.rows ?? []).map((a): [string, string] => [a.id, a.name])] }, { name: "meters", label: t("meters"), type: "select", options: [["", "—"], ["facility", t("meters_facility")], ["it", t("meters_it")]] }];
  const feeds = centre.equipment.filter((e) => e.section === "power");
  const send = async (v: Record<string, string>, form: FormData) => {
    const body: Record<string, unknown> = Object.fromEntries(Object.entries(v).map(([k, x]) => [k, x === "" ? (k === "model" ? "" : null) : ["units", "max_kw"].includes(k) ? Number(x) : x]));
    if (what === "equipment") body.feeds = form.getAll("feeds");
    await nz(`/datacenter/${what === "equipment" ? "equipment" : `${what}s`}`, { body }); done();
  };
  return <Dialog title={t(`add_${what}`)} onClose={onClose}><Form submit={t("save")} onCancel={onClose} fields={fields} onSubmit={send}>
    {what === "equipment" && feeds.length > 0 && <label className="wide"><span>{t("feeds")}</span><select name="feeds" multiple size={Math.min(feeds.length, 5)}>{feeds.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}</select></label>}</Form></Dialog>;
}

function RackDialog({ rack, centre, onClose, reload }: { rack: Rack; centre: Centre; onClose: () => void; reload: () => void }) {
  const { t } = useWords();
  const assets = useLoad<{ rows: { id: string; name: string }[] }>(centre.can_edit ? "/passport?size=100&sort=name" : null);
  const [add, setAdd] = useState(false);
  return <Dialog title={rack.name} onClose={onClose}><Figures items={[{ label: "U", value: `${rack.used}/${rack.units}` }, { label: t("power"), value: rack.power === null ? "—" : `${rack.power}${rack.max_kw ? ` / ${rack.max_kw}` : ""} kW` }, { label: t("temperature"), value: rack.temperature === null ? "—" : `${rack.temperature} °C` }]} />
    <Table size={12} rows={rack.items} id={(i) => i.asset_id} columns={[{ key: "u", label: "U", cell: (i) => i.height > 1 ? `${i.position}–${i.position + i.height - 1}` : i.position }, { key: "n", label: t("device"), cell: (i) => <Go to={`/passport/${i.asset_id}`}>{i.name}</Go> }, { key: "s", label: t("state"), cell: (i) => <Mark value={rackDeviceState(i, centre.at)} /> }, { key: "a", label: t("last_update"), cell: (i) => <At value={i.observed_at} /> }, ...(centre.can_edit ? [{ key: "x", label: "", cell: (i: Rack["items"][number]) => <Act method="DELETE" path={`/datacenter/racks/${rack.id}/items/${i.asset_id}`} ask={t("confirm_remove")} done={reload}>{t("remove")}</Act> }] : [])]} />
    {centre.can_edit && (add ? <Form submit={t("save")} onCancel={() => setAdd(false)} fields={[{ name: "asset_id", label: t("device"), type: "select", options: (assets.data?.rows ?? []).map((a): [string, string] => [a.id, a.name]), required: true }, { name: "position", label: t("position_u"), type: "number", min: 1, max: rack.units, required: true }, { name: "height", label: t("units_u"), type: "number", min: 1, max: rack.units, value: "1", required: true }]} onSubmit={async (v) => { await nz(`/datacenter/racks/${rack.id}/items`, { method: "PUT", body: { asset_id: v.asset_id, position: Number(v.position), height: Number(v.height) } }); setAdd(false); reload(); }} />
      : <p className="in-row"><button type="button" className="btn small" onClick={() => setAdd(true)}>{t("put_device")}</button><Act method="DELETE" path={`/datacenter/racks/${rack.id}`} ask={t("confirm_remove")} done={() => { onClose(); reload(); }}>{t("remove")}</Act></p>)}</Dialog>;
}

function UnitDialog({ unit, centre, cat, onClose, reload }: { unit: Unit; centre: Centre; cat: Catalog; onClose: () => void; reload: () => void }) {
  const { t } = useWords(), show = useReading();
  const [hours, setHours] = useState(24), [edit, setEdit] = useState(false);
  const load = useLoad<{ points: Point[]; series: Record<string, { t: string; v: number; low: number; high: number }[]>; alarms: Alarm[] }>(`/datacenter/equipment/${unit.id}?hours=${hours}`);
  const d = load.data, drawn = Object.entries(d?.series ?? {}).filter(([m, s]) => !cat.metrics[m]?.state && s.length > 1);
  return <Dialog title={`${unit.name} · ${t(unit.kind)}`} onClose={onClose} wide>
    <Pairs items={[[t("room"), centre.rooms.find((r) => r.id === unit.room_id)?.name], [t("rack"), centre.racks.find((r) => r.id === unit.rack_id)?.name], [t("model"), unit.model], [t("meters"), unit.meters && t(`meters_${unit.meters}`)]]} />
    <Table size={14} rows={Object.entries(unit.readings)} id={([m]) => m} empty={t("e_no_points")} columns={[{ key: "m", label: t("metric"), cell: ([m]) => t(metricKey(m)) }, { key: "v", label: t("value"), cell: ([, r]) => show(r) }, { key: "s", label: t("state"), cell: ([, r]) => <Mark value={stateMark(r.state)} tone={r.state === "good" ? "good" : r.state === "unknown" ? "" : undefined} /> }, { key: "a", label: t("last_update"), cell: ([, r]) => <At value={r.at} /> }, { key: "o", label: t("source"), cell: ([, r]) => <>{r.source ?? "—"}<Tag origin={r.origin} /></> }]} />
    {drawn.length > 0 && <><label className="nz-inline">{t("period")}<select value={hours} onChange={(e) => setHours(Number(e.target.value))}>{([[24, "hours_24"], [168, "days_7"], [720, "days_30"]] as const).map(([h, w]) => <option key={h} value={h}>{t(w)}</option>)}</select></label><div className="in-grid">{drawn.map(([m, s]) => <Box key={m} title={`${t(metricKey(m))}${cat.metrics[m]?.unit ? `, ${cat.metrics[m].unit}` : ""}`}><Lines series={[{ name: t(metricKey(m)), values: s.map((x) => x.v) }]} labels={s.map((x) => new Date(x.t).toLocaleString([], { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }))} max={Math.max(...s.map((x) => x.v), 1)} /></Box>)}</div></>}
    {centre.can_configure && d && (edit ? <Points unit={unit} points={d.points} centre={centre} cat={cat} onCancel={() => setEdit(false)} done={() => { setEdit(false); load.reload(); reload(); }} /> : <p className="in-row"><button type="button" className="btn small" disabled={!centre.sources.length} onClick={() => setEdit(true)}>{t("points")}</button><Act method="DELETE" path={`/datacenter/equipment/${unit.id}`} ask={t("confirm_remove")} done={() => { onClose(); reload(); }}>{t("remove")}</Act></p>)}</Dialog>;
}

function Points({ unit, points, centre, cat, onCancel, done }: { unit: Unit; points: Point[]; centre: Centre; cat: Catalog; onCancel: () => void; done: () => void }) {
  const { t } = useWords();
  const bare = points.map((p) => ({ metric: p.metric, source_id: p.source_id, address: p.address, ...(p.scale !== 1 ? { scale: p.scale } : {}), ...(p.shift ? { shift: p.shift } : {}), ...(p.states ? { states: p.states } : {}), limits: { low_critical: p.low_critical, low_warning: p.low_warning, high_warning: p.high_warning, high_critical: p.high_critical } }));
  const [text, setText] = useState(JSON.stringify(bare, null, 1)), [source, setSource] = useState(centre.sources[0]?.id ?? "");
  const speaks = centre.sources.find((s) => s.id === source)?.protocol, ready = Object.entries(cat.profiles).filter(([, p]) => p.protocol === speaks && p.kind === unit.kind);
  return <Box title={t("points")}><p className="muted">{t("profile_note")}</p><p className="in-row"><label className="nz-inline">{t("source")}<select value={source} onChange={(e) => setSource(e.target.value)}>{centre.sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>{ready.map(([key, p]) => <button key={key} type="button" className="btn small" title={p.source} onClick={() => setText(JSON.stringify(p.points.map((x) => ({ ...x, source_id: source })), null, 1))}>{t("use_profile")}: {p.source}</button>)}</p>
    <Form key={text} submit={t("save")} onCancel={onCancel} fields={[{ name: "points", label: t("points_json"), type: "area", rows: 14, value: text, required: true, most: 60000 }]} onSubmit={async (v) => { let body: unknown; try { body = JSON.parse(v.points); } catch { throw new NzError(422, "bad_json"); } setText(v.points); await nz(`/datacenter/equipment/${unit.id}/points`, { method: "PUT", body }); done(); }} /></Box>;
}

function SourceDialog({ id, cat, edit, onClose, done }: { id: string | null; cat: Catalog; edit: boolean; onClose: () => void; done: (made?: { token: string | null; path: string | null }) => void }) {
  const { t } = useWords();
  const one = useLoad<Source & { username: string; tls: string; interval_seconds: number; timeout_seconds: number; has_secret: boolean; options: Record<string, string>; errors: { at: string; code: string }[] }>(id ? `/datacenter/sources/${id}` : null);
  const [protocol, setProtocol] = useState("snmp"), [test, setTest] = useState<{ ok: boolean; error: string | null; readings?: { equipment: string; metric: string; value: unknown }[] } | null>(null);
  const d = one.data, p = d?.protocol ?? protocol, push = p === "webhook";
  if (id && !d) return null;
  const fields: FieldShape[] = [{ name: "name", label: t("name"), required: true, most: 80, value: d?.name }, ...(push ? [] : [{ name: "host", label: t("host"), required: true, most: 253, value: d?.host }, { name: "port", label: t("port"), type: "number", min: 1, max: 65535, value: String(d?.port ?? cat.protocols[p].port) }, ...(["modbus", "nut"].includes(p) ? [] : [{ name: "username", label: t("username"), most: 120, value: d?.username }, { name: "secret", label: t("password"), type: "password", hint: d?.has_secret ? t("secret_kept") : undefined }, ...(p === "snmp" ? [{ name: "second_secret", label: t("privacy_password"), type: "password" }] : [])]), { name: "tls", label: t("tls"), type: "select", options: [["verify", t("yes")], ["off", t("no")]], value: d?.tls ?? (["snmp", "modbus", "nut"].includes(p) ? "off" : "verify") }, { name: "interval_seconds", label: t("interval_s"), type: "number", min: 30, max: 86400, value: String(d?.interval_seconds ?? 60) }, { name: "timeout_seconds", label: t("timeout_s"), type: "number", min: 1, max: 30, value: String(d?.timeout_seconds ?? 5) }]), { name: "synthetic", label: t("synthetic_mark"), type: "check", value: d?.synthetic ? "1" : "" }, { name: "enabled", label: t("enabled"), type: "check", value: d && !d.enabled ? "" : "1" }] as FieldShape[];
  return <Dialog title={d?.name ?? t("add_source")} onClose={onClose}>
    {!id && <label className="nz-inline">{t("protocol")}<select value={protocol} onChange={(e) => setProtocol(e.target.value)}>{Object.keys(cat.protocols).map((k) => <option key={k} value={k}>{k}</option>)}</select></label>}
    {d && <p className="in-row"><Mark value={d.last_error ? "failed" : "connected"} label={d.last_error ? t(`e_${d.last_error}`) : <At value={d.last_ok_at} />} />{edit && !push && <Act path={`/datacenter/sources/${id}/test`} done={(r) => { setTest(r as typeof test); one.reload(); }}>{t("test")}</Act>}</p>}
    {test && (test.ok ? <Table size={12} rows={test.readings ?? []} id={(r) => r.equipment + r.metric} columns={[{ key: "e", label: t("equipment"), cell: (r) => r.equipment }, { key: "m", label: t("metric"), cell: (r) => t(metricKey(r.metric)) }, { key: "v", label: t("value"), cell: (r) => String(r.value ?? "—") }]} /> : <p className="error" role="alert">{t(`e_${test.error}`)}</p>)}
    {edit && <Form key={p} submit={t("save")} onCancel={onClose} fields={fields} onSubmit={async (v) => {
      const body = { name: v.name, protocol: p, synthetic: v.synthetic === "1", enabled: v.enabled === "1", ...(push ? {} : { host: v.host, port: Number(v.port) || 0, username: v.username ?? "", secret: v.secret || null, second_secret: v.second_secret || null, tls: v.tls, interval_seconds: Number(v.interval_seconds), timeout_seconds: Number(v.timeout_seconds), options: d?.options ?? {} }) };
      const made = await nz<{ token: string | null; path: string | null }>(id ? `/datacenter/sources/${id}` : "/datacenter/sources", { method: id ? "PUT" : "POST", body }); done(made ?? undefined);
    }} />}
    {d && d.errors.length > 0 && <Table size={5} rows={d.errors} id={(e) => e.at} columns={[{ key: "a", label: t("time"), cell: (e) => <At value={e.at} /> }, { key: "c", label: t("last_error"), cell: (e) => t(`e_${e.code}`) }]} />}
    {edit && id && <Act method="DELETE" path={`/datacenter/sources/${id}`} ask={t("confirm_remove")} done={() => done()}>{t("remove")}</Act>}</Dialog>;
}

function Forecast() {
  const { t } = useWords();
  const load = useLoad<{ items: Ahead[]; dates: { id: string; title: string; kind: string; due_on: string; days: number }[]; disks: { name: string; mount: string; days: number | null }[] }>("/forecasts");
  const [open, setOpen] = useState<Ahead | null>(null), d = load.data;
  const word = (x: Ahead) => x.state === "trend" ? t("trend_yes") : t(x.state);
  return <Page title="" load={load}>{d && <><p className="muted in-note">{t("forecast_note")}</p><div className="in-grid">
    <Box title={t("forecast")} wide><Table rows={d.items} id={(x) => x.id + x.metric} onRow={setOpen} columns={[{ key: "n", label: t("equipment"), cell: (x) => <>{x.name}<Tag origin={x.origin} /></> }, { key: "m", label: t("metric"), cell: (x) => t(metricKey(x.metric)) }, { key: "c", label: t("current_value"), cell: (x) => x.current === null ? "—" : `${x.current} ${x.unit}` }, { key: "s", label: t("state"), cell: (x) => <Mark value={x.state} tone={x.limit ? "warn" : x.state === "trend" ? "info" : ""} label={word(x)} /> }, { key: "p", label: t("per_day"), cell: (x) => x.state === "trend" && x.per_day !== undefined ? `${x.per_day > 0 ? "+" : ""}${x.per_day} ${x.unit}` : "—" }, { key: "l", label: t("reaches"), cell: (x) => x.limit ? t("in_days", { n: x.limit.days, a: x.limit.earliest, b: x.limit.latest }) : x.state === "trend" ? t("not_soon") : "—" }, { key: "q", label: t("confidence"), cell: (x) => x.confidence ? `${x.confidence}%` : "—" }, { key: "e", label: t("trial_error"), cell: (x) => x.error === undefined ? "—" : `±${x.error} ${x.unit}` }, { key: "h", label: t("data_volume"), cell: (x) => t("hours_of_days", { h: x.hours, d: x.days }) }]} /></Box>
    <Box title={t("known_dates")}><Table size={8} rows={d.dates} id={(x) => x.id} columns={[{ key: "t", label: t("title"), cell: (x) => x.title }, { key: "d", label: t("due"), cell: (x) => x.due_on }, { key: "n", label: t("state"), cell: (x) => <Mark value="" tone={x.days < 0 ? "bad" : x.days <= 14 ? "warn" : "good"} label={x.days < 0 ? t("days_late", { n: -x.days }) : t("days_left", { n: x.days })} /> }]} /></Box>
    {d.disks.length > 0 && <Box title={t("disks")}><Table size={8} rows={d.disks} id={(x) => x.name + x.mount} columns={[{ key: "n", label: t("name"), cell: (x) => `${x.name} ${x.mount}` }, { key: "d", label: t("reaches"), cell: (x) => t("days_left", { n: x.days ?? "—" }) }]} /></Box>}</div>
    {open && <Dialog title={`${open.name} · ${t(metricKey(open.metric))}`} onClose={() => setOpen(null)} wide>{(() => { const past = open.history, next = open.path?.filter((p) => p.day > 0) ?? [], blank = <X,>(n: number, v: X) => Array.from({ length: n }, () => v), top = Math.max(...past.map((p) => p[1]), ...next.map((p) => p.high), open.limit?.value ?? 0, 1);
      return <Lines height={190} max={top} labels={[...past.map((p) => `${p[0]}`), ...next.map((p) => `+${p.day}`)]} series={[{ name: t(metricKey(open.metric)), values: [...past.map((p) => p[1]), ...blank(next.length, null)] }, ...(next.length ? [{ name: t("forecast"), values: [...blank(past.length, null), ...next.map((p) => p.value)] }, { name: `${t("forecast")} −`, values: [...blank(past.length, null), ...next.map((p) => p.low)] }, { name: `${t("forecast")} +`, values: [...blank(past.length, null), ...next.map((p) => p.high)] }] : [])]} />; })()}</Dialog>}</>}</Page>;
}
