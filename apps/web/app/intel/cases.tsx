"use client";

import { Fragment, useState } from "react";
import { nz } from "../nz";
import { utcStamp } from "../boards/format";
import { AutoCaseView, scoreTone, type AutoCase } from "./alerts";
import { Act, At, Box, Dialog, Figures, Form, Go, Mark, Page, Pairs, percent, Table, Tabs, useLoad, useWords } from "./kit";

type Ev = { id: number; at: string; family: string; category: string; severity: string; name: string; device: string | null; subject: string | null; src_ip: string | null; dst_ip: string | null; dst_port: number | null; src_country: string | null; action: string | null; message: string };
type Fact = { code: string; n: number; name?: string; of?: number; kind: string; refs: (string | number)[] };
type Found = {
  target: { label: string; ips: string[] }; events: Ev[] | null; peers: { ip: string; n: number; last: string; country: string | null }[] | null; users: { name: string; n: number; last: string }[] | null; logs: { id: number; at: string; hostname: string | null; message: string }[] | null;
  incidents: { id: string; seq: number; title: string; severity: string; status: string; at: string }[] | null; findings: { id: string; title: string; severity: string; status: string }[] | null; changes: { id: number; at: string; action: string; name: string; actor: string | null }[] | null;
  intel: { kind: string; value: string; label: string; confidence: number | null }[]; assets: { id: string; name: string; address: string; kind: string; owner: string | null; monitoring: string; risk: number | null }[]; services: { id: string; name: string; criticality: number | null }[]; timeline: { at: string; kind: string; id: string | number; severity: string; text: string; sub: string | null }[];
  analysis: { facts: Fact[]; causes: { code: string; confidence: number; n: number }[]; missing: { code: string; what: string }[]; questions: string[]; actions: string[]; confidence: string; impact: number | null };
};
type Case = { id: string; seq: number; kind: string; value: string; title: string; state: string; conclusion: string; created_at: string; author: string | null; notes: { id: number; text: string; at: string; author: string | null; reference: { kind: string; id: string; text?: string } | null }[]; evidence: { id: string; name: string }[]; can_edit: boolean };
const KINDS: [string, string][] = [["ip", "address"], ["hostname", "hostname"], ["username", "username"], ["domain", "domain"], ["hash", "hash"], ["asset", "asset"], ["service", "service"], ["incident", "incident"], ["alert", "outage"], ["event", "event"]];

export function Investigate({ kind: k0, value: v0, caseId }: { kind: string; value: string; caseId: string }) {
  const { t } = useWords();
  const [kind, setKind] = useState(k0 || "ip"), [text, setText] = useState(v0), [ask, setAsk] = useState(v0 ? { kind: k0 || "ip", value: v0 } : null), [hours, setHours] = useState(168), [tab, setTab] = useState("overview"), [open, setOpen] = useState<string | null>(caseId || null), [raw, setRaw] = useState<Ev | null>(null), [form, setForm] = useState(false);
  const list = useLoad<{ cases: (Omit<Case, "notes"> & { notes: number; origin: string; telemetry: string; stage: string; score: number | null; severity: string | null; paused_at: string | null; owner: string | null; due_at: string | null })[]; can_edit: boolean }>("/investigations");
  const one = useLoad<Case & { origin: string }>(open ? `/investigations/${open}` : null);
  const auto = one.data?.origin === "auto" && !ask;
  const query = ask ?? (one.data && !auto ? { kind: one.data.kind, value: one.data.value } : null);
  const load = useLoad<Found>(query ? `/investigations/lookup?kind=${query.kind}&value=${encodeURIComponent(query.value)}&hours=${hours}` : null);
  const d = load.data, a = d?.analysis;
  const show = (id: string | number) => { const e = d?.events?.find((x) => String(x.id) === String(id)); if (e) setRaw(e); };
  const refs = (f: Fact) => f.kind === "events" ? f.refs.map((r) => <button key={r} type="button" className="nz-link" onClick={() => show(r)}>#{r}</button>) : f.kind === "incidents" ? f.refs.map((r) => <Go key={r} to={`/incidents/${r}`}>{t("original")}</Go>) : f.kind === "findings" ? f.refs.map((r) => <Go key={r} to={`/vulnerabilities/${r}`}>{t("original")}</Go>) : null;
  const events = <Table size={12} rows={d?.events ?? []} id={(e) => String(e.id)} onRow={setRaw} columns={[{ key: "a", label: t("time"), cell: (e) => <At value={e.at} /> }, { key: "s", label: t("severity"), cell: (e) => <Mark value={e.severity} /> }, { key: "n", label: t("event"), cell: (e) => e.name }, { key: "i", label: t("source"), cell: (e) => e.src_ip ?? "—" }, { key: "d", label: t("device"), cell: (e) => e.device ?? "—" }, { key: "x", label: t("action"), cell: (e) => e.action ?? "—" }]} />;
  return <Page title={t("investigation")} note={`${t("rules_engine")} ${t("no_person")}`} tools={<form className="in-row" onSubmit={(e) => { e.preventDefault(); if (text.trim()) { setOpen(null); setAsk({ kind, value: text.trim() }); setTab("overview"); } }}>
    <label className="nz-inline">{t("what")}<select value={kind} onChange={(e) => setKind(e.target.value)}>{KINDS.map(([k, w]) => <option key={k} value={k}>{t(w)}</option>)}</select></label><label className="nz-find"><input aria-label={t("value")} value={text} onChange={(e) => setText(e.target.value)} placeholder="203.0.113.7" maxLength={200} /></label>
    <label className="nz-inline">{t("period")}<select value={hours} onChange={(e) => setHours(Number(e.target.value))}>{([[24, "hours_24"], [168, "days_7"], [720, "days_30"]] as const).map(([h, w]) => <option key={h} value={h}>{t(w)}</option>)}</select></label><button className="btn small primary">{t("investigate")}</button></form>}>
    {auto && one.data && <AutoCaseView one={{ data: one.data as unknown as AutoCase, reload: one.reload }} onBack={() => { setOpen(null); list.reload(); }} />}
    {!query && !auto && !open && <Box title={t("cases")}>{list.data && <Table rows={list.data.cases} id={(c) => c.id} onRow={(c) => { setAsk(null); setOpen(c.id); }} columns={[{ key: "t", label: t("title"), cell: (c) => <>{`#${c.seq} ${c.title}`}{c.telemetry !== "production" && <> <small className="in-tag">{t(c.telemetry === "synthetic" ? "trial_data" : "origin_unknown")}</small></>}</>, wide: true }, { key: "r", label: t("score"), cell: (c) => c.score === null ? "—" : <Mark value="" tone={scoreTone(c.score)} label={c.score} /> }, { key: "k", label: t("kind"), cell: (c) => c.origin === "auto" ? t("auto_case") : `${t(KINDS.find(([k]) => k === c.kind)?.[1] ?? c.kind)}: ${c.value}` }, { key: "s", label: t("stage"), cell: (c) => <Mark value="" tone={c.state === "closed" ? "good" : "warn"} label={`${t(`st_${c.stage}`)}${c.paused_at ? `, ${t("paused").toLowerCase()}` : ""}`} /> }, { key: "o", label: t("owner"), cell: (c) => c.owner ?? "—" }, { key: "u", label: t("due"), cell: (c) => c.state === "closed" ? "—" : <At value={c.due_at} /> }, { key: "n", label: t("notes"), cell: (c) => c.notes }, { key: "a", label: t("author"), cell: (c) => c.author ?? "Nazar" }, { key: "d", label: t("time"), cell: (c) => <At value={c.created_at} /> }]} />}</Box>}
    {load.error ? <LoadError load={load} /> : null}{query && load.loading && <p className="nz-state" role="status">{t("loading")}…</p>}
    {d && a && <>
      <div className="in-row"><h2 className="nz-title">{one.data ? `#${one.data.seq} ${one.data.title}` : d.target.label}</h2><span className="nz-gap" />{!open && list.data?.can_edit && <button type="button" className="btn small" onClick={() => setForm(true)}>{t("open_case")}</button>}<button type="button" className="btn small" onClick={() => { setAsk(null); setOpen(null); }}>{t("cases")}</button><button type="button" className="btn small" onClick={() => window.print()}>PDF</button></div>
      <Figures items={[{ label: t("events"), value: d.events?.length ?? "—" }, { label: t("incidents"), value: d.incidents?.length ?? "—" }, { label: t("assets"), value: d.assets.length }, { label: t("services"), value: d.services.length }, { label: t("confidence"), value: t(a.confidence) }, { label: t("impact"), value: a.impact === null ? t("unknown") : t(`c${a.impact}`) }]} />
      <Tabs value={tab} onChange={setTab} items={[["overview", t("overview")], ["timeline", t("timeline")], ["events", t("events")], ["related", t("related")], ...(one.data ? [["notes", `${t("notes")} (${one.data.notes.length})`] as [string, string]] : [])]} />
      {tab === "overview" && <div className="in-grid">
        <Box title={t("facts")}>{a.facts.length ? <ul>{a.facts.map((f) => <li key={f.code}>{t(`fact_${f.code}`, f)} {refs(f)}</li>)}</ul> : <p className="muted">{t("none")}</p>}</Box>
        <Box title={t("causes")}>{a.causes.length ? <ul>{a.causes.map((c) => <li key={c.code}>{t(c.code, c)} <small className="muted">{t("confidence")}: {percent(c.confidence)}</small></li>)}</ul> : <p className="muted">{t("none")}</p>}</Box>
        <Box title={t("recommended")}>{a.actions.length ? <ol>{a.actions.map((x) => <li key={x}>{t(x)}</li>)}</ol> : <p className="muted">{t("none")}</p>}</Box>
        <Box title={t("gaps")}><ul>{a.missing.map((m, i) => <li key={i}>{t(`gap_${m.code}`, { what: t(m.what) })}</li>)}</ul></Box>
        <Box title={t("questions")}>{a.questions.length ? <ul>{a.questions.map((q) => <li key={q}>{t(q)}</li>)}</ul> : <p className="muted">{t("none")}</p>}</Box></div>}
      {tab === "timeline" && <Box><Table size={15} rows={d.timeline} id={(x) => `${x.kind}${x.id}`} onRow={(x) => x.kind === "event" && show(x.id)} columns={[{ key: "a", label: t("time"), cell: (x) => <At value={x.at} /> }, { key: "k", label: t("kind"), cell: (x) => t(x.kind) }, { key: "s", label: t("severity"), cell: (x) => <Mark value={x.severity} /> }, { key: "t", label: t("name"), cell: (x) => x.text, wide: true }, { key: "u", label: t("details"), cell: (x) => x.sub ?? "—" }]} /></Box>}
      {tab === "events" && <Box>{d.events ? events : <p className="muted">{t("hidden_right")}</p>}</Box>}
      {tab === "related" && <div className="in-grid">
        <Box title={t("assets")}><Table size={5} rows={d.assets} id={(x) => x.id} columns={[{ key: "n", label: t("name"), cell: (x) => <Go to={`/passport/${x.id}`}>{x.name}</Go> }, { key: "o", label: t("owner"), cell: (x) => x.owner ?? "—" }, { key: "m", label: t("monitoring"), cell: (x) => <Mark value={x.monitoring} /> }, { key: "r", label: t("risk"), cell: (x) => x.risk ?? "—" }]} /></Box>
        <Box title={t("peers")}><Table size={8} rows={d.peers ?? []} id={(x) => x.ip} columns={[{ key: "i", label: t("address"), cell: (x) => <button type="button" className="nz-link" onClick={() => { setKind("ip"); setText(x.ip); setOpen(null); setAsk({ kind: "ip", value: x.ip }); }}>{x.ip}</button> }, { key: "n", label: t("count"), cell: (x) => x.n }, { key: "c", label: t("country"), cell: (x) => x.country ?? "—" }]} /></Box>
        <Box title={t("users")}><Table size={8} rows={d.users ?? []} id={(x) => x.name} columns={[{ key: "n", label: t("username"), cell: (x) => x.name }, { key: "c", label: t("count"), cell: (x) => x.n }]} /></Box>
        <Box title={t("incidents")}><Table size={6} rows={d.incidents ?? []} id={(x) => x.id} columns={[{ key: "n", label: t("name"), cell: (x) => <Go to={`/incidents/${x.id}`}>{`#${x.seq} ${x.title}`}</Go> }, { key: "s", label: t("severity"), cell: (x) => <Mark value={x.severity} /> }]} /></Box>
        <Box title={t("findings")}>{d.findings ? <Table size={6} rows={d.findings} id={(x) => x.id} columns={[{ key: "n", label: t("name"), cell: (x) => <Go to={`/vulnerabilities/${x.id}`}>{x.title}</Go> }, { key: "s", label: t("severity"), cell: (x) => <Mark value={x.severity} /> }]} /> : <p className="muted">{t("hidden_right")}</p>}</Box>
        <Box title={t("intel")}><Table size={6} rows={d.intel} id={(x) => x.kind + x.value + x.label} columns={[{ key: "v", label: t("value"), cell: (x) => x.value }, { key: "l", label: t("source"), cell: (x) => x.label || "—" }]} /></Box>
        <Box title={t("changes")}><Table size={6} rows={d.changes ?? []} id={(x) => String(x.id)} columns={[{ key: "a", label: t("time"), cell: (x) => <At value={x.at} /> }, { key: "n", label: t("name"), cell: (x) => `${x.name} ${t(x.action === "created" ? "created_" : x.action)}` }, { key: "u", label: t("author"), cell: (x) => x.actor ?? "—" }]} /></Box>
        <Box title={t("logs")}><Table size={6} rows={d.logs ?? []} id={(x) => String(x.id)} columns={[{ key: "a", label: t("time"), cell: (x) => <At value={x.at} /> }, { key: "m", label: t("raw"), cell: (x) => <span className="mono">{x.message}</span>, wide: true }]} /></Box></div>}
      {tab === "notes" && one.data && <Box title={t("notes")}><ul>{one.data.notes.map((n) => <li key={n.id}><At value={n.at} /> <b>{n.author}</b>: {n.text}{n.reference?.kind === "event" && <button type="button" className="nz-link" onClick={() => show(n.reference!.id)}>#{n.reference.id}</button>}</li>)}</ul>
        {one.data.state === "open" && one.data.can_edit ? <><Form key={one.data.notes.length} submit={t("add_note")} fields={[{ name: "text", label: t("note"), type: "area", required: true, most: 4000 }]} onSubmit={async (v) => { await nz(`/investigations/${open}/notes`, { body: { text: v.text } }); one.reload(); }} /><Form submit={t("close_case")} fields={[{ name: "conclusion", label: t("conclusion"), type: "area", required: true, most: 4000 }]} onSubmit={async (v) => { await nz(`/investigations/${open}/close`, { body: v }); one.reload(); list.reload(); }} /></> : one.data.conclusion && <p><b>{t("conclusion")}:</b> {one.data.conclusion}</p>}</Box>}
    </>}
    {raw && <Dialog title={raw.name} onClose={() => setRaw(null)}><Pairs items={[["ID", String(raw.id)], [t("time"), <At key="a" value={raw.at} />], [t("severity"), <Mark key="s" value={raw.severity} />], [t("source"), raw.src_ip], ["→", [raw.dst_ip, raw.dst_port].filter(Boolean).join(":")], [t("country"), raw.src_country], [t("device"), raw.device], [t("username"), raw.subject], [t("action"), raw.action]]} /><h3>{t("raw")}</h3><pre className="in-raw">{raw.message || "—"}</pre>
      {open && one.data?.state === "open" && one.data.can_edit && <Act path={`/investigations/${open}/notes`} body={{ text: `${raw.name} (${raw.severity})`, reference: { kind: "event", id: String(raw.id) } }} done={() => { one.reload(); setRaw(null); }}>{t("add_note")}</Act>}</Dialog>}
    {form && query && <Dialog title={t("open_case")} onClose={() => setForm(false)}><Form submit={t("open_case")} fields={[{ name: "title", label: t("title"), required: true, most: 200, value: d?.target.label }]} onSubmit={async (v) => { const made = await nz<{ id: string }>("/investigations", { body: { ...query, title: v.title } }); setForm(false); setOpen(made.id); setTab("notes"); list.reload(); }} /></Dialog>}
  </Page>;
}
const LoadError = ({ load }: { load: { error: unknown; reload: () => void; data: unknown; loading: boolean } }) => <Page title="" load={load} />;

type Item = { id: string; seq: number; name: string; source: string; size: number; sha256: string; collected_at: string; created_at: string; author: string | null; incident: number | null; incident_id: string | null };
const base64 = async (file: File) => { const bytes = new Uint8Array(await file.arrayBuffer()); let text = ""; for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192)); return btoa(text); };
export function Evidence() {
  const { t } = useWords();
  const load = useLoad<{ items: Item[]; can_edit: boolean; can_download: boolean }>("/evidence");
  const [open, setOpen] = useState<string | null>(null), [form, setForm] = useState(false), [check, setCheck] = useState<boolean | null>(null);
  const one = useLoad<Item & { description: string; log: { action: string; at: string; actor: string | null }[] }>(open ? `/evidence/${open}` : null);
  return <Page title={t("evidence_center")} load={load} tools={load.data?.can_edit && <button type="button" className="btn small primary" onClick={() => setForm(true)}>{t("register")}</button>}>
    <Box><Table rows={load.data?.items ?? []} id={(i) => i.id} onRow={(i) => { setOpen(i.id); setCheck(null); }} columns={[{ key: "n", label: t("name"), cell: (i) => `#${i.seq} ${i.name}` }, { key: "s", label: t("source"), cell: (i) => i.source }, { key: "z", label: t("size"), cell: (i) => `${Math.max(1, Math.round(i.size / 1024))} KB` }, { key: "h", label: "SHA-256", cell: (i) => <span className="mono">{i.sha256.slice(0, 16)}…</span> }, { key: "i", label: t("linked_incident"), cell: (i) => i.incident ? <Go to={`/incidents/${i.incident_id}`}>{`#${i.incident}`}</Go> : "—" }, { key: "a", label: t("author"), cell: (i) => i.author ?? "—" }, { key: "d", label: t("time"), cell: (i) => <At value={i.created_at} /> }]} /></Box>
    {open && one.data && <Dialog title={one.data.name} onClose={() => { setOpen(null); }}><Pairs items={[[t("source"), one.data.source], [t("description"), one.data.description], ["SHA-256", <span key="h" className="mono">{one.data.sha256}</span>], [t("time"), <At key="t" value={one.data.collected_at} />]]} />
      <p className="in-row"><Act path={`/evidence/${open}/verify`} disabled={!load.data?.can_edit} done={(r) => { setCheck((r as { intact: boolean }).intact); one.reload(); }}>{t("verify")}</Act>{check !== null && <Mark value={check ? "yes" : "no"} label={t(check ? "intact" : "mismatch")} />}{load.data?.can_download && <a className="btn small" href={`/api/nz/evidence/${open}/file`} download>{t("download")}</a>}</p>
      <h3>{t("custody")}</h3><Table size={8} rows={one.data.log} id={(l) => l.at + l.action} columns={[{ key: "a", label: t("time"), cell: (l) => <At value={l.at} /> }, { key: "x", label: t("action"), cell: (l) => t(l.action) }, { key: "u", label: t("author"), cell: (l) => l.actor ?? "—" }]} /></Dialog>}
    {form && <Dialog title={t("register")} onClose={() => setForm(false)}><Form submit={t("save")} onCancel={() => setForm(false)} fields={[{ name: "file", label: t("file"), type: "file", required: true, hint: t("largest") }, { name: "name", label: t("name"), required: true, most: 200 }, { name: "source", label: t("source"), required: true, most: 200 }, { name: "description", label: t("description"), type: "area", most: 2000 }]} onSubmit={async (v, f) => { const file = f.get("file") as File; const { NzError } = await import("../nz"); if (file.size > 200_000) throw new NzError(413, "too_large"); await nz("/evidence", { body: { name: v.name, source: v.source, description: v.description, media_type: file.type || "application/octet-stream", content: await base64(file) } }); setForm(false); load.reload(); }} /></Dialog>}</Page>;
}

type Lesson = { id: string; seq: number; title: string; severity: string; resolved_at: string; cause: string | null; worked: string | null; improve: string | null; author: string | null };
export function Lessons() {
  const { t } = useWords();
  const load = useLoad<{ incidents: Lesson[]; can_edit: boolean }>("/lessons");
  const [open, setOpen] = useState<Lesson | null>(null), [q, setQ] = useState("");
  const rows = (load.data?.incidents ?? []).filter((r) => `${r.title} ${r.cause ?? ""} ${r.worked ?? ""} ${r.improve ?? ""}`.toLowerCase().includes(q.toLowerCase()));
  return <Page title={t("lessons")} note={t("lessons_note")} load={load} tools={<label className="nz-find"><input type="search" aria-label={t("search")} placeholder={t("search")} value={q} onChange={(e) => setQ(e.target.value)} /></label>}>
    <Box><Table rows={rows} id={(r) => r.id} onRow={setOpen} columns={[{ key: "t", label: t("incident"), cell: (r) => `#${r.seq} ${r.title}` }, { key: "s", label: t("severity"), cell: (r) => <Mark value={r.severity} /> }, { key: "c", label: t("cause"), cell: (r) => r.cause ?? <Mark value="" tone="warn" label={t("no_lesson")} />, wide: true }, { key: "i", label: t("improve"), cell: (r) => r.improve || "—", wide: true }, { key: "a", label: t("author"), cell: (r) => r.author ?? "—" }]} /></Box>
    {open && <Dialog title={`#${open.seq} ${open.title}`} onClose={() => setOpen(null)}>{load.data?.can_edit ? <Form submit={t("save")} onCancel={() => setOpen(null)} fields={(["cause", "worked", "improve"] as const).map((k) => ({ name: k, label: t(k), type: "area" as const, value: open[k] ?? "", required: k === "cause", most: 2000 }))} onSubmit={async (v) => { await nz(`/lessons/${open.id}`, { method: "PUT", body: v }); setOpen(null); load.reload(); }} /> : <Pairs items={[[t("cause"), open.cause], [t("worked"), open.worked], [t("improve"), open.improve]]} />}</Dialog>}</Page>;
}

type Facts = { counts: Record<string, number>; incidents: { id: string; seq: number; title: string; severity: string; status: string; assignee: string | null }[]; alerts: { id: string; device_name: string; opened_at: string; acknowledged?: boolean }[] };
type Shift = { id: string; seq: number; starts_at: string; ends_at: string; facts: Facts; note: string; accepted_at: string | null; giver: string | null; taker: string | null; mine: boolean };

function ShiftAt({ value }: { value: string | null }) {
  const stamp = utcStamp(value);
  return stamp === "—" ? <span className="muted">—</span> : <time dateTime={value ?? undefined}>{stamp}</time>;
}
const ShiftPeriod = ({ shift }: { shift: { starts_at: string; ends_at: string } }) =>
  <><ShiftAt value={shift.starts_at} /> – <ShiftAt value={shift.ends_at} /></>;

function ShiftFacts({ facts: f, canViewMonitoring }: { facts: Facts; canViewMonitoring: boolean }) {
  const { t } = useWords();
  return <>
    <Figures items={[{ label: t("attacks"), value: f.counts.events }, { label: t("alerts"), value: f.counts.alerts }, { label: t("incidents_opened"), value: f.counts.incidents_opened }, { label: t("incidents_resolved"), value: f.counts.incidents_resolved }]} />
    <h3>{t("open_incidents")}</h3>
    <Table size={8} rows={f.incidents} id={(i) => i.id} columns={[
      { key: "n", label: t("name"), cell: (i) => <Go to={`/incidents/${i.id}`}>{`#${i.seq} ${i.title}`}</Go> },
      { key: "s", label: t("severity"), cell: (i) => <Mark value={i.severity} /> },
      { key: "st", label: t("state"), cell: (i) => <Mark value={i.status} label={t(["open", "investigating", "contained"].includes(i.status) ? `is_${i.status}` : i.status === "false_positive" ? "false_positive" : "unknown")} /> },
      { key: "o", label: t("owner"), cell: (i) => i.assignee ?? "—" },
    ]} />
    {f.incidents.length >= 50 && <p className="muted">{t("handover_limit")}</p>}
    <h3>{t("handover_open_outages")}</h3>
    {canViewMonitoring ? <>
      <Table size={8} rows={f.alerts ?? []} id={(i) => i.id} columns={[
        { key: "n", label: t("device"), cell: (i) => i.device_name },
        { key: "a", label: t("since"), cell: (i) => <ShiftAt value={i.opened_at} /> },
        { key: "s", label: t("state"), cell: (i) => i.acknowledged === true ? <Mark value="acknowledged" /> : i.acknowledged === false ? <Mark value="handover_unacknowledged" tone="warn" /> : <Mark value="unknown" /> },
      ]} />
      {(f.alerts?.length ?? 0) >= 50 && <p className="muted">{t("handover_limit")}</p>}
    </> : <p className="muted">{t("handover_monitoring_hidden")}</p>}
  </>;
}

export function Handover() {
  const { t } = useWords();
  const load = useLoad<{ handovers: Shift[]; current: { starts_at: string; ends_at: string; facts: Facts }; can_edit: boolean; can_view_monitoring: boolean }>("/handovers");
  const [openId, setOpenId] = useState<string | null>(null);
  const d = load.data, open = d?.handovers.find((h) => h.id === openId);
  return <Page title={t("handover")} load={load}>{d && <div className="in-grid">
    <Box title={t("current_shift")}><Pairs items={[[t("period"), <ShiftPeriod key="current-period" shift={d.current} />]]} /><ShiftFacts facts={d.current.facts} canViewMonitoring={d.can_view_monitoring === true} />{d.can_edit && <Form key={d.handovers[0]?.id ?? "new"} submit={t("hand_over")} fields={[{ name: "note", label: t("handover_note"), type: "area", most: 4000 }]} onSubmit={async (v) => { await nz("/handovers", { body: { starts_at: d.current.starts_at, note: v.note } }); load.reload(); }} />}</Box>
    <Box title={t("history")}><Table rows={d.handovers} id={(h) => h.id} onRow={(h) => setOpenId(h.id)} columns={[{ key: "p", label: t("period"), cell: (h) => <ShiftPeriod shift={h} /> }, { key: "g", label: t("given_by"), cell: (h) => h.giver ?? "—" }, { key: "t", label: t("accepted_by"), cell: (h) => h.accepted_at ? h.taker ?? "—" : d.can_edit && !h.mine ? <Act kind="primary" path={`/handovers/${h.id}/accept`} done={load.reload}>{t("accept")}</Act> : t("not_accepted") }]} /></Box>
    {open && <Dialog title={`${t("handover")} #${open.seq}`} onClose={() => setOpenId(null)} wide>
      <Pairs items={[[t("period"), <ShiftPeriod key="history-period" shift={open} />], [t("given_by"), open.giver], [t("accepted_by"), open.accepted_at ? <Fragment key="accepted-at">{open.taker ?? "—"} · <ShiftAt value={open.accepted_at} /></Fragment> : t("not_accepted")]]} />
      {open.note && <p style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{open.note}</p>}
      <ShiftFacts facts={open.facts} canViewMonitoring={d.can_view_monitoring === true} />
    </Dialog>}</div>}</Page>;
}

type Due = { id: string; kind: string; title: string; due_on: string; done_at: string | null; asset: string | null; owner: string | null; origin: string };
export function CalendarView() {
  const { t } = useWords();
  const load = useLoad<{ items: Due[]; today: string; can_edit: boolean }>("/calendar");
  const assets = useLoad<{ rows: { id: string; name: string }[] }>("/passport?size=100&sort=name");
  const [form, setForm] = useState(false), [kind, setKind] = useState(""), [month, setMonth] = useState<string | null>(null);
  const d = load.data, shown = month ?? d?.today.slice(0, 7) ?? "";
  const items = (d?.items ?? []).filter((i) => !kind || i.kind === kind), days = shown ? new Date(Number(shown.slice(0, 4)), Number(shown.slice(5)), 0).getDate() : 0;
  const left = (i: Due) => d ? Math.round((Date.parse(i.due_on) - Date.parse(d.today)) / 86_400_000) : 0;
  const mark = (i: Due) => i.done_at ? <Mark value="yes" label={t("done")} /> : <Mark value="" tone={left(i) < 0 ? "bad" : left(i) <= 14 ? "warn" : "good"} label={left(i) < 0 ? t("days_late", { n: -left(i) }) : left(i) === 0 ? t("today") : t("days_left", { n: left(i) })} />;
  const kinds = ["audit", "certificate", "license", "backup", "maintenance", "other"], word = (k: string) => t(k === "audit" ? "assessment" : k === "remediation" ? "remediation" : k);
  const lead = shown ? (new Date(Number(shown.slice(0, 4)), Number(shown.slice(5)) - 1, 1).getDay() + 6) % 7 : 0;
  return <Page title={t("calendar")} load={load} tools={<><label className="nz-inline">{t("kind")}<select value={kind} onChange={(e) => setKind(e.target.value)}><option value="">{t("all")}</option>{[...new Set((d?.items ?? []).map((i) => i.kind))].map((k) => <option key={k} value={k}>{word(k)}</option>)}</select></label>{d?.can_edit && <button type="button" className="btn small primary" onClick={() => setForm(true)}>{t("add")}</button>}</>}>{d && <div className="in-split">
    <Box title={t("upcoming")}><Table size={14} rows={[...items].sort((a, b) => Number(Boolean(a.done_at)) - Number(Boolean(b.done_at)))} id={(i) => i.origin + i.id + i.kind} columns={[{ key: "d", label: t("due"), cell: (i) => i.due_on }, { key: "s", label: t("state"), cell: mark }, { key: "k", label: t("kind"), cell: (i) => word(i.kind) }, { key: "t", label: t("title"), cell: (i) => i.title, wide: true }, { key: "a", label: t("device"), cell: (i) => i.asset ?? "—" }, { key: "o", label: t("owner"), cell: (i) => i.owner ?? "—" }, { key: "x", label: t("action"), cell: (i) => i.origin === "manual" && d.can_edit ? <Act path={`/calendar/${i.id}/done`} done={load.reload}>{t(i.done_at ? "undo" : "done")}</Act> : "—" }]} /></Box>
    <Box title={<input type="month" aria-label={t("period")} value={shown} onChange={(e) => setMonth(e.target.value || null)} />}><div className="in-month" role="list">{Array.from({ length: lead }, (_, i) => <span key={`x${i}`} />)}{Array.from({ length: days }, (_, i) => { const day = `${shown}-${String(i + 1).padStart(2, "0")}`, on = items.filter((x) => x.due_on === day); return <span key={day} role="listitem" className={`${on.length ? "has" : ""}${day === d.today ? " today" : ""}`} title={on.map((x) => x.title).join("\n")}>{i + 1}{on.length > 0 && <b>{on.length}</b>}</span>; })}</div></Box>
    {form && <Dialog title={t("add")} onClose={() => setForm(false)}><Form submit={t("save")} onCancel={() => setForm(false)} fields={[{ name: "kind", label: t("kind"), type: "select", options: kinds.map((k): [string, string] => [k, word(k)]) }, { name: "title", label: t("title"), required: true, most: 200 }, { name: "due_on", label: t("due"), type: "date", required: true }, { name: "asset_id", label: t("device"), type: "select", options: [["", "—"], ...(assets.data?.rows ?? []).map((r): [string, string] => [r.id, r.name])] }]} onSubmit={async (v) => { await nz("/calendar", { body: { ...v, asset_id: v.asset_id || null } }); setForm(false); load.reload(); }} /></Dialog>}</div>}</Page>;
}
