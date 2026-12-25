"use client";

import { useState } from "react";
import { nz } from "../nz";
import { Act, At, Box, Dialog, Figures, Form, Go, Mark, Page, Pairs, Table, Tabs, errorWords, useLoad, useWords, type Tone } from "./kit";

type Words = [string, string, string];
type Counts = { total: number; assessed: number; met: number; not_met: number; outdated: number; waiting_approval: number; not_assessed: number; coverage: number };
type Standard = { key: string; name: string; edition: string; published: string; checked: string | null; source: string; license: string; holds: string; kind: string } & Counts;
type Rec = { id: string; standard: string; control_id: string; subject: string; asset: string | null; asset_id: string | null; authorization_id: string; authorization_title: string | null; status: string; standing: string; protection: string; risk: string; impact: string; remediation: string; source: string; evidence: string[]; runs: string[]; owner: string | null; owner_id: string | null; due_on: string | null; retest_on: string | null; retest_result: string | null; version: number; state: string; approver: string | null; approved_at: string | null };
type Control = { id: string; name: string; group?: string; level?: number; means?: Words; asvs?: string[]; standing: string; records: Rec[] };
type Choose = { authorizations: { id: string; title: string }[]; evidence: { id: string; seq: number; name: string }[]; runs: { id: string; seq: number; scenario: string }[]; assets: { id: string; name: string }[]; people: { id: string; name: string }[] };
type Catalogue = Omit<Standard, keyof Counts> & { controls: Control[]; summary: Counts; choose: Choose | null; can_edit: boolean; can_approve: boolean };
const at = { uz: 0, ru: 1, en: 2 } as const;
const tone: Record<string, Tone> = { met: "good", not_met: "bad", outdated: "bad", retest_due: "warn", partly: "warn", waiting_approval: "info", exception: "", not_assessed: "" };
const Standing = ({ value }: { value: string }) => { const { t } = useWords(); return <Mark value="" tone={tone[value]} label={t(value)} />; };

export function Assurance({ start }: { start: string }) {
  const { t } = useWords();
  const load = useLoad<{ standards: Standard[]; references: { name: string; edition: string; source: string; license: string; opens: string | null }[]; due: { id: string; standard: string; control_id: string; subject: string; asset: string | null; owner: string | null; due_on: string | null; retest_on: string | null; standing: string; risk: string }[]; exercises: { scenarios: number; tested: number; passed: number; approved: number } }>("/assurance");
  const [open, setOpen] = useState<string | null>(start || null), [tab, setTab] = useState("standards"), d = load.data;
  const [selectedControl, setSelectedControl] = useState<string | null>(null);
  const openControl = (standard: string, control: string | null = null) => { setSelectedControl(control); setOpen(standard); };
  if (open) return <ControlList key={open} id={open} startControl={selectedControl} onBack={() => { setOpen(null); setSelectedControl(null); load.reload(); }} />;
  return <Page title={t("assurance")} note={t("assurance_note")} load={load}>{d && <>
    <Figures items={[{ label: t("assessed"), value: d.standards.reduce((n, s) => n + s.assessed, 0) }, { label: t("met"), value: d.standards.reduce((n, s) => n + s.met, 0), tone: "good" }, { label: t("not_met"), value: d.standards.reduce((n, s) => n + s.not_met, 0) }, { label: t("outdated"), value: d.standards.reduce((n, s) => n + s.outdated, 0) }, { label: t("exercises"), value: `${d.exercises.passed}/${d.exercises.scenarios}` }]} />
    <Tabs value={tab} onChange={setTab} items={[["standards", t("standard")], ["queue", t("assessment_queue")], ["due", `${t("late_n")} (${d.due.length})`], ["references", t("references")], ["practice", t("practice")]]} />
    {tab === "standards" && <Box><Table rows={d.standards} id={(s) => s.key} onRow={(s) => openControl(s.key)} columns={[{ key: "n", label: t("standard"), cell: (s) => s.name }, { key: "e", label: t("edition"), cell: (s) => s.edition }, { key: "t", label: t("total"), cell: (s) => s.total }, { key: "a", label: t("assessed"), cell: (s) => s.assessed }, { key: "m", label: t("met"), cell: (s) => `${s.met} (${s.coverage}%)` }, { key: "u", label: t("updated"), cell: (s) => s.checked ?? "—" }, { key: "l", label: t("license_word"), cell: (s) => s.license, wide: true }]} /></Box>}
    {tab === "due" && <Box><Table rows={d.due} id={(r) => r.id} onRow={(r) => openControl(r.standard, r.control_id)} columns={[{ key: "c", label: t("rule"), cell: (r) => r.control_id }, { key: "s", label: t("subject"), cell: (r) => [r.subject, r.asset].filter(Boolean).join(" · ") || "—" }, { key: "t", label: t("state"), cell: (r) => <Standing value={r.standing} /> }, { key: "r", label: t("risk"), cell: (r) => <Mark value={r.risk} /> }, { key: "d", label: t("due"), cell: (r) => r.due_on ?? r.retest_on ?? "—" }, { key: "o", label: t("owner"), cell: (r) => r.owner ?? "—" }]} /></Box>}
    {tab === "queue" && <AssessmentQueue onOpen={openControl} />}
    {tab === "references" && <Box><Table rows={d.references} id={(r) => r.name} columns={[{ key: "n", label: t("name"), cell: (r) => r.opens ? <Go to={r.opens === "/knowledge" ? "/kb" : r.opens}>{r.name}</Go> : r.name }, { key: "e", label: t("edition"), cell: (r) => r.edition }, { key: "s", label: t("source"), cell: (r) => <span className="mono">{r.source}</span> }, { key: "l", label: t("license_word"), cell: (r) => r.license, wide: true }]} /></Box>}
    {tab === "practice" && <Practice />}</>}</Page>;
}

type QueueRow = Pick<Rec, "id" | "standard" | "control_id" | "subject" | "asset" | "owner" | "standing" | "risk"> & { deadline: string | null; overdue: boolean };
type QueuePage = { items: QueueRow[]; total: number; page: number; pages: number };

function AssessmentQueue({ onOpen }: { onOpen: (standard: string, control: string) => void }) {
  const { t, locale } = useWords();
  const [page, setPage] = useState(1), [risk, setRisk] = useState("all"), [state, setState] = useState("all"), [draft, setDraft] = useState(""), [query, setQuery] = useState("");
  const params = new URLSearchParams({ page: String(page), size: "6", risk, state, q: query });
  const load = useLoad<QueuePage>(`/assurance/queue?${params}`), d = load.data;
  return <Box title={t("assessment_queue")}>
    <p className="muted in-note">{t("assessment_queue_note")}</p>
    <form className="in-row" onSubmit={(e) => { e.preventDefault(); setPage(1); setQuery(draft.trim()); }}>
      <label className="nz-find"><input type="search" aria-label={t("search")} placeholder={t("search")} maxLength={150} value={draft} onChange={(e) => setDraft(e.target.value)} /></label>
      <button type="submit" className="btn small">{t("search")}</button>
      <label className="nz-inline">{t("risk")}<select value={risk} onChange={(e) => { setRisk(e.target.value); setPage(1); }}>{["all", "critical", "high", "medium", "low"].map((r) => <option key={r} value={r}>{t(r)}</option>)}</select></label>
      <label className="nz-inline">{t("state")}<select value={state} onChange={(e) => { setState(e.target.value); setPage(1); }}>{["all", "not_met", "outdated", "retest_due", "partly", "waiting_approval"].map((s) => <option key={s} value={s}>{t(s)}</option>)}</select></label>
    </form>
    {load.error ? <p className="error" role="alert">{errorWords(load.error, locale)} <button type="button" className="btn small" onClick={load.reload}>{t("retry")}</button></p> : load.loading ? <p role="status">{t("loading")}…</p> : d && <>
      <Table rows={d.items} id={(r) => r.id} onRow={(r) => onOpen(r.standard, r.control_id)} columns={[
        { key: "c", label: t("rule"), cell: (r) => `${r.standard} · ${r.control_id}` },
        { key: "s", label: t("subject"), cell: (r) => [r.subject, r.asset].filter(Boolean).join(" · ") || "—", wide: true },
        { key: "r", label: t("risk"), cell: (r) => <Mark value={r.risk} /> },
        { key: "t", label: t("state"), cell: (r) => <Standing value={r.standing} /> },
        { key: "d", label: t("due"), cell: (r) => <>{r.deadline ?? "—"} {r.overdue && <Mark value="" tone="warn" label={t("overdue")} />}</> },
        { key: "o", label: t("owner"), cell: (r) => r.owner ?? "—" }
      ]} />
      <p className="in-pages"><button type="button" className="btn small" aria-label={t("previous_page")} disabled={d.page <= 1} onClick={() => setPage(d.page - 1)}>‹</button><span>{d.page}/{d.pages} · {t("total")} {d.total}</span><button type="button" className="btn small" aria-label={t("next_page")} disabled={d.page >= d.pages} onClick={() => setPage(d.page + 1)}>›</button></p>
    </>}
  </Box>;
}

function Practice() {
  const { t } = useWords();
  const load = useLoad<{ source: string; levels: { level: number; name: string; projects: { id: number; name: string; offensive: boolean }[] }[] }>("/assurance/practice");
  return <Page title="" load={load}><p className="muted in-note">{t("practice_note")} <span className="mono">{load.data?.source}</span></p><div className="in-grid">{load.data?.levels.map((l) => <Box key={l.level} title={`${l.level}. ${l.name}`}><Table size={10} rows={l.projects} id={(p) => String(p.id)} columns={[{ key: "i", label: "№", cell: (p) => p.id }, { key: "n", label: t("name"), cell: (p) => p.name }, { key: "o", label: "", cell: (p) => p.offensive ? <Mark value="" tone="warn" label={t("lab_only")} /> : null }]} /></Box>)}</div></Page>;
}

function ControlList({ id, startControl, onBack }: { id: string; startControl: string | null; onBack: () => void }) {
  const { t, locale } = useWords();
  const load = useLoad<Catalogue>(`/assurance/standards/${id}`), d = load.data;
  const [q, setQ] = useState(""), [state, setState] = useState(""), [open, setOpen] = useState<string | null>(startControl), [form, setForm] = useState<{ control: string; record?: Rec } | null>(null), [past, setPast] = useState<Rec | null>(null), [retest, setRetest] = useState<Rec | null>(null);
  const word = (c: Control) => c.means ? c.means[at[locale]] : "", rows = (d?.controls ?? []).filter((c) => (!state || c.standing === state) && `${c.id} ${c.name} ${c.group ?? ""} ${word(c)}`.toLowerCase().includes(q.toLowerCase()));
  const control = d?.controls.find((c) => c.id === open);
  return <Page title={d ? `${d.name} ${d.edition}` : t("assurance")} note={d ? `${t("license_word")}: ${d.license}. ${d.source}` : undefined} load={load} tools={<><label className="nz-find"><input type="search" aria-label={t("search")} placeholder={t("search")} value={q} onChange={(e) => setQ(e.target.value)} /></label><label className="nz-inline">{t("state")}<select value={state} onChange={(e) => setState(e.target.value)}><option value="">{t("all")}</option>{Object.keys(tone).map((s) => <option key={s} value={s}>{t(s)}</option>)}</select></label><button type="button" className="btn small" onClick={onBack}>{t("back")}</button></>}>{d && <>
    <Figures items={[{ label: t("total"), value: d.summary.total }, { label: t("assessed"), value: d.summary.assessed }, { label: t("met"), value: `${d.summary.met} (${d.summary.coverage}%)`, tone: "good" }, { label: t("waiting_approval"), value: d.summary.waiting_approval }, { label: t("outdated"), value: d.summary.outdated, tone: d.summary.outdated ? "bad" : "" }]} />
    <Box><Table size={14} rows={rows} id={(c) => c.id} onRow={(c) => setOpen(c.id)} columns={[{ key: "i", label: "ID", cell: (c) => c.id }, { key: "n", label: t("name"), cell: (c) => c.name === c.id ? c.group : c.name, wide: true }, { key: "m", label: t("means"), cell: (c) => word(c) || c.group || "—", wide: true }, ...(d.kind === "requirement" && d.controls[0]?.level ? [{ key: "l", label: "L", cell: (c: Control) => c.level }] : []), { key: "s", label: t("state"), cell: (c) => <Standing value={c.standing} /> }, { key: "c", label: t("count"), cell: (c) => c.records.length || "—" }]} /></Box>
    {control && <Dialog title={`${control.id} ${control.name === control.id ? "" : control.name}`} onClose={() => setOpen(null)} wide>{word(control) && <p>{word(control)}</p>}{control.asvs && <p className="muted">ASVS 5.0.0: {control.asvs.join(", ")}</p>}
      {control.records.map((r) => <Box key={r.id} title={[r.subject, r.asset].filter(Boolean).join(" · ") || control.id} tools={<Standing value={r.standing} />}><Pairs items={[[t("protection"), r.protection], [t("risk"), <Mark key="r" value={r.risk} />], [t("business_impact"), r.impact], [t("recommendation"), r.remediation], [t("authorization"), r.authorization_title], [t("evidence_ids"), r.evidence.length + r.runs.length || null], [t("owner"), r.owner], [t("due"), r.due_on], [t("retest_on"), r.retest_on], [t("retest"), r.retest_result && t(r.retest_result === "passed" ? "retest_passed" : "retest_failed")], [t("approved"), r.approver && <>{r.approver}, <At value={r.approved_at} /></>]]} />
        <p className="in-row">{d.can_approve && r.state !== "approved" && <Act kind="primary" path={`/assurance/records/${r.id}/approve`} body={{}} done={load.reload}>{t("approve")}</Act>}{d.can_edit && <><button type="button" className="btn small" onClick={() => setForm({ control: control.id, record: r })}>{t("edit")}</button><button type="button" className="btn small" onClick={() => setRetest(r)}>{t("retest")}</button></>}<button type="button" className="btn small" onClick={() => setPast(r)}>{t("history")}</button></p></Box>)}
      {!control.records.length && <p className="muted">{t("not_assessed")}</p>}{d.can_edit && <button type="button" className="btn small primary" onClick={() => setForm({ control: control.id })}>{t("add_record")}</button>}</Dialog>}
    {form && d.choose && <RecordForm standard={id} control={form.control} record={form.record} choose={d.choose} onClose={() => setForm(null)} done={() => { setForm(null); load.reload(); }} />}
    {past && <Past id={past.id} onClose={() => setPast(null)} />}
    {retest && d.choose && <Dialog title={t("retest")} onClose={() => setRetest(null)}><Form submit={t("save")} onCancel={() => setRetest(null)} fields={[{ name: "result", label: t("result"), type: "select", options: [["passed", t("retest_passed")], ["failed", t("retest_failed")]] }, { name: "note", label: t("note"), type: "area", most: 1000 }]} onSubmit={async (v, f) => { await nz(`/assurance/records/${retest.id}/retest`, { body: { result: v.result, note: v.note, evidence: f.getAll("evidence") } }); setRetest(null); load.reload(); }}><Many name="evidence" label={t("evidence")} options={d.choose.evidence.map((e) => [e.id, `#${e.seq} ${e.name}`])} /></Form></Dialog>}</>}</Page>;
}
const Many = ({ name, label, options, value = [] }: { name: string; label: string; options: [string, string][]; value?: string[] }) => options.length ? <label className="wide"><span>{label}</span><select name={name} multiple size={Math.min(options.length, 4)} defaultValue={value}>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label> : null;

function RecordForm({ standard, control, record: r, choose, onClose, done }: { standard: string; control: string; record?: Rec; choose: Choose; onClose: () => void; done: () => void }) {
  const { t } = useWords();
  const levels = ["critical", "high", "medium", "low"].map((x): [string, string] => [x, t(x)]);
  return <Dialog title={`${t("add_record")}: ${control}`} onClose={onClose}>{!choose.authorizations.length ? <p>{t("no_authorization")} <Go to="/scope">{t("authorization")}</Go></p> : <Form submit={t("save")} onCancel={onClose} fields={[{ name: "authorization_id", label: t("authorization"), type: "select", options: choose.authorizations.map((a): [string, string] => [a.id, a.title]), value: r?.authorization_id, required: true }, { name: "status", label: t("state"), type: "select", options: ["not_met", "partly", "met", "exception"].map((x): [string, string] => [x, t(x)]), value: r?.status ?? "not_met" }, { name: "subject", label: t("subject"), most: 200, value: r?.subject }, { name: "asset_id", label: t("device"), type: "select", options: [["", "—"], ...choose.assets.map((a): [string, string] => [a.id, a.name])], value: r?.asset_id ?? "" }, { name: "risk", label: t("risk"), type: "select", options: levels, value: r?.risk ?? "medium" }, { name: "owner_id", label: t("owner"), type: "select", options: [["", "—"], ...choose.people.map((p): [string, string] => [p.id, p.name])], value: r?.owner_id ?? "" }, { name: "due_on", label: t("due"), type: "date", value: r?.due_on ?? "" }, { name: "retest_on", label: t("retest_on"), type: "date", value: r?.retest_on ?? "" }, { name: "protection", label: t("protection"), type: "area", most: 2000, value: r?.protection }, { name: "impact", label: t("business_impact"), type: "area", most: 2000, value: r?.impact }, { name: "remediation", label: t("recommendation"), type: "area", most: 4000, value: r?.remediation }, { name: "source", label: t("source"), most: 200, value: r?.source }]}
    onSubmit={async (v, f) => { await nz(r ? `/assurance/records/${r.id}` : "/assurance/records", { method: r ? "PUT" : "POST", body: { ...v, standard, control_id: control, asset_id: v.asset_id || null, owner_id: v.owner_id || null, due_on: v.due_on || null, retest_on: v.retest_on || null, evidence: f.getAll("evidence"), runs: f.getAll("runs") } }); done(); }}>
    <Many name="evidence" label={t("evidence")} options={choose.evidence.map((e) => [e.id, `#${e.seq} ${e.name}`])} value={r?.evidence} /><Many name="runs" label={t("exercises")} options={choose.runs.map((e) => [e.id, `#${e.seq} ${e.scenario}`])} value={r?.runs} /></Form>}</Dialog>;
}
function Past({ id, onClose }: { id: string; onClose: () => void }) {
  const { t } = useWords();
  const load = useLoad<{ history: { version: number; at: string; action: string; body: Record<string, unknown>; actor: string | null }[] }>(`/assurance/records/${id}/history`);
  return <Dialog title={t("history")} onClose={onClose}><Table rows={load.data?.history ?? []} id={(h) => h.at + h.action} columns={[{ key: "v", label: t("version"), cell: (h) => `v${h.version}` }, { key: "a", label: t("time"), cell: (h) => <At value={h.at} /> }, { key: "x", label: t("action"), cell: (h) => h.action === "approved" ? t("approved") : typeof h.body.retest === "string" ? t(`retest_${h.body.retest}`) : t("updated") }, { key: "s", label: t("state"), cell: (h) => typeof h.body.status === "string" ? t(h.body.status) : "—" }, { key: "w", label: t("author"), cell: (h) => h.actor ?? "—" }]} /></Dialog>;
}

type Run = { id: string; seq: number; rule_version: number; tp: number; fp: number; fn: number; tn: number; no_telemetry: number; delay_seconds: number | null; passed: boolean; at: string; actor: string | null; approver: string | null; approved_at: string | null; stale: string | null; results: { index: number; at: number; bad: boolean; outcome: string }[] };
type Scenario = { id: string; version: string; title: Words; techniques: string[]; telemetry: string; needs: string[]; missing_fields: string[]; advice: Words; state: string; read: boolean; rule: { id: string; title: string; version: number; state: string } | null; last: Run | null; before: Run | null; approved: boolean; samples: number };
const xTone: Record<string, Tone> = { passed: "good", failed: "bad", no_telemetry: "warn", outdated: "warn", not_tested: "", no_rule: "" }, oTone: Record<string, Tone> = { detected: "good", quiet: "good", missed: "bad", false_alarm: "bad", no_telemetry: "warn" };
export function Exercises() {
  const { t, locale } = useWords();
  const load = useLoad<{ scenarios: Scenario[]; quality: { tp: number; fp: number; fn: number; tn: number; precision: number | null; recall: number | null; delay_seconds: number | null; no_telemetry: number }; can_run: boolean; can_install: boolean; can_approve: boolean }>("/exercises");
  const attack = useLoad<{ version: string | null; known: number; proven: number; techniques: { id: string; name: string | null; state: string; by: string; tactics: string[]; outdated: boolean; replaced_by: string | null }[] }>("/exercises/attack");
  const [tab, setTab] = useState("scenarios"), [open, setOpen] = useState<string | null>(null), d = load.data, s = d?.scenarios.find((x) => x.id === open), na = (v: number | null, unit = "") => v === null ? "N/A" : `${v}${unit}`;
  const again = () => { load.reload(); attack.reload(); };
  const line = (r: Run) => `TP ${r.tp} · FN ${r.fn} · FP ${r.fp} · TN ${r.tn}`;
  return <Page title={t("exercises")} note={t("exercises_note")} load={load}>{d && <>
    <Figures items={[{ label: "TP", value: d.quality.tp }, { label: "FP", value: d.quality.fp }, { label: "FN", value: d.quality.fn }, { label: "TN", value: d.quality.tn }, { label: t("precision"), value: na(d.quality.precision, "%") }, { label: t("recall"), value: na(d.quality.recall, "%") }, { label: t("delay_s"), value: na(d.quality.delay_seconds) }]} />
    <Tabs value={tab} onChange={setTab} items={[["scenarios", t("exercises")], ["attack", t("attack_cov")]]} />
    {tab === "scenarios" && <Box><Table size={12} rows={d.scenarios} id={(x) => x.id} onRow={(x) => setOpen(x.id)} columns={[{ key: "n", label: t("exercise_name"), cell: (x) => x.title[at[locale]] }, { key: "t", label: "ATT&CK", cell: (x) => x.techniques.join(", ") }, { key: "s", label: t("state"), cell: (x) => <Mark value="" tone={xTone[x.state]} label={t(`x_${x.state}`)} /> }, { key: "r", label: t("result"), cell: (x) => x.last && !x.last.stale ? line(x.last) : "—" }, { key: "c", label: t("before_after"), cell: (x) => x.before && x.last ? `${line(x.before)} → ${line(x.last)}` : "—", wide: true }, { key: "a", label: t("confirmed_by"), cell: (x) => x.approved ? x.last?.approver : "—" }, { key: "x", label: "", cell: (x) => !x.rule ? d.can_install && <Act path={`/exercises/scenarios/${x.id}/rule`} done={again}>{t("add_rule")}</Act> : d.can_run && <Act path={`/exercises/scenarios/${x.id}/run`} done={again}>{t("run_check")}</Act> }]} /></Box>}
    {tab === "attack" && attack.data && <Box title={`${t("attack_cov")}: ${attack.data.proven}`} tools={<a className="btn small" href="/api/nz/exercises/navigator" download>{t("navigator_file")}</a>}><p className="muted">{t("attack_cov_note", { v: attack.data.version ?? "" })}</p><Table size={14} rows={attack.data.techniques} id={(x) => x.id} columns={[{ key: "i", label: "ID", cell: (x) => x.id }, { key: "n", label: t("name"), cell: (x) => x.name ?? "—" }, { key: "s", label: t("state"), cell: (x) => x.outdated ? <Mark value="" tone="warn" label={t("old_id", { id: x.replaced_by ?? x.id })} /> : <Mark value="" tone={({ proven: "good", failed: "bad", untested: "warn", no_telemetry: "" } as Record<string, Tone>)[x.state]} label={t(`t_${x.state}`)} /> }, { key: "r", label: t("rule"), cell: (x) => x.by, wide: true }]} /></Box>}
    {s && <Dialog title={s.title[at[locale]]} onClose={() => setOpen(null)} wide><Pairs items={[["ATT&CK", s.techniques.join(", ")], [t("source"), s.telemetry], [t("needs_fields"), s.needs.join(", ")], [t("missing_fields"), s.missing_fields.join(", ")], [t("rule_reads"), t(s.read ? "yes" : "no")], [t("rule"), s.rule && <Go to="/detections">{`${s.rule.title} v${s.rule.version}`}</Go>], [t("recommendation"), s.advice[at[locale]]], [t("version"), s.version]]} />
      {s.last && <><Figures items={[{ label: t("state"), value: t(`x_${s.state}`), tone: xTone[s.state] }, { label: t("precision"), value: na(s.last.tp + s.last.fp ? Math.round((100 * s.last.tp) / (s.last.tp + s.last.fp)) : null, "%") }, { label: t("recall"), value: na(s.last.tp + s.last.fn ? Math.round((100 * s.last.tp) / (s.last.tp + s.last.fn)) : null, "%") }, { label: t("delay_s"), value: na(s.last.delay_seconds) }]} />
        <Table size={12} rows={s.last.results} id={(r) => String(r.index)} columns={[{ key: "i", label: "№", cell: (r) => r.index + 1 }, { key: "a", label: "s", cell: (r) => r.at }, { key: "k", label: t("kind"), cell: (r) => t(r.bad ? "sample_bad" : "sample_usual") }, { key: "o", label: t("result"), cell: (r) => <Mark value="" tone={oTone[r.outcome]} label={t(`o_${r.outcome}`)} /> }]} />
        {d.can_approve && s.state === "passed" && !s.last.approved_at && <Act kind="primary" path={`/exercises/runs/${s.last.id}/approve`} body={{}} done={again}>{t("confirm_run")}</Act>}{s.last.approved_at && <p>{t("confirmed_by")}: {s.last.approver}, <At value={s.last.approved_at} /></p>}</>}</Dialog>}</>}</Page>;
}
