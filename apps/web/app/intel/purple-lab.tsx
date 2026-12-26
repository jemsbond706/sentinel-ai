"use client";

import { useCallback, useMemo, useState } from "react";
import { nz } from "../nz";
import { Act, At, Box, Dialog, errorWords, Figures, Form, Mark, Page, Pairs, Table, Tabs, useLoad, useWords, type Tone } from "./kit";
import "./purple-lab.css";
import { sayPurple } from "./words-purple";

/** Purple-lab words first, then the shared dictionary. */
export function usePurple() {
  const w = useWords();
  const p = useCallback((key: string, fill?: Record<string, unknown>) => sayPurple(w.locale, key, fill), [w.locale]);
  /** Index of the page language in the [uz, ru, en] texts the API sends. */
  const lang = w.locale === "uz" ? 0 : w.locale === "ru" ? 1 : 2;
  return { ...w, p, lang };
}

/** A failed request said in words, never a click that silently does nothing. */
export function useFail() {
  const { locale } = useWords();
  const [error, setError] = useState<string | null>(null);
  const fail = useCallback((e: unknown) => setError(errorWords(e, locale)), [locale]);
  const shown = error ? <p className="error" role="alert">{error}</p> : null;
  return { fail, shown, clear: () => setError(null) };
}

/** A list's own loading and error state: an error is never an empty list. */
export function Loaded({ load }: { load: { error: unknown; loading: boolean; reload: () => void } }) {
  const { t, locale } = useWords();
  if (load.error) return <p className="error" role="alert">{errorWords(load.error, locale)} <button type="button" className="btn small" onClick={load.reload}>{t("retry")}</button></p>;
  return load.loading ? <p className="nz-state" role="status">{t("loading")}…</p> : null;
}

type StageBrief = { id: string; order: number; phase: string; technique: string; technique_name: string; start: string; end: string };
type Brief = { id: string; version: string; title: string[]; summary: string[]; synthetic: boolean; stages: StageBrief[]; records: number; rules: number };
type Integration = { id: string; name: string; status: string; mode: string };
type Overview = { scenarios: Brief[]; last_runs: { id: string; scenario: string; scorecard: Score; at: string }[]; runs: number; imports: number; integrations: Integration[]; can_run: boolean; can_import: boolean; can_draft: boolean; isolation: { statement: string } };
export type Score = { tp: number; fp: number; fn: number; tn: number; precision: number | null; recall: number | null; detection_coverage: number | null; stages_detected: number; stages: number; mttd_seconds: number | null; severity_match: number | null; evidence_completeness: number | null; telemetry_availability: number | null; rule_validation: number | null; retest: string | null; basis: string };
type Check = { key: string; ok: boolean | null; note: string };
type Stage = StageBrief & { also: string[]; objective: string; source: string; target: string; expected_events: string[]; expected_alert: { system: string; rule_id: string; severity: string } | string; events: number; detected_events: number; state: string; first_detection: string | null; mttd_seconds: number | null; rules: string[]; severity: string | null; severity_match: boolean | null; evidence: string[]; missing_telemetry: string[]; evidence_completeness: number | null; expected_rule_fired: boolean | null; conclusion: { kind: string; text: string; by: string; confirmed: boolean }; checklist: Check[] };
type Row = { evidence_id: string; event_id: string; at: string; stage: string | null; origin: string; platform: string; host: string; kind: string; synthetic: boolean; data_state: string; summary: string; rules: string[]; outcome: string; claim: string; observed: boolean };
type RuleRow = { key: string; format: string; file: string | null; origin: string; valid: boolean; name: string | null; techniques: string[]; level: string | null; errors: string[]; warnings: string[]; matched: number };
type Run = { id: string; scenario: string; statement: string; skipped_sources: string[]; timeline: Row[]; stages: Stage[]; scorecard: Score; rules: RuleRow[]; coverage: { technique: string; stage: string; phase: string; state: string }[]; retest: { result: string; changes: Record<string, { before: unknown; now: unknown }> } | null };
type Host = { id: string; role: string; os?: string; address: string; services?: string[]; note?: string };
type Detail = Omit<Brief, "stages"> & { hosts: Host[]; stages: (Stage & { telemetry: string[] })[]; rules: { format: string; file: string; body: string; offline_commands: string[] }[]; telemetry: { index: number; stage: string | null; source: string; bad: boolean; context: boolean; record: string }[]; expected_alerts: unknown[] };

const STATE_TONE: Record<string, Tone> = { detected: "good", partly: "warn", missed: "bad", not_run: "", tp: "good", fp: "warn", fn: "bad", tn: "", context: "info" };
const SOURCES = ["suricata", "wazuh", "auditd", "sysmon"];
const pct = (v: number | null | undefined) => v === null || v === undefined ? null : Math.round(v * 100);

export function Ratio({ value, p }: { value: number | null | undefined; p: (k: string) => string }) {
  const n = pct(value);
  return n === null ? <span className="muted" title={p("na")}>{p("na_short")}</span> : <span>{n}%</span>;
}

export function ScoreFigures({ s }: { s: Score }) {
  const { p } = usePurple();
  const tone = (v: number | null) => v === null ? "" : v >= 0.8 ? "good" : v >= 0.5 ? "warn" : "bad";
  return <Figures items={[
    { label: "TP / FP", value: `${s.tp} / ${s.fp}`, tone: s.fp ? "warn" : "good" }, { label: "FN / TN", value: `${s.fn} / ${s.tn}`, tone: s.fn ? "bad" : "good" },
    { label: p("precision"), value: <Ratio value={s.precision} p={p} />, tone: tone(s.precision) }, { label: p("recall"), value: <Ratio value={s.recall} p={p} />, tone: tone(s.recall) },
    { label: p("detection_coverage"), value: <>{s.stages_detected}/{s.stages} · <Ratio value={s.detection_coverage} p={p} /></>, tone: tone(s.detection_coverage) },
    { label: p("mttd"), value: s.mttd_seconds ?? p("na_short") }, { label: p("severity_match"), value: <Ratio value={s.severity_match} p={p} /> },
    { label: p("evidence_completeness"), value: <Ratio value={s.evidence_completeness} p={p} /> }, { label: p("telemetry_availability"), value: <Ratio value={s.telemetry_availability} p={p} />, tone: tone(s.telemetry_availability) },
    { label: p("rule_validation"), value: <Ratio value={s.rule_validation} p={p} /> }, { label: p("retest"), value: s.retest ? p(`result_${s.retest}`) : "—" },
  ]} />;
}

export function PurpleLab() {
  const { p, lang } = usePurple();
  const load = useLoad<Overview>("/purple-lab");
  const [tab, setTab] = useState("overview"), [scenario, setScenario] = useState<string | null>(null), [run, setRun] = useState<Run | null>(null);
  const d = load.data;
  const key = scenario ?? d?.scenarios[0]?.id ?? null;
  const open = (r: Run) => { setRun(r); setTab("run"); };
  return <Page title={p("purple_lab")} note={p("purple_lab_note")} load={load} tools={<Mark value="" tone="info" label={p("synthetic_only")} />}>
    {d && <>
      <Tabs value={tab} onChange={setTab} items={[["overview", p("overview")], ["scenario", p("scenarios")], ["run", p("scorecard")], ["coverage", p("coverage_map")], ["history", p("runs")], ["imports", p("imports")], ["integrations", p("integrations")]]} />
      {tab === "overview" && <Box title={p("scenarios")}><p className="muted">{d.isolation.statement}</p>
        <Table rows={d.scenarios} id={(s) => s.id} onRow={(s) => { setScenario(s.id); setTab("scenario"); }} columns={[
          { key: "t", label: p("name"), cell: (s) => s.title[lang] ?? s.title[0], wide: true }, { key: "v", label: p("version"), cell: (s) => s.version },
          { key: "s", label: p("stage"), cell: (s) => s.stages.map((x) => `${x.order}. ${x.technique}`).join(" → ") },
          { key: "l", label: p("scorecard"), cell: (s) => { const last = d.last_runs.find((r) => r.scenario === s.id); return last ? <>{last.scorecard.stages_detected}/{last.scorecard.stages} · <At value={last.at} /></> : <Mark value="" label={p("not_run")} />; } },
        ]} /></Box>}
      {tab === "scenario" && key && <ScenarioView id={key} canRun={d.can_run} onRun={(r) => { open(r); load.reload(); }} />}
      {tab === "run" && (run ? <RunView run={run} canDraft={d.can_draft} /> : <p className="muted">{p("choose")}: {p("runs")}</p>)}
      {tab === "coverage" && <CoverageView />}
      {tab === "history" && <History onOpen={open} />}
      {tab === "imports" && <Imports canImport={d.can_import} />}
      {tab === "integrations" && <Box title={p("integrations")}><Table rows={d.integrations} size={20} id={(i) => i.id} columns={[
        { key: "n", label: p("name"), cell: (i) => i.name, wide: true }, { key: "m", label: "", cell: (i) => <span className="muted">{i.mode}</span> },
        { key: "s", label: p("status"), cell: (i) => <Mark value="" tone={({ tested_synthetic: "good", implemented: "good", real_verification_required: "warn", pending: "info", unavailable: "" } as Record<string, Tone>)[i.status]} label={p(`st_${i.status}`)} /> },
      ]} /></Box>}
    </>}
  </Page>;
}

function ScenarioView({ id, canRun, onRun }: { id: string; canRun: boolean; onRun: (r: Run) => void }) {
  const { p, lang } = usePurple();
  const load = useLoad<Detail>(`/purple-lab/scenarios/${encodeURIComponent(id)}`);
  const [skip, setSkip] = useState<string[]>([]), [library, setLibrary] = useState(true);
  const d = load.data;
  if (!d) return <Loaded load={load} />;
  return <>
    <Box title={d.title[lang] ?? d.title[0]} tools={canRun && <span className="in-row">
      <label className="nz-check"><input type="checkbox" checked={library} onChange={(e) => setLibrary(e.target.checked)} />{p("library_rules")}</label>
      <span className="muted">{p("skip_source")}:</span>{SOURCES.map((s) => <label key={s} className="nz-check"><input type="checkbox" checked={skip.includes(s)} onChange={(e) => setSkip(e.target.checked ? [...skip, s] : skip.filter((x) => x !== s))} />{s}</label>)}
      <Act kind="primary" path={`/purple-lab/scenarios/${encodeURIComponent(id)}/runs`} body={{ skip_sources: skip, library }} done={(r) => onRun(r as Run)}>{p("replay")}</Act></span>}>
      <p>{d.summary[lang] ?? d.summary[0]}</p>
    </Box>
    <Box title={p("topology")}><Table rows={d.hosts} id={(h) => h.id} columns={[{ key: "i", label: p("host"), cell: (h) => <code>{h.id}</code> }, { key: "r", label: p("role"), cell: (h) => h.role }, { key: "o", label: p("os"), cell: (h) => h.os ?? "—" }, { key: "a", label: p("address"), cell: (h) => <code>{h.address}</code> }, { key: "n", label: "", cell: (h) => <span className="muted">{[...(h.services ?? []), h.note ?? ""].filter(Boolean).join(" · ")}</span>, wide: true }]} /></Box>
    {d.stages.map((s) => <Box key={s.id} title={`${s.order}. ${s.phase} — ${s.technique} ${s.technique_name}`}>
      <Pairs items={[[p("objective"), s.objective], [p("when"), <><At value={s.start} /> — <At value={s.end} /></>], [p("source"), `${s.source} → ${s.target}`], [p("expected_events"), s.expected_events.join("; ")], [p("expected_alert"), typeof s.expected_alert === "string" ? s.expected_alert : `${s.expected_alert.system} ${s.expected_alert.rule_id} (${s.expected_alert.severity})`], [p("source"), s.telemetry.join(", ")]]} />
    </Box>)}
    <Box title={p("rules")}>{d.rules.map((r) => <details key={r.file}><summary><b>{r.format}</b> · <code>{r.file}</code></summary><pre className="mw-code">{r.body}</pre>
      <p className="muted">{p("offline_commands")}:</p><pre className="mw-code">{r.offline_commands.join("\n")}</pre></details>)}</Box>
    <Box title={`${p("events")} (${d.telemetry.length})`}><Table rows={d.telemetry} size={8} id={(t) => String(t.index)} columns={[{ key: "s", label: p("stage"), cell: (t) => t.stage ?? "—" }, { key: "o", label: p("source"), cell: (t) => t.source }, { key: "b", label: "", cell: (t) => <Mark value="" tone={t.bad ? "warn" : t.context ? "info" : ""} label={p(t.bad ? "rec_bad" : t.context ? "rec_context" : "rec_benign")} /> }, { key: "r", label: p("text"), cell: (t) => <code className="in-clip">{t.record.slice(0, 220)}</code>, wide: true }]} /></Box>
  </>;
}

export function RunView({ run, canDraft }: { run: Run; canDraft: boolean }) {
  const { p, t } = usePurple();
  const [why, setWhy] = useState<{ reasons: string[]; kind: string; note?: string } | null>(null), [aid, setAid] = useState<Assistant | null>(null);
  const { fail, shown, clear } = useFail();
  const explain = (id: string) => { clear(); nz<{ reasons: string[]; kind: string; note?: string }>(`/purple-lab/runs/${run.id}/explain?evidence_id=${encodeURIComponent(id)}`).then(setWhy, fail); };
  return <>
    {shown}<p className="muted">{run.statement}{run.skipped_sources.length ? ` · ${p("skip_source")}: ${run.skipped_sources.join(", ")}` : ""}</p>
    <ScoreFigures s={run.scorecard} />
    {run.retest && <Box title={`${p("retest")}: ${p(`result_${run.retest.result}`)}`}><Table rows={Object.entries(run.retest.changes)} id={([k]) => k} columns={[{ key: "k", label: "", cell: ([k]) => k }, { key: "b", label: p("before"), cell: ([, v]) => String(v.before ?? p("na_short")) }, { key: "n", label: p("now"), cell: ([, v]) => String(v.now ?? p("na_short")) }]} /></Box>}
    <Box title={p("stage")} tools={<span className="in-row">{["json", "csv", "pdf", "html"].map((f) => <a key={f} className="btn small" href={`/api/nz/purple-lab/runs/${run.id}/report?format=${f}`} download>{f.toUpperCase()}</a>)}</span>}>
      {run.stages.map((s) => <details key={s.id} open={s.state !== "detected"}><summary><Mark value="" tone={STATE_TONE[s.state]} label={p(s.state)} /> <b>{s.order}. {s.technique}</b> {s.technique_name} · {s.detected_events}/{s.events} · {p("mttd")} {s.mttd_seconds ?? p("na_short")}</summary>
        <Pairs items={[[p("conclusion"), <>{s.conclusion.text} <span className="muted">({p("by_rules")}; {p("not_confirmed")})</span></>], [p("rules"), s.rules.join(", ")], [p("evidence"), s.evidence.slice(0, 6).join(", ")], [p("missing_telemetry"), s.missing_telemetry.join(", ")], [p("severity_match"), s.severity_match === null ? p("na_short") : s.severity_match ? p("ok") : p("no")]]} />
        {s.state !== "detected" && <><p><b>{p("checklist")}</b></p><ul>{s.checklist.map((c) => <li key={c.key}><Mark value="" tone={c.ok === null ? "" : c.ok ? "good" : "bad"} label={p(`ck_${c.key}`)} /> {c.note}</li>)}</ul></>}
      </details>)}
    </Box>
    <Box title={p("timeline")}><Table rows={run.timeline} size={10} id={(r) => r.evidence_id} onRow={(r) => explain(r.evidence_id)} columns={[
      { key: "a", label: p("when"), cell: (r) => <At value={r.at} /> }, { key: "s", label: p("stage"), cell: (r) => r.stage ?? "—" }, { key: "o", label: p("source"), cell: (r) => <>{r.origin}{!r.observed && <> <span aria-hidden="true">✕</span><span className="sr-only">{p("not_observed")}</span></>}</> },
      { key: "h", label: p("host"), cell: (r) => r.host }, { key: "x", label: p("outcome"), cell: (r) => <Mark value="" tone={STATE_TONE[r.outcome]} label={r.outcome.toUpperCase()} /> },
      { key: "e", label: p("evidence"), cell: (r) => <code>{r.evidence_id}</code> }, { key: "m", label: p("text"), cell: (r) => r.summary, wide: true },
    ]} /></Box>
    <Box title={p("rules")}><Table rows={run.rules} id={(r) => r.key} columns={[{ key: "n", label: p("name"), cell: (r) => r.name ?? r.key, wide: true }, { key: "f", label: p("format"), cell: (r) => r.format }, { key: "v", label: p("valid"), cell: (r) => <Mark value={r.valid ? "yes" : "no"} /> }, { key: "m", label: p("matched"), cell: (r) => r.matched }, { key: "t", label: p("technique"), cell: (r) => r.techniques.join(", ") }]} /></Box>
    <Box title={p("assistant")} tools={!aid && <button type="button" className="btn small" onClick={() => nz<Assistant>(`/purple-lab/runs/${run.id}/assistant`).then(setAid, fail)}>{p("open")}</button>}>
      <p className="muted">{p("assistant_note")}</p>
      {aid && <AssistantView a={aid} runId={run.id} canDraft={canDraft} />}
    </Box>
    {why && <Dialog title={p("why")} onClose={() => setWhy(null)}><ul>{why.reasons.map((r) => <li key={r}>{r}</li>)}</ul><p className="muted">{why.note ?? p("not_confirmed")} · {p("by_rules")}</p><button type="button" className="btn small" onClick={() => setWhy(null)}>{t("close")}</button></Dialog>}
  </>;
}

type Assistant = { proposals: { stage: string; technique: string; body: string; valid: boolean; false_positive_estimate: { benign_matches: number; benign_total: number } }[]; telemetry: string[]; retest: { stage: string | null; do: string; expect: string }[]; duplicates: { rules: string[]; reason: string }[] };
function AssistantView({ a, runId, canDraft }: { a: Assistant; runId: string; canDraft: boolean }) {
  const { p } = usePurple();
  const [saved, setSaved] = useState<string[]>([]);
  return <>
    {a.proposals.map((x) => <details key={x.stage} open><summary>{p("stage")} {x.stage} · {x.technique} · FP {x.false_positive_estimate.benign_matches}/{x.false_positive_estimate.benign_total}</summary><pre className="mw-code">{x.body}</pre>
      {canDraft && x.valid && (saved.includes(x.stage) ? <Mark value="" tone="good" label={p("st_draft")} /> : <Act path={`/purple-lab/runs/${runId}/drafts`} body={{ stage: x.stage }} done={() => setSaved([...saved, x.stage])}>{p("save_draft")}</Act>)}</details>)}
    {a.telemetry.length > 0 && <><p><b>{p("missing_telemetry")}</b></p><ul>{a.telemetry.map((x) => <li key={x}>{x}</li>)}</ul></>}
    {a.retest.length > 0 && <><p><b>{p("retest")}</b></p><ul>{a.retest.map((x, n) => <li key={n}>{x.stage ? `${x.stage}: ` : ""}{x.do} → {x.expect}</li>)}</ul></>}
    {a.duplicates.length > 0 && <><p><b>{p("duplicates")}</b></p><ul>{a.duplicates.map((x) => <li key={x.rules.join()}>{x.rules.join(" = ")} ({x.reason})</li>)}</ul></>}
  </>;
}

type Cell = { technique: string; phase: string; scenario: string; stage: string; state: string; published_rules: string[] };
/** The ATT&CK heatmap: one tile per tested technique, coloured by the latest replay; colour is never the only sign. */
function CoverageView() {
  const { p } = usePurple();
  const load = useLoad<{ cells: Cell[] }>("/purple-lab/coverage");
  const phases = useMemo(() => { const m = new Map<string, Cell[]>(); for (const c of load.data?.cells ?? []) m.set(c.phase, [...(m.get(c.phase) ?? []), c]); return [...m]; }, [load.data]);
  return <Box title={p("coverage_map")}><p className="muted">{p("synthetic_only")}</p><Loaded load={load} /><div className="pl-heat" role="list">{phases.map(([phase, cells]) => <div key={phase} role="listitem"><h3>{phase}</h3>
    {cells.map((c) => <div key={`${c.scenario}${c.stage}${c.technique}`} className={`pl-cell is-${STATE_TONE[c.state] || "none"}`} ><b>{c.technique}</b><small>{c.scenario} / {c.stage}</small><span>{p(c.state)}</span><small>{c.published_rules.length ? c.published_rules.join(", ") : p("gap")}</small></div>)}</div>)}</div></Box>;
}

function History({ onOpen }: { onOpen: (r: Run) => void }) {
  const { p } = usePurple();
  const load = useLoad<{ runs: { id: string; scenario: string; skipped: string[]; scorecard: Score; retest: { result: string } | null; at: string; actor: string | null }[] }>("/purple-lab/runs?size=100");
  const { fail, shown } = useFail();
  return <Box title={p("runs")}>{shown}<Loaded load={load} />{load.data && <Table rows={load.data.runs} id={(r) => r.id} onRow={(r) => nz<Run>(`/purple-lab/runs/${r.id}`).then(onOpen, fail)} columns={[
    { key: "a", label: p("when"), cell: (r) => <At value={r.at} /> }, { key: "s", label: p("scenarios"), cell: (r) => r.scenario }, { key: "k", label: p("skip_source"), cell: (r) => r.skipped.join(", ") || "—" },
    { key: "c", label: p("detection_coverage"), cell: (r) => `${r.scorecard.stages_detected}/${r.scorecard.stages}` }, { key: "r", label: p("recall"), cell: (r) => <Ratio value={r.scorecard.recall} p={p} /> },
    { key: "t", label: p("retest"), cell: (r) => r.retest ? <Mark value="" tone={r.retest.result === "regressed" ? "bad" : r.retest.result === "improved" ? "good" : ""} label={p(`result_${r.retest.result}`)} /> : "—" }, { key: "b", label: p("by"), cell: (r) => r.actor ?? "—" },
  ]} />}</Box>;
}

type Imp = { id: string; format: string; name: string; synthetic: boolean; techniques: string[]; at: string; actor: string | null };
function Imports({ canImport }: { canImport: boolean }) {
  const { p } = usePurple();
  const load = useLoad<{ imports: Imp[] }>("/purple-lab/imports");
  const { fail, shown } = useFail();
  const [adding, setAdding] = useState(false), [hand, setHand] = useState<{ techniques: { technique: string; rules: string[]; state: string }[] } | null>(null);
  return <Box title={p("imports")} tools={canImport && <button type="button" className="btn small primary" onClick={() => setAdding(true)}>{p("import_report")}</button>}>
    <p className="muted">{p("import_note")}</p>{shown}<Loaded load={load} />
    {load.data && <Table rows={load.data.imports} id={(i) => i.id} onRow={(i) => nz<typeof hand>(`/purple-lab/imports/${i.id}/handoff`).then(setHand, fail)} columns={[
      { key: "n", label: p("name"), cell: (i) => i.name, wide: true }, { key: "f", label: p("format"), cell: (i) => i.format }, { key: "t", label: p("technique"), cell: (i) => i.techniques.join(", ") || "—" },
      { key: "s", label: "", cell: (i) => i.synthetic ? <Mark value="" tone="info" label={p("synthetic")} /> : "" }, { key: "a", label: p("when"), cell: (i) => <At value={i.at} /> },
      { key: "c", label: "CSV", cell: (i) => <a href={`/api/nz/purple-lab/imports/${i.id}/events.csv`} download>CSV</a> },
    ]} />}
    {hand && <Dialog title={p("handoff")} onClose={() => setHand(null)}><Table rows={hand?.techniques ?? []} id={(x) => x.technique} columns={[{ key: "t", label: p("technique"), cell: (x) => x.technique }, { key: "s", label: p("status"), cell: (x) => <Mark value="" tone={x.state === "covered" ? "good" : x.state === "gap" ? "bad" : "warn"} label={p(x.state)} /> }, { key: "r", label: p("rules"), cell: (x) => x.rules.join(", ") || "—", wide: true }]} /></Dialog>}
    {adding && <Dialog wide title={p("import_report")} onClose={() => setAdding(false)}><Form submit={p("import_report")} onCancel={() => setAdding(false)} fields={[
      { name: "format", label: p("format"), type: "select", options: [["nmap", "Nmap XML"], ["caldera", "Caldera JSON"], ["metasploit", "Metasploit XML"]] },
      { name: "name", label: p("name"), required: true, most: 200 }, { name: "synthetic", label: p("synthetic"), type: "check", value: "1" },
      { name: "file", label: p("file"), type: "file" }, { name: "text", label: p("text"), type: "area", rows: 6, hint: "≤ 1 MiB" },
    ]} onSubmit={async (v, form) => {
      const file = form.get("file"), text = file instanceof File && file.size ? await file.text() : v.text;
      await nz("/purple-lab/imports", { method: "POST", body: { format: v.format, name: v.name, synthetic: v.synthetic === "1", text } });
      setAdding(false); load.reload();
    }} /></Dialog>}
  </Box>;
}
