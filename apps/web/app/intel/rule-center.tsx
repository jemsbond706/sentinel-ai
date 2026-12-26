"use client";

import { useState } from "react";
import { nz } from "../nz";
import { NzError } from "../nz";
import { Act, At, Box, Dialog, errorWords, Form, Mark, Page, Pairs, Table, useLoad, type Tone } from "./kit";
import { useFail, usePurple } from "./purple-lab";

type Rule = { id: string; format: string; name: string; state: string; version: number; techniques: string[]; level: string | null; origin: string; fp_notes: string; author: string | null; approver: string | null; approval_current: boolean; regression_current: boolean; updated_at: string; regression: { passed: boolean; tp: number; fp: number; reason: string | null; version: number } | null };
type List = { rules: Rule[]; total: number; counts: Record<string, number>; can_edit: boolean; can_approve: boolean; can_test: boolean; formats: string[] };
type Validation = { ok: boolean; name: string | null; errors: string[]; warnings: string[]; unsupported: string[]; assumptions: string[]; techniques: string[]; backends?: { backend: string; status: string; command?: string; note?: string }[]; offline_commands: string[] };
type Detail = Rule & { body: string; validation: Validation; versions: { version: number; sha256: string; at: string; note: string; ok: boolean; author: string | null }[]; events: { seq: number; version: number; action: string; at: string; actor: string | null }[]; can_edit: boolean; can_approve: boolean };
const STATE: Record<string, Tone> = { draft: "warn", published: "good", disabled: "" };

export function RuleCenter() {
  const { p } = usePurple();
  const [format, setFormat] = useState(""), [state, setState] = useState(""), [q, setQ] = useState(""), [open, setOpen] = useState<string | null>(null), [creating, setCreating] = useState(false), [importing, setImporting] = useState(false), [imported, setImported] = useState<{ created: string[]; refused: { index: number; reason: string }[] } | null>(null);
  const load = useLoad<List>(`/rule-center?size=100${format ? `&format=${format}` : ""}${state ? `&state=${state}` : ""}${q ? `&q=${encodeURIComponent(q)}` : ""}`);
  const audit = useLoad<{ intact: boolean; events: number; broken_at: number | null }>("/rule-center/audit");
  const aid = useLoad<{ duplicates: { rules: string[]; reason: string }[]; uncovered_lab_techniques: string[]; drafts_waiting: number }>("/rule-center/assistant");
  const d = load.data;
  return <Page title={p("rule_center")} note={p("rule_center_note")} load={load} tools={d && <span className="in-row">
    <a className="btn small" href="/api/nz/rule-center/export" download>{p("export_bundle")}</a>
    {d.can_edit && <button type="button" className="btn small" onClick={() => setImporting(true)}>{p("import_bundle")}</button>}
    {d.can_edit && <button type="button" className="btn small primary" onClick={() => setCreating(true)}>{p("new_rule")}</button>}</span>}>
    {d && <>
      <div className="in-row">
        <label className="nz-inline">{p("format")}<select value={format} onChange={(e) => setFormat(e.target.value)}><option value="">{p("all")}</option>{d.formats.map((f) => <option key={f} value={f}>{f}</option>)}</select></label>
        <label className="nz-inline">{p("status")}<select value={state} onChange={(e) => setState(e.target.value)}><option value="">{p("all")}</option>{["draft", "published", "disabled"].map((s) => <option key={s} value={s}>{p(`st_${s}`)} ({d.counts[s] ?? 0})</option>)}</select></label>
        <label className="nz-inline">{p("search")}<input value={q} maxLength={100} onChange={(e) => setQ(e.target.value)} placeholder="T1059" /></label>
        {audit.data && <Mark value="" tone={audit.data.intact ? "good" : "bad"} label={`${p("audit_chain")}: ${audit.data.intact ? p("intact") : `${p("broken")} #${audit.data.broken_at}`} (${audit.data.events})`} />}
      </div>
      <Box title={`${p("rules")} (${d.total})`}><Table rows={d.rules} id={(r) => r.id} chosen={open} onRow={(r) => setOpen(r.id)} columns={[
        { key: "n", label: p("name"), cell: (r) => r.name, wide: true }, { key: "f", label: p("format"), cell: (r) => r.format }, { key: "v", label: p("version"), cell: (r) => `v${r.version}` },
        { key: "s", label: p("status"), cell: (r) => <Mark value="" tone={STATE[r.state]} label={p(`st_${r.state}`)} /> }, { key: "o", label: p("origin"), cell: (r) => p(`o_${r.origin}`) },
        { key: "g", label: p("regression"), cell: (r) => r.regression_current ? <Mark value="passed" /> : r.regression && r.regression.version === r.version ? <Mark value="failed" /> : <Mark value="untested" /> },
        { key: "t", label: p("technique"), cell: (r) => r.techniques.join(", ") || "—" }, { key: "u", label: p("when"), cell: (r) => <At value={r.updated_at} /> },
      ]} /></Box>
      {aid.data && <Box title={p("assistant")}><Pairs items={[[p("uncovered"), aid.data.uncovered_lab_techniques.join(", ") || "—"], [p("duplicates"), aid.data.duplicates.map((x) => x.rules.join(" = ")).join("; ") || "—"], [p("st_draft"), aid.data.drafts_waiting]]} /></Box>}
    </>}
    {imported && <p role="status" className="in-row">{p("imported_n", { n: imported.created.length })}{imported.refused.length > 0 && <> · {p("refused_n", { n: imported.refused.length })}: {imported.refused.map((r) => `#${r.index + 1} ${p(`why_${r.reason}`)}`).join(", ")}</>} <button type="button" className="btn small" onClick={() => setImported(null)}>✕<span className="sr-only">{p("close_note")}</span></button></p>}
    {open && <RuleDetail id={open} canTest={!!d?.can_test} onClose={() => setOpen(null)} onChange={() => { load.reload(); audit.reload(); aid.reload(); }} />}
    {creating && <Dialog wide title={p("new_rule")} onClose={() => setCreating(false)}><Editor onDone={(id) => { setCreating(false); load.reload(); setOpen(id); }} /></Dialog>}
    {importing && <Dialog title={p("import_bundle")} onClose={() => setImporting(false)}><Form submit={p("import_bundle")} onCancel={() => setImporting(false)} fields={[{ name: "file", label: p("bundle_file"), type: "file", required: true }]} onSubmit={async (_, form) => {
      const file = form.get("file"); if (!(file instanceof File)) return;
      setImported(await nz<{ created: string[]; refused: { index: number; reason: string }[] }>("/rule-center/import", { method: "POST", body: JSON.parse(await file.text()) })); setImporting(false); load.reload();
    }} /></Dialog>}
  </Page>;
}

function Checked({ v }: { v: Validation }) {
  const { p } = usePurple();
  return <div className="in-check">
    <Mark value={v.ok ? "yes" : "no"} label={v.ok ? p("valid") : p("errors")} /> {v.techniques.length > 0 && <span className="muted">{v.techniques.join(", ")}</span>}
    {(["errors", "warnings", "unsupported", "assumptions"] as const).map((k) => v[k].length > 0 && <p key={k}><b>{p(k)}:</b> {v[k].join("; ")}</p>)}
    {v.backends && <><p><b>{p("backends")}</b></p><ul>{v.backends.map((b) => <li key={b.backend}><code>{b.backend}</code>: {b.status}{b.command ? <> — <code>{b.command}</code></> : ""}{b.note ? ` (${b.note})` : ""}</li>)}</ul></>}
    {v.offline_commands.length > 0 && <><p className="muted">{p("offline_commands")}</p><pre className="mw-code">{v.offline_commands.join("\n")}</pre></>}
  </div>;
}

function Editor({ rule, onDone }: { rule?: Detail; onDone: (id: string) => void }) {
  const { p, locale } = usePurple();
  const said = (e: unknown) => { const extra = e instanceof NzError && Array.isArray(e.detail?.errors) ? `: ${(e.detail.errors as string[]).join("; ")}` : ""; setError(errorWords(e, locale) + extra); };
  const [format, setFormat] = useState(rule?.format ?? "sigma"), [body, setBody] = useState(rule?.body ?? ""), [fp, setFp] = useState(rule?.fp_notes ?? ""), [check, setCheck] = useState<Validation | null>(null), [error, setError] = useState<string | null>(null);
  const save = () => { setError(null); (rule ? nz<{ id: string }>(`/rule-center/rules/${rule.id}`, { method: "PUT", body: { body, fp_notes: fp, version: rule.version } }) : nz<{ id: string }>("/rule-center/rules", { method: "POST", body: { format, body, fp_notes: fp } })).then((r) => onDone(r.id), said); };
  return <div className="in-form">
    {!rule && <label><span>{p("format")}</span><select value={format} onChange={(e) => setFormat(e.target.value)}>{["sigma", "yara", "wazuh", "suricata", "correlation"].map((f) => <option key={f}>{f}</option>)}</select></label>}
    <label className="wide"><span>{p("body")}</span><textarea className="in-code" rows={16} value={body} maxLength={65536} spellCheck={false} onChange={(e) => setBody(e.target.value)} /></label>
    <label className="wide"><span>{p("fp_notes")}</span><textarea rows={2} value={fp} maxLength={2000} onChange={(e) => setFp(e.target.value)} /></label>
    {check && <div className="wide"><Checked v={check} /></div>}{error && <p className="error wide" role="alert">{error}</p>}
    <div className="in-buttons wide"><button type="button" className="btn small" disabled={!body} onClick={() => nz<Validation>("/rule-center/validate", { method: "POST", body: { format, body } }).then(setCheck, said)}>{p("validate")}</button>
      <button type="button" className="btn small primary" disabled={!body} onClick={save}>{p("save")}</button></div>
  </div>;
}

function RuleDetail({ id, canTest, onClose, onChange }: { id: string; canTest: boolean; onClose: () => void; onChange: () => void }) {
  const { p } = usePurple();
  const load = useLoad<Detail>(`/rule-center/rules/${id}`);
  const [editing, setEditing] = useState(false), [diff, setDiff] = useState<string[] | null>(null);
  const { fail, shown } = useFail();
  const r = load.data;
  const done = () => { load.reload(); onChange(); };
  return <Dialog wide title={r ? `${r.name} · v${r.version}` : "…"} onClose={onClose}>{r && <>
    <p className="in-row"><Mark value="" tone={STATE[r.state]} label={p(`st_${r.state}`)} /> <span className="muted">{p(`o_${r.origin}`)} · {r.author ?? "—"}{r.approver ? ` → ${r.approver}` : ""}</span></p>
    <div className="in-row">
      {r.can_edit && <button type="button" className="btn small" onClick={() => setEditing(!editing)}>{p("edit")}</button>}
      {canTest && <Act path={`/rule-center/rules/${id}/test`} done={done}>{p("run_regression")}</Act>}
      {r.can_approve && <Act kind="primary" path={`/rule-center/rules/${id}/approve`} body={{ note: "" }} ask={p("approve_ask")} disabled={!r.regression_current} done={done}>{p("approve")}</Act>}
      {r.can_approve && !r.regression_current && <span className="muted small">{p("approve_needs_regression")}</span>}
      {r.can_edit && r.state !== "disabled" && <Act path={`/rule-center/rules/${id}/disable`} body={{ note: "" }} done={done}>{p("disable")}</Act>}
      {r.state === "published" && <a className="btn small" href={`/api/nz/rule-center/rules/${id}/download`} download>{p("download_rule")}</a>}
    </div>
    {shown}{r.regression && <p className="muted">{p("regression")} v{r.regression.version}: <Mark value={r.regression.passed ? "passed" : "failed"} /> TP {r.regression.tp} · FP {r.regression.fp}{r.regression.reason ? ` · ${r.regression.reason}` : ""}</p>}
    {editing ? <Editor rule={r} onDone={() => { setEditing(false); done(); }} /> : <><pre className="mw-code">{r.body}</pre><Checked v={r.validation} /></>}
    {r.fp_notes && <p><b>{p("fp_notes")}:</b> {r.fp_notes}</p>}
    <h3>{p("versions")}</h3>
    <Table rows={r.versions} id={(v) => String(v.version)} columns={[{ key: "v", label: p("version"), cell: (v) => `v${v.version}` }, { key: "a", label: p("when"), cell: (v) => <At value={v.at} /> }, { key: "b", label: p("by"), cell: (v) => v.author ?? "—" }, { key: "n", label: "", cell: (v) => v.note, wide: true },
      { key: "x", label: "", cell: (v) => v.version === r.version ? "" : <span className="in-row"><button type="button" className="btn small" onClick={() => nz<{ diff: string[] }>(`/rule-center/rules/${id}/diff?a=${v.version}&b=${r.version}`).then((d) => setDiff(d.diff), fail)}>{p("diff")}</button>
        {r.can_edit && <Act path={`/rule-center/rules/${id}/rollback`} body={{ version: v.version }} done={done}>{p("rollback")}</Act>}</span> }]} />
    {diff && <pre className="mw-code in-diff">{diff.map((l, n) => <span key={n} className={l.startsWith("+") ? "is-add" : l.startsWith("-") ? "is-del" : undefined}>{l}{"\n"}</span>)}</pre>}
    <h3>{p("audit_chain")}</h3><ul className="small">{r.events.map((e) => <li key={e.seq}>#{e.seq} v{e.version} {e.action} · {e.actor ?? "—"} · <At value={e.at} /></li>)}</ul>
  </>}</Dialog>;
}
