"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { errorText, fill } from "../boards/copy";
import { when } from "../boards/format";
import { asRows, DataTable } from "../boards/panel";
import type { SourceData } from "../boards/types";
import type { Locale } from "../messages";
import { nz, NzError } from "../nz";
import { settingsCopy } from "./copy";

type Source = {
  id: string; name: string; kind: string; host: string; port: number; database: string; username: string; has_secret: boolean; has_ca: boolean; tls: "verify" | "off"; connect_timeout: number; query_timeout: number;
  tags: string[]; enabled: boolean; status: string; checked_at: string | null; last_ok_at: string | null; latency_ms: number | null; server_version: string | null; last_error: string | null; errors: number;
};
type Kind = { key: string; label: string; group: string; port: number; query: boolean; language: string };
export type SourceList = { sources: Source[]; kinds: Kind[]; vault: boolean; can_configure: boolean; can_delete: boolean; can_execute: boolean };
type Check = { status: string; error: string | null; latency_ms: number | null; version: string | null };
type Draft = Partial<Source> & { from?: string };

export function Connections({ locale, initial }: { locale: Locale; initial: SourceList }) {
  const t = settingsCopy[locale].sources;
  const [data, setData] = useState(initial);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [note, setNote] = useState<{ text: string; bad?: boolean } | null>(null);
  const [tool, setTool] = useState<{ source: Source; kind: "schema" | "query" } | null>(null);
  const problem = (code: string) => t.problems[code] ?? errorText(locale, code);
  const load = useCallback(() => nz<SourceList>("/datasources").then(setData), []);
  useEffect(() => { void load().catch(() => undefined); }, [load]); // the page may have been kept by the browser for some seconds
  const act = async (id: string, work: () => Promise<string | null>) => {
    setBusy(id); setNote(null);
    try { const text = await work(); if (text) setNote({ text }); await load(); } catch (e) { setNote({ text: problem(e instanceof NzError ? e.code : "error"), bad: true }); }
    setBusy(null);
  };
  const label = (kind: string) => data.kinds.find((k) => k.key === kind)?.label ?? kind;
  return <div className="nz-admin">
    <div className="nz-bar"><h1 className="nz-title">{t.title}</h1><p className="muted nz-hint">{t.intro}</p><span className="nz-gap" />{data.can_configure && <button type="button" className="btn small primary" onClick={() => { setDraft({}); setTool(null); }}>+ {t.add}</button>}</div>
    {!data.vault && <p className="banner stale" role="status">{t.vault}</p>}
    {note && <p className={note.bad ? "error" : "panel"} role={note.bad ? "alert" : "status"}>{note.text}</p>}
    {draft && <SourceForm key={draft.id ?? draft.from ?? "new"} locale={locale} draft={draft} kinds={data.kinds} problem={problem} onClose={() => setDraft(null)} onSaved={() => { setDraft(null); void load(); }} />}
    {!data.sources.length && !draft ? <div className="panel nz-state"><p>{t.none}</p></div> : data.sources.length > 0 && <div className="panel nz-table-wrap"><table className="nz-table"><thead><tr>{[t.name, t.kind, t.host, "", t.latency, t.lastOk, t.checked, ""].map((h, i) => <th key={i} scope="col">{i === 3 ? "Status" : h}</th>)}</tr></thead>
      <tbody>{data.sources.map((s) => <tr key={s.id}><td><b>{s.name}</b>{s.tags.length > 0 && <small className="muted"> {s.tags.join(", ")}</small>}</td><td>{label(s.kind)}{s.server_version && <small className="muted" title={t.version}> {s.server_version}</small>}</td><td><code>{s.host}:{s.port}</code></td>
        <td>{!s.enabled ? <span className="nz-status"><i />{t.off}</span> : <><span className={`nz-status v-${s.status}`}><i aria-hidden="true" />{t.status[s.status]}</span>{s.last_error && <small className="muted" title={problem(s.last_error)}> {problem(s.last_error)}{s.errors > 1 ? ` (${t.errors}: ${s.errors})` : ""}</small>}</>}</td>
        <td>{s.latency_ms === null ? "—" : `${s.latency_ms} ms`}</td><td>{s.last_ok_at ? when(s.last_ok_at) : t.never}</td><td>{s.checked_at ? when(s.checked_at) : t.never}</td>
        <td><span className="nz-bar" style={{ margin: 0, flexWrap: "nowrap" }}>
          {data.can_configure && s.enabled && <button type="button" className="btn small" disabled={busy === s.id} onClick={() => void act(s.id, async () => { await nz<Check>(`/datasources/${s.id}/check`, { method: "POST" }); return null; })}>{busy === s.id ? t.testing : t.test}</button>}
          {s.enabled && <button type="button" className="btn small" onClick={() => setTool({ source: s, kind: "schema" })}>{t.schema}</button>}
          {data.can_execute && s.enabled && data.kinds.find((k) => k.key === s.kind)?.query && <button type="button" className="btn small" onClick={() => setTool({ source: s, kind: "query" })}>{t.run}</button>}
          {data.can_configure && <><button type="button" className="btn small" onClick={() => setDraft(s)}>{t.edit}</button><button type="button" className="btn small" onClick={() => setDraft({ ...s, id: undefined, from: s.id, name: `${s.name} 2`, has_secret: false })}>{t.copy}</button>
            <button type="button" className="btn small" onClick={() => void act(s.id, async () => { await nz(`/datasources/${s.id}/enabled`, { method: "PUT", body: { enabled: !s.enabled } }); return null; })}>{s.enabled ? t.disable : t.enable}</button></>}
          {data.can_delete && <button type="button" className="btn small" onClick={() => { if (window.confirm(fill(t.confirm, { name: s.name }))) void act(s.id, async () => ((await nz<{ state: string }>(`/datasources/${s.id}`, { method: "DELETE" })).state === "pending" ? t.asked : null)); }}>{t.remove}</button>}
        </span></td></tr>)}</tbody></table></div>}
    {tool && <Tool key={tool.source.id + tool.kind} locale={locale} source={tool.source} kind={tool.kind} language={data.kinds.find((k) => k.key === tool.source.kind)?.language ?? ""} problem={problem} onClose={() => setTool(null)} />}
  </div>;
}

function SourceForm({ locale, draft, kinds, problem, onClose, onSaved }: { locale: Locale; draft: Draft; kinds: Kind[]; problem: (code: string) => string; onClose: () => void; onSaved: () => void }) {
  const t = settingsCopy[locale].sources;
  const form = useRef<HTMLFormElement>(null);
  const [kind, setKind] = useState(draft.kind ?? "postgresql");
  const [port, setPort] = useState(String(draft.port ?? kinds.find((k) => k.key === kind)?.port ?? ""));
  const [state, setState] = useState<"idle" | "testing" | "saving">("idle");
  const [result, setResult] = useState<Check | null>(null);
  const [error, setError] = useState<string | null>(null);
  const values = () => {
    const f = new FormData(form.current!), text = (k: string) => String(f.get(k) ?? "").trim();
    return { name: text("name"), kind, host: text("host"), port: Number(port), database: text("database"), username: text("username"), ...(f.get("secret") ? { secret: String(f.get("secret")) } : {}), tls: text("tls"), ca_cert: text("ca_cert"),
      connect_timeout: Number(text("connect_timeout")), query_timeout: Number(text("query_timeout")), tags: text("tags").split(",").map((x) => x.trim()).filter(Boolean) };
  };
  const run = async (what: "testing" | "saving", work: () => Promise<void>) => { if (!form.current?.reportValidity()) return; setState(what); setError(null); setResult(null); try { await work(); } catch (e) { setError(e instanceof NzError ? e.code : "error"); } setState("idle"); };
  const save = () => run("saving", async () => {
    const id = draft.id ?? (await nz<{ id: string }>("/datasources", { body: values() })).id;
    if (draft.id) await nz(`/datasources/${id}`, { method: "PUT", body: values() });
    await nz(`/datasources/${id}/check`, { method: "POST" }).catch(() => undefined); // its outcome is the row's status
    onSaved();
  });
  return <form ref={form} className="panel" onSubmit={(e) => { e.preventDefault(); void save(); }}>
    <fieldset className="nz-fieldset"><legend>{draft.id ? t.edit : t.add}</legend>
      <label>{t.kind}<select value={kind} onChange={(e) => { setKind(e.target.value); setPort(String(kinds.find((k) => k.key === e.target.value)?.port ?? "")); }}>{Object.entries(t.groups).map(([g, label]) => <optgroup key={g} label={label}>{kinds.filter((k) => k.group === g).map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}</optgroup>)}</select></label>
      <label>{t.name}<input name="name" required maxLength={80} defaultValue={draft.name} /></label>
      <label>{t.host}<input name="host" required pattern="[A-Za-z0-9._:\-]+" defaultValue={draft.host} /></label>
      <label>{t.port}<input type="number" required min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} /></label>
      <label>{t.database}<input name="database" maxLength={120} defaultValue={draft.database} /></label>
      <label>{t.username}<input name="username" maxLength={120} autoComplete="off" defaultValue={draft.username} /></label>
      <label>{t.secret}<input name="secret" type="password" autoComplete="new-password" placeholder={draft.has_secret ? t.secretKept : ""} /></label>
      <label>{t.tls}<select name="tls" defaultValue={draft.tls ?? "verify"}><option value="verify">{t.tlsOn}</option><option value="off">{t.tlsOff}</option></select></label>
      <label>{t.connect}<input name="connect_timeout" type="number" min={1} max={15} defaultValue={draft.connect_timeout ?? 5} /></label>
      <label>{t.query}<input name="query_timeout" type="number" min={1} max={30} defaultValue={draft.query_timeout ?? 5} /></label>
      <label>{t.tags}<input name="tags" defaultValue={draft.tags?.join(", ")} /></label>
      <label className="wide">{t.ca}<textarea name="ca_cert" rows={2} className="mono" /></label>
    </fieldset>
    {result && <p role="status"><span className={`nz-status v-${result.status}`}><i aria-hidden="true" /><b>{t.status[result.status]}</b></span> {result.error ? problem(result.error) : `${result.version} · ${result.latency_ms} ms`}</p>}
    {error && <p className="error" role="alert">{problem(error)}</p>}
    <div className="nz-bar"><button type="button" className="btn small" disabled={state !== "idle"} onClick={() => void run("testing", async () => setResult(await nz<Check>("/datasources/test", { body: { ...values(), name: values().name || "test" } })))}>{state === "testing" ? t.testing : t.test}</button>
      <button className="btn small primary" disabled={state !== "idle"}>{t.saveTest}</button><button type="button" className="btn small" onClick={onClose}>{t.cancel}</button></div>
  </form>;
}

const EXAMPLE: Record<string, string> = { SQL: "SELECT name, state FROM devices LIMIT 20", PromQL: "up", Lucene: "logs-* | level:error", "MongoDB filter": 'devices | {"state": "down"}' };
function Tool({ locale, source, kind, language, problem, onClose }: { locale: Locale; source: Source; kind: "schema" | "query"; language: string; problem: (code: string) => string; onClose: () => void }) {
  const t = settingsCopy[locale].sources;
  const [tables, setTables] = useState<{ name: string; columns: { name: string; type: string }[] }[] | null>(null);
  const [result, setResult] = useState<SourceData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (kind === "schema") nz<{ tables: NonNullable<typeof tables> }>(`/datasources/${source.id}/schema`).then((r) => setTables(r.tables), (e) => setError(e instanceof NzError ? e.code : "error")); }, [kind, source.id]);
  return <section className="panel"><div className="nz-bar"><h2>{source.name}: {kind === "schema" ? t.schema : t.run}</h2><span className="nz-gap" /><button type="button" className="btn small" onClick={onClose}>{t.cancel}</button></div>
    {error && <p className="error" role="alert">{problem(error)}</p>}
    {kind === "schema" ? tables && <><p className="muted">{fill(t.tables, { n: tables.length })}</p><div style={{ maxHeight: "22rem", overflow: "auto" }}>{tables.slice(0, 500).map((x) => x.columns.length ? <details key={x.name}><summary><code>{x.name}</code></summary><p className="mono">{x.columns.map((c) => `${c.name} ${c.type}`).join(", ")}</p></details> : <p key={x.name}><code>{x.name}</code></p>)}</div></>
      : <form onSubmit={(e) => { e.preventDefault(); const statement = String(new FormData(e.currentTarget).get("statement")); setBusy(true); setError(null); nz<Omit<SourceData, "kind">>(`/datasources/${source.id}/query`, { body: { statement } }).then((r) => setResult({ kind: "source", ...r }), (x) => { setResult(null); setError(x instanceof NzError ? x.code : "error"); }).finally(() => setBusy(false)); }}>
        <label className="nz-form">{language}<textarea name="statement" rows={4} required maxLength={4000} className="mono" placeholder={EXAMPLE[language]} /></label><div className="nz-bar" style={{ marginTop: ".4rem" }}><button className="btn small primary" disabled={busy}>{t.runNow}</button><small className="muted">{t.readonly}{result && ` · ${result.rows.length} · ${result.took_ms} ms`}</small></div>
        {result && <div style={{ maxHeight: "24rem", display: "flex" }}><DataTable {...asRows({ id: "x", type: "source", title: "", viz: "table", x: 0, y: 0, w: 24, h: 8 }, result)} locale={locale} /></div>}</form>}
  </section>;
}
