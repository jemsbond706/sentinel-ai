"use client";

import { useState } from "react";
import { nz } from "../nz";
import { Act, At, Box, Dialog, Form, Mark, Page, Table, useLoad } from "./kit";
import { usePurple } from "./purple-lab";

type Ioc = { id: string; type: string; value: string; source: string; first_seen: string; last_seen: string; confidence: string; incident_id: string | null; expires_at: string | null; expired: boolean; evidence_id: string | null; note: string; synthetic: boolean };
const TYPES = ["ip", "domain", "url", "sha256", "sha1", "md5", "cert_sha256"];

export function IocCatalog() {
  const { p } = usePurple();
  const [q, setQ] = useState(""), [type, setType] = useState(""), [active, setActive] = useState(false), [adding, setAdding] = useState(false), [importing, setImporting] = useState(false);
  const load = useLoad<{ iocs: Ioc[]; total: number; can_edit: boolean; can_delete: boolean }>(`/ioc-catalog?size=100${q ? `&q=${encodeURIComponent(q)}` : ""}${type ? `&type=${type}` : ""}${active ? "&active=true" : ""}`);
  const d = load.data;
  return <Page title={p("ioc_catalog")} note={p("ioc_note")} load={load} tools={d && <span className="in-row">
    <a className="btn small" href="/api/nz/ioc-catalog/export.stix.json" download>{p("stix_export")}</a>
    {d.can_edit && <button type="button" className="btn small" onClick={() => setImporting(true)}>{p("stix_import")}</button>}
    {d.can_edit && <button type="button" className="btn small primary" onClick={() => setAdding(true)}>{p("add_ioc")}</button>}</span>}>
    <div className="in-row">
      <label className="nz-inline">{p("search")}<input value={q} maxLength={200} onChange={(e) => setQ(e.target.value)} /></label>
      <label className="nz-inline">{p("ioc_type")}<select value={type} onChange={(e) => setType(e.target.value)}><option value="">{p("all")}</option>{TYPES.map((x) => <option key={x}>{x}</option>)}</select></label>
      <label className="nz-check"><input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />{p("hide_expired")}</label>
    </div>
    {d && <Box title={`${p("iocs")} (${d.total})`}><Table rows={d.iocs} size={20} id={(i) => i.id} columns={[
      { key: "t", label: p("ioc_type"), cell: (i) => i.type }, { key: "v", label: p("ioc_value"), cell: (i) => <code className="in-clip">{i.value}</code>, wide: true },
      { key: "c", label: p("confidence"), cell: (i) => <Mark value={i.confidence} label={p(`conf_${i.confidence}`)} /> }, { key: "s", label: p("source"), cell: (i) => i.source },
      { key: "f", label: p("first_seen"), cell: (i) => <At value={i.first_seen} /> }, { key: "l", label: p("last_seen"), cell: (i) => <At value={i.last_seen} /> },
      { key: "e", label: p("expires"), cell: (i) => i.expired ? <Mark value="" tone="warn" label={p("expired")} /> : <At value={i.expires_at} /> },
      { key: "x", label: p("evidence"), cell: (i) => i.evidence_id ? <code>{i.evidence_id}</code> : "—" },
      { key: "n", label: p("note"), cell: (i) => <>{i.synthetic && <Mark value="" tone="info" label={p("synthetic")} />} {i.note}</> },
      { key: "d", label: "", cell: (i) => d.can_delete ? <Act path={`/ioc-catalog/${i.id}`} method="DELETE" ask={p("delete_ask")} done={load.reload}>{p("delete")}</Act> : null },
    ]} /></Box>}
    {adding && <Dialog title={p("add_ioc")} onClose={() => setAdding(false)}><Form submit={p("save")} onCancel={() => setAdding(false)} fields={[
      { name: "type", label: p("ioc_type"), type: "select", options: TYPES.map((x) => [x, x]) }, { name: "value", label: p("ioc_value"), required: true, most: 2048 },
      { name: "source", label: p("source"), value: "manual", most: 200 }, { name: "confidence", label: p("confidence"), type: "select", value: "medium", options: [["low", p("conf_low")], ["medium", p("conf_medium")], ["high", p("conf_high")]] },
      { name: "expires_at", label: p("expires"), type: "datetime-local" }, { name: "evidence_id", label: p("evidence"), most: 40 }, { name: "note", label: p("note"), type: "area", most: 2000 }, { name: "synthetic", label: p("synthetic"), type: "check" },
    ]} onSubmit={async (v) => {
      await nz("/ioc-catalog", { method: "POST", body: { type: v.type, value: v.value, source: v.source || "manual", confidence: v.confidence, note: v.note, synthetic: v.synthetic === "1", evidence_id: v.evidence_id || null, expires_at: v.expires_at ? new Date(v.expires_at).toISOString() : null } });
      setAdding(false); load.reload();
    }} /></Dialog>}
    {importing && <Dialog title={p("stix_import")} onClose={() => setImporting(false)}><Form submit={p("stix_import")} onCancel={() => setImporting(false)} fields={[{ name: "file", label: p("stix_file"), type: "file", required: true }, { name: "source", label: p("source"), value: "stix import", most: 200 }, { name: "synthetic", label: p("synthetic"), type: "check" }]} onSubmit={async (v, form) => {
      const file = form.get("file"); if (!(file instanceof File)) return;
      await nz("/ioc-catalog/import", { method: "POST", body: { bundle: JSON.parse(await file.text()), source: v.source || "stix import", synthetic: v.synthetic === "1" } });
      setImporting(false); load.reload();
    }} /></Dialog>}
  </Page>;
}
