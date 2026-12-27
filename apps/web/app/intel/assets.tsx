"use client";

import { useState } from "react";
import { download } from "../boards/panel";
import { nz } from "../nz";
import { Act, At, Box, Dialog, Figures, Form, Go, Lines, Mark, Page, Pairs, percent, percentTone, Table, Tabs, Tri, useLoad, useWords, type Column, type Tone } from "./kit";

type Row = { id: string; name: string; address: string; kind: string; unit: string | null; owner: string | null; criticality: number | null; monitoring: string; logging: string; backup: boolean | null; reachable: boolean | null; findings: number; risk: number | null; confidence: string; duplicate_of: string | null };
export const riskTone = (v: number | null): Tone => v === null ? "" : v >= 60 ? "bad" : v >= 30 ? "warn" : "good";
export const Risk = ({ value }: { value: number | null }) => { const { t } = useWords(); return value === null ? <span className="muted" title={t("no_score")}>—</span> : <Mark value="" tone={riskTone(value)} label={String(value)} />; };

export function Passports() {
  const { t, href } = useWords();
  const [q, setQ] = useState(""), [page, setPage] = useState(0), [sort, setSort] = useState("risk");
  const load = useLoad<{ total: number; rows: Row[] }>(`/passport?q=${encodeURIComponent(q)}&page=${page}&size=15&sort=${sort}`);
  const last = Math.max(Math.ceil((load.data?.total ?? 0) / 15) - 1, 0);
  const columns: Column<Row>[] = [
    { key: "name", label: t("device"), cell: (r) => <a href={href(`/passport/${r.id}`)}>{r.name}</a> }, { key: "address", label: t("address"), cell: (r) => <span className="mono">{r.address}</span> }, { key: "kind", label: t("kind"), cell: (r) => t(r.kind) },
    { key: "risk", label: t("risk"), cell: (r) => <Risk value={r.risk} /> }, { key: "findings", label: t("findings"), cell: (r) => r.findings }, { key: "monitoring", label: t("monitoring"), cell: (r) => <Mark value={r.monitoring} /> },
    { key: "logging", label: t("logging"), cell: (r) => <Mark value={r.logging} /> }, { key: "backup", label: t("backup"), cell: (r) => <Tri value={r.backup} /> }, { key: "unit", label: t("unit"), cell: (r) => r.unit ?? "—" }, { key: "owner", label: t("owner"), cell: (r) => r.owner ?? "—" }];
  return <Page title={t("passports")} load={load} tools={<><label className="nz-find"><input type="search" aria-label={t("search")} placeholder={t("search")} value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} /></label>
    <div className="segmented">{(["risk", "name"] as const).map((k) => <button key={k} type="button" aria-pressed={sort === k} onClick={() => { setSort(k); setPage(0); }}>{t(`by_${k}`)}</button>)}</div></>}>
    <Box><Table rows={load.data?.rows ?? []} columns={columns} size={15} id={(r) => r.id} />
      <p className="in-pages"><button type="button" className="btn small" aria-label={t("previous_page")} disabled={!page} onClick={() => setPage(page - 1)}>‹</button><span>{page + 1}/{last + 1} · {t("total")} {load.data?.total}</span><button type="button" className="btn small" aria-label={t("next_page")} disabled={page >= last} onClick={() => setPage(page + 1)}>›</button></p></Box></Page>;
}

type Rec = Record<string, unknown>;
type Passport = {
  id: string; version: number | null; versions: { version: number; created_at: string }[]; completeness: { percent: number; missing: string[] }; sources: string[]; updated_at: string; can_edit: boolean; can_export: boolean; people: { id: string; name: string }[];
  sections: { general: { name: string; kind: string; subtype: string | null; device_class: string | null; duplicate_of: string | null }; technical: { model: string | null; open_ports: number[] | null; warranty_until: string | null }; network: { address: string; identifiers: { kind: string; value: string; source: string }[] };
    ownership: { owner: string | null; owner_id: string | null; unit: string | null; location: string | null }; criticality: number | null; system: { os: string | null; version: string | null; last_update: string | null }; firmware: string | null;
    monitoring: { monitoring: string; reachable: boolean | null; latency_ms: number | null; observed_at: string | null }; controls: { facts: Rec | null; audits: Rec[] | null }; logging: { state: string; last_log_at: string | null }; backup: { required: boolean | null; state: boolean | null; at: string | null };
    changes: { action: string; at: string; actor: string | null }[]; findings: { id: string; title: string; severity: string; status: string; due_at: string }[] | null; incidents: { id: string; seq: number; title: string; severity: string; status: string }[] | null; alerts: { id: string; opened_at: string; resolved_at: string | null }[] | null;
    dependencies: { needs: boolean; name: string; kind: string }[]; compliance: { score: number; verdict: string; source: string } | null; maintenance: { kind: string; title: string; due_on: string; done_at: string | null }[]; risk: { score: number | null; confidence: string; known: number; parts: { key: string; weight: number; value: number | null }[] }; actions: string[] };
};
const tri = (v: string) => v === "" ? null : v === "yes";

export function PassportView({ id }: { id: string }) {
  const { t, locale } = useWords();
  const load = useLoad<Passport>(`/passport/${id}`);
  const base = useLoad<{ baseline: { usual: number; high: number; current: number | null; n: number; state: string } | null }>(`/insight/device/${id}`);
  const [edit, setEdit] = useState(false);
  const p = load.data, s = p?.sections;
  const yes: [string, string][] = [["", t("unknown")], ["yes", t("yes")], ["no", t("no")]];
  const none = <p className="muted">{t("none")}</p>, hidden = <p className="muted">{t("hidden_right")}</p>;
  return <Page title={`${t("passport")}${s ? `: ${s.general.name}` : ""}`} load={load} tools={p && <>{p.can_edit && <button type="button" className="btn small" onClick={() => setEdit(true)}>{t("edit")}</button>}
    {p.can_export && ["pdf", "docx"].map((f) => <a key={f} className="btn small" href={`/api/nz/passport/${id}/export?format=${f}&language=${locale}`} download>{f.toUpperCase()}</a>)}<Go to={`/graph?kind=asset&value=${id}`}>{t("graph")}</Go><Go to={`/investigate?kind=asset&value=${id}`}>{t("investigate")}</Go></>}>
    {p && s && <>
      {s.general.duplicate_of && <p className="error"><Go to={`/passport/${s.general.duplicate_of}`}>{t("duplicate")}</Go></p>}
      <Figures items={[{ label: t("risk"), value: s.risk.score === null ? "—" : `${s.risk.score}/100`, tone: riskTone(s.risk.score), hint: s.risk.score === null ? t("no_score") : undefined }, { label: t("confidence"), value: t(s.risk.confidence) }, { label: t("completeness"), value: percent(p.completeness.percent), tone: percentTone(p.completeness.percent) },
        { label: t("findings"), value: s.findings ? s.findings.filter((f) => ["open", "in_progress"].includes(f.status)).length : "—" }, { label: t("criticality"), value: t(`c${s.criticality ?? 0}`) }, { label: t("version"), value: p.version ?? "—" }]} />
      <div className="in-grid">
        <Box title={t("actions")}>{s.actions.length ? <ul>{s.actions.map((a) => <li key={a}>{t(a)}</li>)}</ul> : none}{p.completeness.missing.length > 0 && <p className="muted">{t("missing_fields")}: {p.completeness.missing.map((m) => t(m)).join(", ")}</p>}</Box>
        <Box title={t("risk_parts")}>{s.risk.score === null && <p>{t("no_score")}</p>}<Table size={6} rows={s.risk.parts} id={(r) => r.key} columns={[{ key: "k", label: t("reason"), cell: (r) => t(r.key) }, { key: "v", label: t("value"), cell: (r) => r.value === null ? t("unknown") : Math.round(r.value * r.weight) }, { key: "w", label: t("weight"), cell: (r) => r.weight }]} /></Box>
        <Box title={t("general")}><Pairs items={[[t("kind"), t(s.general.kind)], [t("subtype"), s.general.subtype], [t("model"), s.technical.model], [t("os"), [s.system.os, s.system.version].filter(Boolean).join(" ")], [t("last_update"), s.system.last_update], [t("firmware"), s.firmware], [t("warranty_until"), s.technical.warranty_until], [t("ports"), s.technical.open_ports?.join(", ")]]} /></Box>
        <Box title={t("network")}><Pairs items={[[t("address"), <span key="a" className="mono">{s.network.address}</span>], ...s.network.identifiers.map((i): [string, string] => [t(i.kind), `${i.value} (${t(i.source)})`])]} /></Box>
        <Box title={t("ownership")}><Pairs items={[[t("owner"), s.ownership.owner], [t("unit"), s.ownership.unit], [t("location"), s.ownership.location], [t("source"), p.sources.join(", ")]]} /></Box>
        <Box title={t("status")}><Pairs items={[[t("monitoring"), <Mark key="m" value={s.monitoring.monitoring} />], [t("state"), s.monitoring.reachable === null ? t("unknown") : <Mark key="r" value={s.monitoring.reachable ? "up" : "down"} />], [t("time"), <At key="t" value={s.monitoring.observed_at} />], [t("latency"), s.monitoring.latency_ms], [t("usual_"), base.data?.baseline ? (base.data.baseline.state === "learning" ? t("learning") : Math.round(base.data.baseline.usual)) : null], [t("logging"), <Mark key="l" value={s.logging.state} />], [t("backup"), <Tri key="b" value={s.backup.state} />], [t("last_backup_at"), <At key="ba" value={s.backup.at} />]]} /></Box>
        <Box title={t("findings")}>{!s.findings ? hidden : <Table size={5} rows={s.findings} id={(f) => f.id} columns={[{ key: "t", label: t("name"), cell: (f) => <Go to={`/vulnerabilities/${f.id}`}>{f.title}</Go> }, { key: "s", label: t("severity"), cell: (f) => <Mark value={f.severity} /> }, { key: "d", label: t("due"), cell: (f) => <At value={f.due_at} /> }]} />}</Box>
        <Box title={t("incidents")}>{!s.incidents ? hidden : <Table size={5} rows={s.incidents} id={(f) => f.id} columns={[{ key: "t", label: t("name"), cell: (f) => <Go to={`/incidents/${f.id}`}>{`#${f.seq} ${f.title}`}</Go> }, { key: "s", label: t("severity"), cell: (f) => <Mark value={f.severity} /> }]} />}</Box>
        <Box title={t("alerts")}>{!s.alerts ? hidden : <Table size={5} rows={s.alerts} id={(f) => f.id} columns={[{ key: "o", label: t("from"), cell: (f) => <At value={f.opened_at} /> }, { key: "r", label: t("to"), cell: (f) => <At value={f.resolved_at} /> }]} />}</Box>
        <Box title={t("controls")}>{s.controls.audits === null ? hidden : <Pairs items={[[t("compliance"), s.compliance && `${s.compliance.score}/100, ${s.compliance.source}`], ...Object.entries(s.controls.facts ?? {}).filter((e): e is [string, boolean] => typeof e[1] === "boolean").map(([k, v]): [string, React.ReactNode] => [k.replaceAll("_", " "), <Tri key={k} value={v} />])]} />}</Box>
        <Box title={t("dependencies")}>{s.dependencies.length ? <ul>{s.dependencies.map((d, i) => <li key={i}>{t(d.needs ? "needs" : "used_by")}: {d.name} ({t(d.kind)})</li>)}</ul> : none}</Box>
        <Box title={t("maintenance")}>{s.maintenance.length ? <ul>{s.maintenance.map((m, i) => <li key={i}>{m.due_on}: {m.title}{m.done_at ? ` (${t("done")})` : ""}</li>)}</ul> : none}</Box>
        <Box title={t("history")}><Table size={5} rows={[...s.changes.map((c) => ({ at: c.at, text: t(c.action === "created" ? "created_" : c.action), who: c.actor })), ...p.versions.map((v) => ({ at: v.created_at, text: `${t("version")} ${v.version}`, who: null }))].sort((a, b) => b.at.localeCompare(a.at))} id={(r) => r.at + r.text} columns={[{ key: "a", label: t("time"), cell: (r) => <At value={r.at} /> }, { key: "t", label: t("action"), cell: (r) => r.text }, { key: "w", label: t("author"), cell: (r) => r.who ?? "—" }]} /></Box>
      </div>
      {edit && <Dialog title={s.general.name} onClose={() => setEdit(false)}><Form submit={t("save")} onCancel={() => setEdit(false)} fields={[
        { name: "subtype", label: t("subtype"), value: s.general.subtype ?? "", most: 40 }, { name: "model", label: t("model"), value: s.technical.model ?? "", most: 120 }, { name: "serial", label: t("serial"), value: s.network.identifiers.find((i) => i.kind === "serial" && i.source === "manual")?.value ?? "", most: 120 }, { name: "mac", label: t("mac"), value: s.network.identifiers.find((i) => i.kind === "mac" && i.source === "manual")?.value ?? "", most: 40 },
        { name: "criticality", label: t("criticality"), type: "select", value: String(s.criticality ?? ""), options: [["", t("c0")], ...[1, 2, 3, 4].map((n): [string, string] => [String(n), t(`c${n}`)])] }, { name: "owner_id", label: t("owner"), type: "select", value: s.ownership.owner_id ?? "", options: [["", "—"], ...p.people.map((x): [string, string] => [x.id, x.name])] }, { name: "location", label: t("location"), value: s.ownership.location ?? "", most: 120 }, { name: "warranty_until", label: t("warranty_until"), type: "date", value: s.technical.warranty_until ?? "" },
        { name: "backup_required", label: t("backup_required"), type: "select", options: yes, value: s.backup.required === null ? "" : s.backup.required ? "yes" : "no" }, { name: "last_backup_ok", label: t("last_backup_ok"), type: "select", options: yes, value: s.backup.state === null ? "" : s.backup.state ? "yes" : "no" }, { name: "last_backup_at", label: t("last_backup_at"), type: "datetime-local", value: s.backup.at ? new Date(new Date(s.backup.at).getTime() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) : "" }]}
        onSubmit={async (v) => { await nz(`/passport/${id}`, { method: "PUT", body: { subtype: v.subtype || null, model: v.model || null, serial: v.serial || null, mac: v.mac || null, location: v.location || null, owner_id: v.owner_id || null, warranty_until: v.warranty_until || null, criticality: v.criticality ? Number(v.criticality) : null, backup_required: tri(v.backup_required), last_backup_ok: tri(v.last_backup_ok), last_backup_at: v.last_backup_at ? new Date(v.last_backup_at).toISOString() : null } }); setEdit(false); load.reload(); }} /></Dialog>}
    </>}</Page>;
}

type Spot = { key: string; action: string; count: number; items: { id: string | null; name: string; address: string | null; unit: string | null; detail: unknown }[] };
type Coverage = { assets: number; monitored: number; unmonitored: number; branch_only: boolean; percent: Record<string, number | null>; spots: Spot[]; quality: { completeness: number | null; freshness: number | null; unique: number | null; on_time: number | null; accepted: number | null; clock_errors: number; logs_checked: number; feed: Record<string, number> }; trend: { day: string; score: string; value: number }[] };
type Pair = { a: string; b: string; a_name: string; b_name: string; a_address: string; b_address: string; reasons: { kind: string; value: string }[]; conflict: boolean; confidence: number };
export const trendOf = (rows: { day: string; score: string; value: number }[], keys: string[], name: (k: string) => string) => { const days = [...new Set(rows.map((r) => r.day))]; return { labels: days, series: keys.map((k) => ({ name: name(k), values: days.map((d) => rows.find((r) => r.day === d && r.score === k)?.value ?? null) })) }; };

export function CoverageView({ tab: first }: { tab: string }) {
  const { t } = useWords();
  const [tab, setTab] = useState(["blind", "quality", "identity"].includes(first) ? first : "blind"), [open, setOpen] = useState<string | null>(null);
  const load = useLoad<Coverage>("/coverage");
  const pairs = useLoad<{ pairs: Pair[]; can_decide: boolean }>(tab === "identity" ? "/passport/identity/candidates" : null);
  const d = load.data, spot = d?.spots.find((s) => s.key === open);
  const trend = d && trendOf(d.trend, ["monitoring", "logging", "endpoint"], (k) => t(`coverage_${k}`));
  return <Page title={t("coverage")} note={t("coverage_note")} load={load}>{d && <>
    {d.branch_only && <p className="muted">{t("branch_only")}</p>}
    <Figures items={[{ label: t("known_assets"), value: d.assets }, { label: t("monitored"), value: d.monitored }, { label: t("unmonitored_n"), value: d.unmonitored, tone: d.unmonitored ? "warn" : "good" }, ...["monitoring", "logging", "endpoint"].map((k) => ({ label: t(`coverage_${k}`), value: percent(d.percent[k]), tone: percentTone(d.percent[k]) }))]} />
    <Tabs value={tab} onChange={setTab} items={[["blind", t("blind")], ["quality", t("quality")], ...(d.branch_only ? [] : [["identity", t("identity")] as [string, string]])]} />
    {tab === "blind" && <div className="in-split"><Box><Table size={16} rows={[...d.spots].sort((a, b) => Number(b.count > 0) - Number(a.count > 0) || b.count - a.count)} id={(s) => s.key} chosen={open} onRow={(s) => setOpen(s.key)} columns={[{ key: "n", label: t("reason"), cell: (s) => t(s.key === "stale" ? "coverage_stale" : s.key) }, { key: "c", label: t("count"), cell: (s) => <Mark value="" tone={s.count ? "warn" : "good"} label={String(s.count)} /> }, { key: "a", label: t("action"), cell: (s) => s.count ? t(s.action) : "—", wide: true }]} /></Box>
      <div><Box title={spot ? t(spot.key === "stale" ? "coverage_stale" : spot.key) : t("details")}>{spot ? <><p>{t(spot.action)}</p><Table key={spot.key} size={10} rows={spot.items} id={(i) => `${i.id}${i.name}`} columns={[{ key: "n", label: t("name"), cell: (i) => i.id && i.address && spot.key !== "duplicates" ? <Go to={`/passport/${i.id}`}>{i.name}</Go> : i.name }, { key: "a", label: t("address"), cell: (i) => i.address ?? "—" }]} /></> : <p className="muted">{t("choose_row")}</p>}</Box>
        {trend && trend.labels.length > 1 && <Box title={t("trend")}><Lines {...trend} /></Box>}</div></div>}
    {tab === "quality" && <><Figures items={(["completeness", "freshness", "unique", "on_time", "accepted"] as const).map((k) => ({ label: t(k), value: percent(d.quality[k]), tone: percentTone(d.quality[k]) }))} />{!d.branch_only && <Box><Pairs items={[[t("clock_errors"), `${d.quality.clock_errors} / ${d.quality.logs_checked}`], [t("received"), d.quality.feed.received], [t("duplicates"), d.quality.feed.duplicates], [t("rejected"), d.quality.feed.rejected]]} /></Box>}</>}
    {tab === "identity" && <Box><p className="muted">{t("identity_note")}</p>{pairs.data && <Table rows={pairs.data.pairs} id={(p) => p.a + p.b} columns={[{ key: "p", label: t("device"), cell: (p) => <><Go to={`/passport/${p.a}`}>{p.a_name}</Go> ({p.a_address}) = <Go to={`/passport/${p.b}`}>{p.b_name}</Go> ({p.b_address})</>, wide: true }, { key: "r", label: t("reason"), cell: (p) => <>{p.reasons.map((r) => `${t(r.kind)}: ${r.value}`).join(", ")}{p.conflict && <> <Mark value="" tone="warn" label={t("conflict")} /></>}</>, wide: true }, { key: "c", label: t("confidence"), cell: (p) => percent(p.confidence) },
      { key: "x", label: t("same_device"), cell: (p) => pairs.data?.can_decide ? <span className="in-row">{([[p.a, p.a_name], [p.b, p.b_name]] as const).map(([k, n]) => <Act key={k} path="/passport/identity/decisions" body={{ a: p.a, b: p.b, same: true, keep: k }} done={() => { pairs.reload(); load.reload(); }}>{t("keep_first", { a: n })}</Act>)}<Act path="/passport/identity/decisions" body={{ a: p.a, b: p.b, same: false }} done={pairs.reload}>{t("different")}</Act></span> : "—", wide: true }]} />}</Box>}
  </>}</Page>;
}

type Score = { key: string; score: number | null; previous: number | null; previous_day: string | null; weight: number | null; inputs: Rec; quality: number; confidence: string };
export function Scores() {
  const { t } = useWords();
  const load = useLoad<{ scores: Score[]; history: { day: string; score: string; value: number }[]; can_configure: boolean; branch_only: boolean }>("/coverage/scores");
  const [key, setKey] = useState("overall"), [edit, setEdit] = useState(false);
  const d = load.data, one = d?.scores.find((s) => s.key === key), trend = d && trendOf(d.history, [key], (k) => t(k));
  const improve: Record<string, string> = { monitoring: "connect_monitoring", logging: "send_logs", endpoint: "install_agent", backup: "fix_backup", detection: "both_samples", remediation: "fix_findings", response: "assign_incident", health: "check_device" };
  return <Page title={t("scores")} note={t("unknown_note")} load={load} tools={d && <>{d.can_configure && <button type="button" className="btn small" onClick={() => setEdit(true)}>{t("weights")}</button>}<button type="button" className="btn small" onClick={() => download("nazar-scores.json", JSON.stringify(d, null, 1), "application/json")}>JSON</button></>}>{d && <div className="in-split">{d.branch_only && <p className="muted" style={{ gridColumn: "1 / -1", margin: 0 }}>{t("branch_only")}</p>}
    <Box><Table size={11} rows={d.scores} id={(s) => s.key} chosen={key} onRow={(s) => setKey(s.key)} columns={[{ key: "n", label: t("name"), cell: (s) => t(s.key) }, { key: "s", label: t("score"), cell: (s) => s.score === null ? <span className="muted">{t("unknown")}</span> : <Mark value="" tone={percentTone(s.score)} label={String(s.score)} /> }, { key: "p", label: t("previous"), cell: (s) => s.previous ?? "—" }, { key: "t", label: t("trend"), cell: (s) => s.score === null || s.previous === null ? "—" : `${s.score >= s.previous ? "+" : ""}${s.score - s.previous}` }, { key: "q", label: t("data_known"), cell: (s) => percent(s.quality) }, { key: "c", label: t("confidence"), cell: (s) => t(s.confidence) }, { key: "w", label: t("weight"), cell: (s) => s.weight ?? "—" }]} /></Box>
    {one && <Box title={t(one.key)}><p>{t(`f_${one.key}`)}</p><Pairs items={Object.entries(one.inputs).map(([k, v]) => [t(`i_${k}`), Array.isArray(v) ? v.map((x) => t(String(x))).join(", ") : String(v ?? "—")])} />{improve[one.key] && (one.score ?? 0) < 100 && <p>{t("action")}: {t(improve[one.key])}</p>}{trend && trend.labels.length > 0 && <Lines {...trend} />}</Box>}
    {edit && <Dialog title={t("weights")} onClose={() => setEdit(false)}><p className="muted">{t("weights_note")}</p><Form submit={t("save")} onCancel={() => setEdit(false)} fields={d.scores.filter((s) => s.weight !== null).map((s) => ({ name: s.key, label: t(s.key), type: "number" as const, value: String(s.weight), min: 0, max: 100, required: true }))} onSubmit={async (v) => { await nz("/coverage/scores/weights", { method: "PUT", body: { weights: Object.fromEntries(Object.entries(v).map(([k, x]) => [k, Number(x)])) } }); setEdit(false); load.reload(); }} /></Dialog>}
  </div>}</Page>;
}
