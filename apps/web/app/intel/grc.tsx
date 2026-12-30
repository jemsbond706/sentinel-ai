"use client";

import { useState } from "react";
import { nz } from "../nz";
import { useWorkspace } from "../shell/workspace-context";
import { Reload } from "./command";
import { within } from "./command-logic";
import { Decide, Demo, Limits, ScoreTiles, controlColumns, saveJson, tooShort } from "./grc-kit";
import {
  ASSIGNABLE, CLASSIFICATION, CRITICALITY, PROFILE_MOVES, UNIT_KINDS, UNIT_MODES, UNIT_MOVES, controlPath, fraction, isOwn, linkIsOld, linkTone, may, pastedControls, pastedObject, profileStateTone, profileStep,
  severityTone, share, shareOf, unitStateTone, unitTree,
} from "./grc-logic";
import type { Assignment, Attestation, Checks, ControlItem, Effectiveness, Overview, Profile, ProfileDetail, Profiles, Report, Rights, Run, Unit, Units } from "./grc-types";
import { Act, At, Box, Dialog, Figures, Form, Go, Lines, Mark, Page, Pairs, Table, errorWords, useLoad, useWords, type Column, type FieldShape, type Values } from "./kit";

type Words = (key: string, fill?: Record<string, unknown>) => string;
const options = (list: readonly string[], t: Words, prefix: string): [string, string][] => list.map((x) => [x, t(`${prefix}${x}`)]);

/** How the unit's data arrives. A unit that fell silent or never reported says so in words and shows when it was last verified. */
function LinkState({ unit }: { unit: Unit }) {
  const { t } = useWords();
  return <span className="gr-link"><Mark value={unit.link} tone={linkTone(unit.link)} label={t(`gr_link_${unit.link}`)} />
    {linkIsOld(unit.link) && <span className="chip gr-old">{t(unit.link === "STALE" ? "gr_badge_stale" : "gr_badge_never")}</span>}
    <small className="muted">{t("gr_last_verified")}: {unit.last_verified_at ? <At value={unit.last_verified_at} /> : t("gr_never")}</small></span>;
}

type UnitDialog = { kind: "add" } | { kind: "edit" | "state" | "key" | "import" | "export"; unit: Unit };
export function SocUnits({ rights }: { rights: Rights }) {
  const { t, locale } = useWords();
  const load = useLoad<Units>("/command-center/grc/units"), assigned = useLoad<{ assignments: Assignment[] }>("/command-center/grc/assignments");
  const [dialog, setDialog] = useState<UnitDialog | null>(null), [secret, setSecret] = useState<string | null>(null), [taken, setTaken] = useState<string | null>(null), [summary, setSummary] = useState<unknown>(null);
  const manage = may(rights, "configure"), editing = dialog?.kind === "add" || dialog?.kind === "edit";
  // The organization's own parts, for those who may read them; without that right the field is left as it is.
  const parts = useLoad<{ units: { id: string; name: string }[] }>(manage && editing ? "/iam/units" : null);
  const all = load.data?.units ?? [], tree = unitTree(all), depth = new Map(tree.map((x) => [x.unit.id, x.depth]));
  const close = () => { setDialog(null); setSecret(null); setTaken(null); setSummary(null); }, saved = () => { close(); load.reload(); };
  const unit = dialog && dialog.kind !== "add" ? dialog.unit : null, fixed = dialog?.kind === "edit" ? dialog.unit : null;
  const fields: FieldShape[] = [
    ...(fixed ? [] : [{ name: "kind", label: t("gr_kind"), type: "select" as const, options: options(UNIT_KINDS, t, "gr_k_"), required: true }, { name: "code", label: t("gr_code"), required: true, most: 32, hint: t("gr_code_hint") },
      { name: "parent_id", label: t("gr_parent"), type: "select" as const, options: [["", t("gr_parent_none")] as [string, string], ...all.filter((u) => u.kind !== "zone" && u.state !== "offboarded").map((u): [string, string] => [u.id, `${u.code} · ${t(`gr_k_${u.kind}`)}`])], hint: t("gr_parent_hint") },
      { name: "mode", label: t("gr_mode"), type: "select" as const, options: options(UNIT_MODES, t, "gr_mode_"), hint: t("gr_mode_hint") }]),
    { name: "name", label: t("name"), required: true, most: 120, value: fixed?.name }, { name: "owner", label: t("gr_owner"), most: 120, value: fixed?.owner }, { name: "lead", label: t("gr_lead"), most: 120, value: fixed?.lead },
    { name: "contact", label: t("gr_contact"), most: 200, value: fixed?.contact }, { name: "authorization_ref", label: t("gr_authorization"), most: 200, value: fixed?.authorization_ref, hint: t("gr_authorization_hint") },
    { name: "criticality", label: t("gr_criticality"), type: "select", options: options(CRITICALITY, t, "gr_cr_"), value: fixed?.criticality ?? "medium" },
    { name: "classification", label: t("gr_classification"), type: "select", options: options(CLASSIFICATION, t, "gr_cl_"), value: fixed?.classification ?? "internal" },
    ...(parts.data ? [{ name: "org_unit_id", label: t("gr_org_unit"), type: "select" as const, options: [["", "—"] as [string, string], ...parts.data.units.map((p): [string, string] => [p.id, p.name])], value: fixed?.org_unit_id ?? "", hint: t("gr_org_unit_hint") }] : []),
    { name: "freshness_minutes", label: t("gr_freshness"), type: "number", min: 5, max: 43200, required: Boolean(fixed), value: fixed ? String(fixed.freshness_minutes) : undefined, hint: fixed ? t("gr_freshness_hint") : t("gr_freshness_default") },
    { name: "demo", label: t("gr_demo_flag"), type: "check", value: fixed?.demo ? "1" : "" },
  ];
  const body = (v: Values) => ({
    kind: fixed?.kind ?? v.kind, code: fixed?.code ?? v.code.toUpperCase(), mode: fixed?.mode ?? v.mode, parent_id: fixed ? fixed.parent_id : v.parent_id || null, name: v.name, owner: v.owner, lead: v.lead, contact: v.contact,
    authorization_ref: v.authorization_ref, criticality: v.criticality, classification: v.classification, org_unit_id: parts.data ? v.org_unit_id || null : fixed?.org_unit_id ?? null,
    ...(v.freshness_minutes ? { freshness_minutes: Number(v.freshness_minutes) } : {}), demo: v.demo === "1",
  });
  const columns: Column<Unit>[] = [
    { key: "unit", label: t("gr_unit"), wide: true, cell: (u) => <span className={`gr-depth gr-d${(depth.get(u.id) ?? 0) + 1}`}><span className="chip">{t(`gr_k_${u.kind}`)}</span> <b className="cc-id">{u.code}</b> {u.name}{u.demo && <> <Demo /></>}</span> },
    { key: "owner", label: t("gr_owner"), cell: (u) => u.owner || <span className="in-warn">{t("gr_gap_owner_missing")}</span> },
    { key: "lead", label: t("gr_lead"), cell: (u) => u.lead || <span className="in-warn">{t("gr_gap_lead_missing")}</span> },
    { key: "contact", label: t("gr_contact"), cell: (u) => u.contact || <span className="muted">—</span> },
    { key: "criticality", label: t("gr_criticality"), cell: (u) => <Mark value={u.criticality} tone={severityTone(u.criticality)} label={t(`gr_cr_${u.criticality}`)} /> },
    { key: "class", label: t("gr_classification"), cell: (u) => t(`gr_cl_${u.classification}`) },
    { key: "mode", label: t("gr_mode"), cell: (u) => <>{t(`gr_mode_${u.mode}`)}{u.mode === "remote" && <small className="muted cc-reason">{u.has_key ? t("gr_key_set") : t("gr_gap_exchange_key_missing")}</small>}</> },
    { key: "state", label: t("state"), wide: true, cell: (u) => <><Mark value={u.state} tone={unitStateTone(u.state)} label={t(`gr_us_${u.state}`)} />{u.gaps.length > 0 && u.state !== "offboarded" && <small className="in-warn cc-reason">{u.gaps.map((g) => t(`gr_gap_${g}`)).join("; ")}</small>}</> },
    { key: "link", label: t("gr_link"), wide: true, cell: (u) => <LinkState unit={u} /> },
    { key: "profiles", label: t("gr_profiles_active"), cell: (u) => u.profiles },
    ...(manage ? [{ key: "act", label: t("cc_action"), wide: true, cell: (u: Unit) => u.state === "offboarded" ? <span className="muted">—</span> : <span className="in-buttons">
      <button type="button" className="btn small" onClick={() => setDialog({ kind: "edit", unit: u })}>{t("edit")}</button>
      <button type="button" className="btn small" onClick={() => setDialog({ kind: "state", unit: u })}>{t("gr_change_state")}</button>
      <button type="button" className="btn small" onClick={() => setDialog({ kind: "key", unit: u })}>{t("gr_set_key")}</button>
      {u.mode === "remote" && <button type="button" className="btn small" onClick={() => setDialog({ kind: "import", unit: u })}>{t("gr_import")}</button>}
      <button type="button" className="btn small" onClick={() => setDialog({ kind: "export", unit: u })}>{t("gr_export_summary")}</button></span> }] : []),
  ];
  const mine = unit ? (assigned.data?.assignments ?? []).filter((a) => a.unit.id === unit.id) : [];
  const gaps = unit ? [...unit.gaps, ...(unit.mode === "remote" && !unit.has_key ? ["exchange_key_missing"] : [])] : [];
  return <Page title={t("gr_units")} note={t("gr_units_note")} load={load} tools={<>{manage && <button type="button" className="btn small primary" onClick={() => setDialog({ kind: "add" })}>{t("gr_unit_add")}</button>}<Reload reload={() => { load.reload(); assigned.reload(); }} /></>}>
    <Limits rights={rights} need={["configure"]} />
    {load.data?.scoped && <p className="in-warn" role="status">{t("gr_units_scoped")}</p>}
    <Box title={<>{t("gr_org_root")} <span className="cc-id">ORG</span></>}>
      {all.length ? <Table rows={tree.map((x) => x.unit)} columns={columns} id={(u) => u.id} size={50} />
        : <p className="muted in-empty">{t("gr_no_units")} {manage ? t("gr_no_units_next") : t("gr_no_units_ask")}</p>}
    </Box>
    {editing && <Dialog wide title={fixed ? `${t("edit")}: ${fixed.code}` : t("gr_unit_add")} onClose={close}>
      {fixed && <><Pairs items={[[t("gr_kind"), t(`gr_k_${fixed.kind}`)], [t("gr_code"), fixed.code], [t("gr_mode"), t(`gr_mode_${fixed.mode}`)]]} /><p className="muted">{t("gr_identity_fixed")}</p></>}
      <Form key={parts.data ? "parts" : "plain"} submit={t("save")} onCancel={close} fields={fields}
        onSubmit={(v) => nz(fixed ? `/command-center/grc/units/${encodeURIComponent(fixed.id)}` : "/command-center/grc/units", { method: fixed ? "PUT" : "POST", body: body(v) }).then(saved)} />
    </Dialog>}
    {dialog?.kind === "state" && unit && <Dialog title={`${t("gr_change_state")}: ${unit.code}`} onClose={close}>
      <Pairs items={[[t("state"), t(`gr_us_${unit.state}`)]]} />
      {gaps.length > 0 && <div className="in-warn" role="status"><p>{t("gr_gaps_first")}</p><ul>{gaps.map((g) => <li key={g}>{t(`gr_gap_${g}`)}</li>)}</ul></div>}
      {UNIT_MOVES[unit.state]?.length ? <Form submit={t("gr_change_state")} onCancel={close} fields={[{ name: "state", label: t("gr_new_state"), type: "select", options: options(UNIT_MOVES[unit.state], t, "gr_us_"), required: true },
        { name: "reason", label: t("cc_reason"), type: "area", required: true, most: 300, hint: t("cc_reason_hint") }]}
        onSubmit={(v) => !within(v.reason, 3, 300) ? tooShort() : nz(`/command-center/grc/units/${encodeURIComponent(unit.id)}/state`, { method: "POST", body: { state: v.state, reason: v.reason.trim() } }).then(saved)}>
        <p className="muted wide">{t("gr_offboard_note")}</p></Form> : <p className="muted">{t("gr_no_moves")}</p>}
    </Dialog>}
    {dialog?.kind === "key" && unit && <Dialog title={`${t("gr_set_key")}: ${unit.code}`} onClose={secret ? saved : close}>
      {secret ? <div role="alert"><p className="in-warn">⚠ {t("gr_key_once")}</p><pre className="cc-pre gr-key" tabIndex={0}>{secret}</pre><div className="in-buttons"><button type="button" className="btn small primary" onClick={saved}>{t("gr_key_done")}</button></div></div>
        : <><p className="muted">{t("gr_key_note")}</p>{unit.has_key && <p className="in-warn">{t("gr_key_replace")}</p>}
          <Form submit={t("gr_set_key")} onCancel={close} fields={[{ name: "key", label: t("gr_key_own"), type: "password", most: 64, hint: t("gr_key_own_hint") }]}
            onSubmit={(v) => v.key && !/^[0-9a-f]{64}$/.test(v.key) ? tooShort("gr_bad_key") : nz<{ key: string | null }>(`/command-center/grc/units/${encodeURIComponent(unit.id)}/exchange-key`, { method: "POST", body: v.key ? { key: v.key } : {} })
              .then((answer) => { if (answer?.key) setSecret(answer.key); else saved(); })} /></>}
    </Dialog>}
    {dialog?.kind === "import" && unit && <Dialog wide title={`${t("gr_import")}: ${unit.code}`} onClose={taken ? saved : close}>
      {taken ? <><p role="status">{taken}</p><div className="in-buttons"><button type="button" className="btn small primary" onClick={saved}>{t("close")}</button></div></>
        : <><p className="muted">{t("gr_import_note")}</p><Form submit={t("gr_import")} onCancel={close} fields={[{ name: "package", label: t("gr_import_json"), type: "area", rows: 10, required: true }]}
          onSubmit={(v) => { const found = pastedObject(v.package); return found === null ? tooShort("gr_bad_json") : nz<{ outcome: string; results: number }>(`/command-center/grc/units/${encodeURIComponent(unit.id)}/import`, { method: "POST", body: { package: found } })
            .then((answer) => setTaken(t(`gr_import_${answer.outcome === "duplicate" ? "duplicate" : "accepted"}`, { n: answer.results }))); }} /></>}
    </Dialog>}
    {dialog?.kind === "export" && unit && <Dialog wide title={`${t("gr_export_summary")}: ${unit.code}`} onClose={close}>
      {summary ? <><p className="muted">{t("gr_export_made")}</p><pre className="cc-pre" tabIndex={0}>{JSON.stringify(summary, null, 2)}</pre>
        <div className="in-buttons"><button type="button" className="btn small primary" onClick={() => saveJson(`nazar-summary-${unit.code}.json`, summary)}>{t("download")}</button><button type="button" className="btn small" onClick={close}>{t("close")}</button></div></>
        : !unit.has_key ? <p className="in-warn">{t("gr_gap_exchange_key_missing")}. {t("gr_export_needs_key")}</p>
        : mine.length ? <><p className="muted">{t("gr_export_note")}</p><Form submit={t("gr_export_summary")} onCancel={close} fields={[{ name: "assignment_id", label: t("gr_profile"), type: "select", required: true, options: mine.map((a) => [a.id, `${a.profile.key} v${a.profile.version}`]) }]}
          onSubmit={(v) => nz<unknown>("/command-center/grc/export/summary", { method: "POST", body: { unit_id: unit.id, assignment_id: v.assignment_id } }).then(setSummary)} /></>
        : assigned.error ? <p className="error" role="alert">{errorWords(assigned.error, locale)}</p> : <p className="muted">{t("gr_export_no_profile")} <Go to="/command/policies">{t("gr_policies")}</Go></p>}
    </Dialog>}
  </Page>;
}

const itemColumns = (t: Words): Column<ControlItem>[] => [
  { key: "id", label: t("gr_control"), cell: (x) => <span className="cc-id">{x.id}</span> }, { key: "domain", label: t("gr_domain"), wide: true, cell: (x) => `${x.domain}. ${x.domain_name}` },
  { key: "title", label: t("gr_requirement"), wide: true, cell: (x) => x.title }, { key: "method", label: t("gr_method"), cell: (x) => t(`gr_m_${x.method}`) },
  { key: "check", label: t("gr_check"), wide: true, cell: (x) => x.check ? <>{x.check_name} <span className="cc-id">{x.check}</span></> : <span className="muted">{t("gr_check_person")}</span> },
  { key: "severity", label: t("cc_severity"), cell: (x) => <Mark value={x.severity} tone={severityTone(x.severity)} label={t(`gr_cr_${x.severity}`)} /> },
  { key: "fresh", label: t("gr_valid_for"), cell: (x) => t("cc_hours", { n: x.freshness_hours }) },
  { key: "refs", label: t("gr_references"), wide: true, cell: (x) => x.references.length ? x.references.join("; ") : <span className="muted">—</span> },
];

/** One profile opened: who drafted, reviewed and approved it, whether its seal still holds, and the moves its state allows. */
function ProfileCard({ id, rights, changed }: { id: string; rights: Rights; changed: () => void }) {
  const { t, locale } = useWords(), reader = useWorkspace().user;
  const load = useLoad<ProfileDetail>(`/command-center/grc/profiles/${encodeURIComponent(id)}?lang=${locale}`);
  const [deciding, setDeciding] = useState<"review" | "approve" | null>(null);
  const p = load.data, done = () => { load.reload(); changed(); };
  if (load.loading) return <p className="nz-state" role="status">{t("loading")}…</p>;
  if (!p) return <p className="error" role="alert">{errorWords(load.error, locale)}</p>;
  const own = isOwn(p.created_by, reader), seal = p.seal_intact === true ? ["good", "gr_seal_intact"] as const : p.seal_intact === false ? ["bad", "gr_seal_broken"] as const : p.approved_at ? ["warn", "gr_seal_unchecked"] as const : ["", "gr_seal_none"] as const;
  return <Box wide title={<>{p.key} v{p.version}{p.demo && <> <Demo /></>}</>} tools={<Mark value={p.state} tone={profileStateTone(p.state)} label={t(`gr_ps_${p.state}`)} />}>
    {p.demo && <p className="in-warn" role="status">{t("gr_demo_profile")}</p>}
    <Pairs items={[[t("name"), p.title], [t("gr_framework"), p.framework], [t("gr_controls"), `${p.controls} (${t("gr_m_AUTOMATED")}/${t("gr_m_HYBRID")}: ${p.automated}, ${t("gr_m_MANUAL")}: ${p.manual})`],
      [t("gr_digest"), <code key="d" className="cc-id gr-wrap">{p.digest}</code>], [t("gr_seal"), <Mark key="s" value={seal[1]} tone={seal[0]} label={t(seal[1])} />],
      [t("gr_drafted"), <span key="c">{p.created_by ?? "—"} · <At value={p.created_at} /></span>], [t("gr_reviewed"), p.reviewed_at ? <span key="r">{p.reviewed_by ?? "—"} · <At value={p.reviewed_at} /></span> : null],
      [t("gr_approved"), p.approved_at ? <span key="a">{p.approved_by ?? "—"} · <At value={p.approved_at} /></span> : null]]} />
    {p.changes && <p className="muted">{t("gr_changes", { added: p.changes.added.length, removed: p.changes.removed.length, changed: p.changes.changed.length })}{[...p.changes.added, ...p.changes.removed, ...p.changes.changed].length > 0 && <>: <span className="cc-id">{[...p.changes.added.map((x) => `+${x}`), ...p.changes.removed.map((x) => `−${x}`), ...p.changes.changed.map((x) => `~${x}`)].join(" ")}</span></>}</p>}
    <div className="in-buttons" role="group" aria-label={t("gr_lifecycle")}>
      {PROFILE_MOVES[p.state]?.length ? PROFILE_MOVES[p.state].map((to) => { const step = profileStep(to);
        return step === "state" ? may(rights, "configure") && <Act key={to} path={`/command-center/grc/profiles/${encodeURIComponent(p.id)}/state`} body={{ state: to }} ask={t("gr_move_ask", { state: t(`gr_ps_${to}`) })} kind={to === "retired" ? "danger" : to === "active" ? "primary" : ""} done={done}>{t(`gr_to_${to}`)}</Act>
          : may(rights, "approve") && !own && <button key={to} type="button" className="btn small primary" onClick={() => setDeciding(step)}>{t(`gr_to_${to}`)}</button>; }) : <span className="muted">{t("gr_no_moves")}</span>}
    </div>
    {own && ["draft", "reviewed"].includes(p.state) && <p className="muted">{t("gr_own_profile")}</p>}
    <p className="muted">{t("gr_lifecycle_note")}</p>
    <Table rows={p.items} columns={itemColumns(t)} id={(x) => x.id} size={15} />
    {deciding && <Decide title={t(deciding === "review" ? "gr_to_reviewed" : "gr_to_approved")} path={`/command-center/grc/profiles/${encodeURIComponent(p.id)}/${deciding}`} onClose={() => setDeciding(null)} done={done}>
      <Pairs items={[[t("gr_profile"), `${p.key} v${p.version}`], [t("gr_digest"), <code key="d" className="cc-id gr-wrap">{p.digest}</code>]]} /></Decide>}
  </Box>;
}

export function Policies({ rights }: { rights: Rights }) {
  const { t, locale } = useWords();
  const load = useLoad<Profiles>("/command-center/grc/profiles"), assigned = useLoad<{ assignments: Assignment[] }>("/command-center/grc/assignments"), units = useLoad<Units>("/command-center/grc/units"),
    checks = useLoad<Checks>(`/command-center/grc/checks?lang=${locale}`);
  const [open, setOpen] = useState<string | null>(null), [adding, setAdding] = useState<"profile" | "assignment" | null>(null);
  const manage = may(rights, "configure"), all = load.data?.profiles ?? [], ready = all.filter((p) => (ASSIGNABLE as readonly string[]).includes(p.state));
  const reload = () => { load.reload(); assigned.reload(); units.reload(); };
  const columns: Column<Profile>[] = [
    { key: "key", label: t("gr_profile"), cell: (p) => <><b>{p.key}</b> <span className="cc-id">v{p.version}</span>{p.demo && <> <Demo /></>}</> }, { key: "title", label: t("name"), wide: true, cell: (p) => p.title },
    { key: "state", label: t("state"), cell: (p) => <Mark value={p.state} tone={profileStateTone(p.state)} label={t(`gr_ps_${p.state}`)} /> },
    { key: "controls", label: t("gr_controls"), cell: (p) => p.controls }, { key: "domains", label: t("gr_domains"), cell: (p) => fraction(p.domains, load.data?.domains_total) },
    { key: "digest", label: t("gr_digest"), cell: (p) => <code className="cc-id" title={p.digest}>{p.digest.slice(0, 12)}</code> },
    { key: "seal", label: t("gr_seal"), cell: (p) => p.approved_at ? <><At value={p.approved_at} /> <small className="muted">{t("gr_seal_open")}</small></> : <span className="muted">{t("gr_seal_none")}</span> },
    { key: "assigned", label: t("gr_assigned"), cell: (p) => p.assigned ?? "—" },
  ];
  const rows = assigned.data?.assignments ?? [];
  return <Page title={t("gr_policies")} note={t("gr_policies_note")} load={load} tools={<>
    {manage && <><Act path="/command-center/grc/profiles/sample" ask={t("gr_sample_ask")} done={reload}>{t("gr_sample_load")}</Act><button type="button" className="btn small primary" onClick={() => setAdding("profile")}>{t("gr_profile_add")}</button></>}<Reload reload={reload} /></>}>
    <Limits rights={rights} need={["configure", "approve"]} />
    <div className="in-grid">
      <Box wide title={t("gr_profiles")}>
        {all.length ? <><p className="muted">{t("gr_profiles_hint")}</p><Table rows={all} columns={columns} id={(p) => p.id} size={15} onRow={(p) => setOpen(open === p.id ? null : p.id)} chosen={open} /></>
          : <p className="muted in-empty">{t("gr_no_profiles")} {manage ? t("gr_no_profiles_next") : t("gr_no_profiles_ask")}</p>}
      </Box>
      {open && <ProfileCard key={open} id={open} rights={rights} changed={reload} />}
      <Box wide title={t("gr_assignments")} tools={manage && ready.length > 0 ? <button type="button" className="btn small primary" onClick={() => setAdding("assignment")}>{t("gr_assign")}</button> : undefined}>
        {assigned.error ? <p className="error" role="alert">{errorWords(assigned.error, locale)}</p> : rows.length ? <Table rows={rows} id={(a) => a.id} size={15} columns={[
          { key: "unit", label: t("gr_unit"), cell: (a) => a.unit.id ? <><span className="cc-id">{a.unit.code}</span> {a.unit.name}</> : <>{t("gr_org_root")} <span className="cc-id">{a.unit.code}</span></> },
          { key: "profile", label: t("gr_profile"), wide: true, cell: (a) => <><b>{a.profile.key}</b> <span className="cc-id">v{a.profile.version}</span> {a.profile.title}</> },
          { key: "state", label: t("state"), cell: (a) => <Mark value={a.profile.state} tone={profileStateTone(a.profile.state)} label={t(`gr_ps_${a.profile.state}`)} /> },
          { key: "scope", label: t("gr_assessed"), wide: true, cell: (a) => a.remote ? <Mark value="remote" tone="info" label={t("gr_assessed_remote")} /> : <Mark value={a.in_scope ? "yes" : "no"} tone={a.in_scope ? "good" : ""} label={a.in_scope ? t("gr_assessed_yes") : t("gr_assessed_no")} /> },
          { key: "controls", label: t("gr_controls"), cell: (a) => a.controls }, { key: "at", label: t("cc_created"), cell: (a) => <At value={a.created_at} /> },
          ...(manage ? [{ key: "act", label: t("cc_action"), cell: (a: Assignment) => <Act path={`/command-center/grc/assignments/${encodeURIComponent(a.id)}/withdraw`} ask={t("gr_withdraw_ask")} kind="danger" done={reload}>{t("gr_withdraw")}</Act> }] : []),
        ]} /> : <p className="muted in-empty">{t("gr_no_assignments")} {ready.length ? t("gr_no_assignments_next") : t("gr_no_assignments_first")}</p>}
      </Box>
      <Box wide title={t("gr_checks")}>
        <p className="muted">{t("gr_checks_note")}</p>
        {checks.loading ? <p className="muted" role="status">{t("loading")}…</p> : checks.error ? <p className="error" role="alert">{errorWords(checks.error, locale)}</p> : <Table rows={checks.data?.checks ?? []} id={(c) => c.key} size={15} columns={[
          { key: "key", label: t("gr_check"), cell: (c) => <span className="cc-id">{c.key}</span> }, { key: "name", label: t("name"), wide: true, cell: (c) => c.name },
          { key: "levels", label: t("gr_level"), cell: (c) => c.levels.map((l) => t(`gr_lv_${l}`)).join(", ") },
          { key: "params", label: t("gr_params"), wide: true, cell: (c) => c.params.length ? c.params.map((p) => `${p.name} = ${p.default} (${p.min}–${p.max})`).join("; ") : <span className="muted">—</span> },
        ]} />}
      </Box>
    </div>
    {adding === "profile" && <Dialog wide title={t("gr_profile_add")} onClose={() => setAdding(null)}>
      <p className="muted">{t("gr_profile_add_note")}</p>
      <Form submit={t("gr_profile_add")} onCancel={() => setAdding(null)} fields={[{ name: "key", label: t("gr_profile_key"), required: true, most: 40, hint: t("gr_profile_key_hint") }, { name: "title", label: t("name"), required: true, most: 160 },
        { name: "framework", label: t("gr_framework"), most: 300 }, { name: "controls", label: t("gr_profile_json"), type: "area", rows: 12, required: true }]}
        onSubmit={(v) => { const found = pastedControls(v.controls); return found === null ? tooShort("gr_bad_json") : nz("/command-center/grc/profiles", { method: "POST", body: { key: v.key, title: v.title, framework: v.framework, controls: found } }).then(() => { setAdding(null); reload(); }); }} />
    </Dialog>}
    {adding === "assignment" && <Dialog title={t("gr_assign")} onClose={() => setAdding(null)}>
      <Form submit={t("gr_assign")} onCancel={() => setAdding(null)} fields={[{ name: "profile_id", label: t("gr_profile"), type: "select", required: true, options: ready.map((p) => [p.id, `${p.key} v${p.version} · ${t(`gr_ps_${p.state}`)}`]) },
        { name: "unit_id", label: t("gr_unit"), type: "select", options: [["", `${t("gr_org_root")} (ORG)`], ...(units.data?.units ?? []).filter((u) => u.state !== "offboarded").map((u): [string, string] => [u.id, `${u.code} · ${u.name}`])], hint: t("gr_assign_hint") }]}
        onSubmit={(v) => nz("/command-center/grc/assignments", { method: "POST", body: { profile_id: v.profile_id, unit_id: v.unit_id || null } }).then(() => { setAdding(null); reload(); })} />
    </Dialog>}
  </Page>;
}

const runColumns = (t: Words): Column<Run>[] => [
  { key: "at", label: t("cc_started"), cell: (r) => <At value={r.started_at} /> }, { key: "trigger", label: t("cc_trigger"), cell: (r) => t(`gr_rt_${r.trigger}`) }, { key: "by", label: t("cc_requested_by"), cell: (r) => r.requester },
  { key: "done", label: t("cc_finished"), cell: (r) => r.finished_at ? <At value={r.finished_at} /> : <span className="in-warn">{t("gr_run_unfinished")}</span> }, { key: "n", label: t("gr_instances"), cell: (r) => r.instances ?? "—" },
  { key: "coverage", label: t("gr_coverage"), cell: (r) => r.summary ? shareOf(r.summary.coverage, r.summary.decisive, r.summary.applicable) : "—" },
  { key: "pass", label: t("gr_verified_pass"), cell: (r) => r.summary ? shareOf(r.summary.verified_pass, r.summary.counts?.PASS, r.summary.applicable) : "—" },
  { key: "fail", label: t("gr_v_FAIL"), cell: (r) => r.summary?.counts?.FAIL ?? "—" },
];

export function AuditContinuous({ rights }: { rights: Rights }) {
  const { t, locale } = useWords();
  const load = useLoad<Overview>(`/command-center/grc/overview?lang=${locale}`), runs = useLoad<{ runs: Run[] }>(rights.scoped ? null : "/command-center/grc/assessments"),
    waiting = useLoad<{ attestations: Attestation[] }>(rights.scoped ? null : "/command-center/grc/attestations?state=submitted");
  const [busy, setBusy] = useState(false), [said, setSaid] = useState<{ ok: boolean; text: string } | null>(null), [deciding, setDeciding] = useState<{ row: Attestation; approve: boolean } | null>(null);
  const d = load.data, reload = () => { load.reload(); runs.reload(); waiting.reload(); };
  const send = <T,>(work: Promise<T>, text: (answer: T) => string) => { setBusy(true); setSaid(null); work.then((answer) => { setSaid({ ok: true, text: text(answer) }); reload(); }, (e) => setSaid({ ok: false, text: errorWords(e, locale) })).finally(() => setBusy(false)); };
  const columns: Column<Attestation>[] = [
    { key: "at", label: t("cc_created"), cell: (a) => <At value={a.created_at} /> }, { key: "unit", label: t("gr_unit"), cell: (a) => <span className="cc-id">{a.unit}</span> },
    { key: "control", label: t("gr_control"), cell: (a) => a.assignment_id && a.control ? <Go to={controlPath(a.assignment_id, a.control)}><span className="cc-id">{a.control}</span></Go> : <span className="cc-id">{a.control}</span> },
    { key: "statement", label: t("gr_statement"), wide: true, cell: (a) => a.statement }, { key: "evidence", label: t("gr_evidence_ref"), wide: true, cell: (a) => a.evidence_ref },
    { key: "until", label: t("gr_valid_until"), cell: (a) => <At value={a.valid_until} /> }, { key: "by", label: t("gr_submitter"), cell: (a) => a.submitter },
    { key: "act", label: t("gr_decision"), wide: true, cell: (a) => a.own ? <span className="muted">{t("gr_own")}</span> : may(rights, "approve") ? <span className="in-buttons">
      <button type="button" className="btn small primary" onClick={() => setDeciding({ row: a, approve: true })}>{t("gr_verify")}</button><button type="button" className="btn small danger" onClick={() => setDeciding({ row: a, approve: false })}>{t("cc_reject")}</button></span> : <span className="muted">{t("cc_cannot_decide")}</span> },
  ];
  return <Page title={t("gr_audit")} note={t("gr_audit_note")} load={load} tools={<>
    {may(rights, "execute") && <button type="button" className="btn small primary" disabled={busy} aria-busy={busy} onClick={() => send(nz<{ instances: number }>("/command-center/grc/assessments", { method: "POST" }), (r) => t("gr_run_done", { n: r.instances }))}>{t("gr_run_now")}</button>}
    {may(rights, "export") && <button type="button" className="btn small" disabled={busy} onClick={() => send(nz<unknown>(`/command-center/grc/export/assessment-results?lang=${locale}`).then((doc) => saveJson("nazar-assessment-results.json", doc)), () => t("gr_export_done"))}>{t("gr_export_results")}</button>}
    <Reload reload={reload} /></>}>
    {d && <>
      <Limits rights={rights} need={["execute", "approve", "export"]} />
      {said && <p className={said.ok ? undefined : "error"} role={said.ok ? "status" : "alert"}>{said.text}</p>}
      {d.demo && <p className="in-warn" role="status"><Demo /> {t("gr_demo_note")}</p>}
      <p className="muted in-row"><span>{t("gr_last_run")}: {d.last_run ? <><At value={d.last_run.started_at} /> · {t(`gr_rt_${d.last_run.trigger}`)} · {d.last_run.requester}</> : rights.scoped ? "—" : t("gr_no_run")}</span><span>{t("gr_engine")}: <span className="cc-id">{d.engine_version}</span></span></p>
      {d.score.applicable + (d.score.counts.NOT_APPLICABLE ?? 0) > 0 ? <ScoreTiles score={d.score} /> : <p className="muted in-empty">{t("gr_nothing_assigned")} <Go to="/command/policies">{t("gr_policies")}</Go></p>}
      <div className="in-grid">
        <Box wide title={t("gr_waiting")}>
          {d.waiting ? <><Figures items={[{ label: t("gr_w_attestations"), value: d.waiting.attestations, tone: d.waiting.attestations ? "warn" : "" }, { label: t("gr_w_applicability"), value: d.waiting.applicability, tone: d.waiting.applicability ? "warn" : "" },
            { label: t("gr_w_exceptions"), value: d.waiting.exceptions, tone: d.waiting.exceptions ? "warn" : "" }, { label: t("gr_w_profiles"), value: d.waiting.profiles, tone: d.waiting.profiles ? "warn" : "" }]} />
            <p className="muted">{t("gr_waiting_note")} <Go to="/command/compliance?verdict=MANUAL_REVIEW_REQUIRED">{t("gr_compliance")}</Go> · <Go to="/command/remediation">{t("gr_remediation")}</Go> · <Go to="/command/policies">{t("gr_policies")}</Go></p></>
            : <p className="muted">{t("gr_waiting_scoped")}</p>}
        </Box>
        {!rights.scoped && <Box wide title={t("gr_w_attestations")}>
          {waiting.loading ? <p className="muted" role="status">{t("loading")}…</p> : waiting.error ? <p className="error" role="alert">{errorWords(waiting.error, locale)}</p>
            : <Table rows={waiting.data?.attestations ?? []} columns={columns} id={(a) => a.id} size={10} empty={t("gr_no_waiting")} />}
        </Box>}
        {!rights.scoped && <Box wide title={t("gr_runs")}>
          {runs.loading ? <p className="muted" role="status">{t("loading")}…</p> : runs.error ? <p className="error" role="alert">{errorWords(runs.error, locale)}</p>
            : <Table rows={runs.data?.runs ?? []} columns={runColumns(t)} id={(r) => r.id} size={10} empty={`${t("gr_no_run")} ${may(rights, "execute") ? t("gr_no_run_next") : ""}`} />}
        </Box>}
      </div>
      {deciding && <Decide title={deciding.approve ? t("gr_verify") : t("cc_reject")} approve={deciding.approve} path={`/command-center/grc/attestations/${encodeURIComponent(deciding.row.id)}/review`} onClose={() => setDeciding(null)} done={reload}>
        <Pairs items={[[t("gr_unit"), deciding.row.unit], [t("gr_control"), deciding.row.control], [t("gr_statement"), deciding.row.statement], [t("gr_evidence_ref"), deciding.row.evidence_ref], [t("gr_submitter"), deciding.row.submitter]]} />
        <p className="muted">{t("gr_verify_note")}</p></Decide>}
    </>}
  </Page>;
}

export function SocEffectiveness() {
  const { t, locale } = useWords();
  const load = useLoad<Effectiveness>(`/command-center/grc/effectiveness?lang=${locale}`);
  const d = load.data, c = d?.corrective, trend = d?.trend ?? [];
  return <Page title={t("gr_effectiveness")} note={t("gr_effectiveness_note")} load={load} tools={<Reload reload={load.reload} />}>
    {d && c && <div className="in-grid">
      <Box wide title={t("gr_corrective")}>
        <Figures items={[{ label: t("gr_f_open"), value: c.open, tone: c.open ? "warn" : "" }, { label: t("gr_f_closed"), value: c.closed_verified }, { label: t("gr_f_overdue"), value: c.overdue, tone: c.overdue ? "bad" : "" },
          { label: t("gr_f_recurrences"), value: c.recurrences, tone: c.recurrences ? "warn" : "" }, { label: t("gr_f_median"), value: c.median_days_to_close ?? "N/A", hint: t("gr_f_median_hint") }]} />
        <p className="muted">{t("gr_corrective_note")} <Go to="/command/remediation">{t("gr_remediation")}</Go></p>
      </Box>
      <Box wide title={t("gr_detection")}>
        <p className="muted">{t("gr_detection_note")}</p>
        {d.detection.controls.length ? <><ScoreTiles score={d.detection.score} /><Table rows={d.detection.controls} columns={controlColumns(t)} id={(r) => `${r.assignment_id}/${r.control.id}`} size={10} /></>
          : <p className="muted in-empty">{t("gr_no_detection")} <Go to="/command/policies">{t("gr_policies")}</Go></p>}
      </Box>
      <Box wide title={t("gr_trend")}>
        <p className="muted">{t("gr_trend_note")}</p>
        {trend.length ? <>{trend.length > 1 && <Lines labels={trend.map((p) => p.at.slice(0, 10))} series={[{ name: t("gr_coverage"), values: trend.map((p) => p.coverage) }, { name: t("gr_verified_pass"), values: trend.map((p) => p.verified_pass) }]} />}
          <Table rows={[...trend].reverse()} id={(p) => p.at} size={10} columns={[{ key: "at", label: t("cc_when"), cell: (p) => <At value={p.at} /> }, { key: "trigger", label: t("cc_trigger"), cell: (p) => t(`gr_rt_${p.trigger}`) },
            { key: "coverage", label: t("gr_coverage"), cell: (p) => shareOf(p.coverage, p.decisive, p.applicable) }, { key: "pass", label: t("gr_verified_pass"), cell: (p) => shareOf(p.verified_pass, p.counts?.PASS, p.applicable) },
            { key: "fail", label: t("gr_v_FAIL"), cell: (p) => p.counts?.FAIL ?? "—" }]} /></>
          : <p className="muted in-empty">{t("gr_no_trend")} <Go to="/command/audit-continuous">{t("gr_audit")}</Go></p>}
      </Box>
    </div>}
  </Page>;
}

/** The head's summary exactly as the API composed it: the same sections, the same sentences, the limits included. */
export function HeadReport() {
  const { t, locale } = useWords();
  const load = useLoad<Report>(`/command-center/grc/report?lang=${locale}`);
  const d = load.data;
  return <Page title={t("gr_report")} note={t("gr_report_note")} load={load} tools={<><button type="button" className="btn small no-print" onClick={() => window.print()}>{t("gr_print")}</button><span className="no-print"><Reload reload={load.reload} /></span></>}>
    {d && <article className="gr-report">
      <p className="muted in-row"><span>{t("cc_generated")}: <At value={d.generated_at} /></span><span>{t("cc_made_by")}: {d.mode === "rules" ? t("cc_made_rules") : d.mode}</span>{d.demo && <Demo />}</p>
      {d.demo && <p className="in-warn" role="status">{t("gr_demo_note")}</p>}
      <dl className="gr-sums"><div><dt>{t("gr_coverage")}</dt><dd>{share(d.score.coverage)} <small>{fraction(d.score.decisive, d.score.applicable)}</small></dd></div>
        <div><dt>{t("gr_pass_decisive")}</dt><dd>{share(d.score.pass_of_decisive)} <small>{fraction(d.score.counts.PASS, d.score.decisive)}</small></dd></div>
        <div><dt>{t("gr_verified_pass")}</dt><dd>{share(d.score.verified_pass)} <small>{fraction(d.score.counts.PASS, d.score.applicable)}</small></dd></div></dl>
      {d.sections.length ? d.sections.map((s) => <section key={s.key} className={`gr-section${s.key === "limits" ? " gr-limits" : ""}`}><h2>{s.title}</h2>
        {s.lines.length ? <ul>{s.lines.map((line, n) => <li key={n}>{line}</li>)}</ul> : <p className="muted">{t("cc_section_empty")}</p>}</section>) : <p className="muted in-empty">{t("cc_section_empty")}</p>}
    </article>}
  </Page>;
}
