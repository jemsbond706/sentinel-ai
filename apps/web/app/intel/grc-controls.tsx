"use client";

import { useState } from "react";
import { nz } from "../nz";
import { useWorkspace } from "../shell/workspace-context";
import { Reload, useAddress } from "./command";
import { within } from "./command-logic";
import { Decide, Demo, Facts, Limits, ScoreTiles, Standing, VerdictMark, controlColumns, tooShort } from "./grc-kit";
import {
  VERDICTS, acceptedStillFailing, controlPath, endOfDay, findingMoves, findingStateTone, findingTabOf, heatCell, isOwn, linkIsOld, may, readControlFilter, requestTone, severityTone, shareOf, verdictCounts, writeControlFilter,
  type ControlFilter,
} from "./grc-logic";
import type { Applicability, Attestation, ControlDetail, Controls, Exception, Finding, Findings, Overview, Rights } from "./grc-types";
import { Act, At, Box, Dialog, Figures, Form, Go, Mark, Page, Pairs, Table, Tabs, errorWords, useLoad, useWords, type Column } from "./kit";

type Words = (key: string, fill?: Record<string, unknown>) => string;
const Request = ({ state }: { state: string }) => { const { t } = useWords(); return <Mark value={state} tone={requestTone(state)} label={t(`gr_rs_${state}`)} />; };

/** Units down, the 26 domains across. A cell names its worst verdict in words and says how many controls carry it. */
function Heat({ d, pick }: { d: Overview; pick: (unit: string, domain: number) => void }) {
  const { t } = useWords();
  const cells = new Map(d.heat.map((h) => [`${h.unit}:${h.domain}`, h.counts]));
  return <div className="in-scroll"><table className="gr-heat"><caption className="muted">{t("gr_heat_note")}</caption>
    <thead><tr><th scope="col">{t("gr_unit")}</th>{d.domains.map((x) => <th key={x.domain} scope="col"><abbr title={x.name}>{x.domain}</abbr></th>)}</tr></thead>
    <tbody>{d.units.map((u) => <tr key={u.code}><th scope="row"><span className="cc-id">{u.code}</span>{u.name && <small>{u.name}</small>}{linkIsOld(u.link) && <span className="chip gr-old">{t(u.link === "STALE" ? "gr_badge_stale" : "gr_badge_never")}</span>}</th>
      {d.domains.map((x) => { const counts = cells.get(`${u.code}:${x.domain}`), cell = heatCell(counts);
        if (!cell) return <td key={x.domain} className="gr-cell gr-none"><span aria-label={`${u.code} · ${x.name}: ${t("gr_cell_none")}`}>·</span></td>;
        const told = `${u.code} · ${x.domain}. ${x.name}: ${verdictCounts(counts).map(([v, n]) => `${t(`gr_v_${v}`)} ${n}`).join(", ")}`;
        return <td key={x.domain} className={`gr-cell gr-v-${cell.verdict}`}><button type="button" title={told} aria-label={told} onClick={() => pick(u.code, x.domain)}><span>{t(`gr_vs_${cell.verdict}`)}</span><small>{cell.n}/{cell.total}</small></button></td>; })}</tr>)}</tbody></table></div>;
}

export function Compliance({ rights }: { rights: Rights }) {
  const { t, locale } = useWords();
  const [query, put] = useAddress(), f = readControlFilter(query);
  const load = useLoad<Overview>(`/command-center/grc/overview?lang=${locale}`);
  const list = useLoad<Controls>(`/command-center/grc/controls?lang=${locale}${f.unit ? `&unit=${f.unit}` : ""}${f.domain ? `&domain=${f.domain}` : ""}${f.verdict ? `&verdict=${f.verdict}` : ""}`);
  const set = (patch: Partial<ControlFilter>) => put(writeControlFilter({ ...f, ...patch }));
  const d = load.data, filtered = Boolean(f.unit || f.domain || f.verdict), some = d ? d.score.applicable + (d.score.counts.NOT_APPLICABLE ?? 0) > 0 : false;
  return <Page title={t("gr_compliance")} note={t("gr_compliance_note")} load={load} tools={<Reload reload={() => { load.reload(); list.reload(); }} />}>
    {d && <>
      {rights.scoped && <p className="muted" role="status">{t("gr_scoped_note")}</p>}
      {d.demo && <p className="in-warn" role="status"><Demo /> {t("gr_demo_note")}</p>}
      {!some ? <p className="muted in-empty">{d.units.some((u) => u.id) ? t("gr_nothing_assigned") : t("gr_nothing_registered")} <Go to="/command/policies">{t("gr_policies")}</Go> · <Go to="/command/soc-units">{t("gr_units")}</Go></p> : <>
        <ScoreTiles score={d.score} />
        <p className="muted in-row"><span>{t("cc_generated")}: <At value={d.generated_at} /></span><span>{t("gr_last_run")}: {d.last_run ? <At value={d.last_run.started_at} /> : "—"}</span>
          {(d.links.STALE > 0 || d.links.NOT_CONNECTED > 0) && <span className="in-warn">{t("gr_links_old", { stale: d.links.STALE, never: d.links.NOT_CONNECTED })}</span>}</p>
        <div className="in-grid">
          <Box wide title={t("gr_heat")}><Heat d={d} pick={(unit, domain) => set({ unit, domain: String(domain), verdict: "" })} /></Box>
          <Box wide title={t("gr_domains")}><Table rows={d.domains.filter((x) => x.score.applicable + (x.score.counts.NOT_APPLICABLE ?? 0) > 0)} id={(x) => String(x.domain)} size={26} empty={t("gr_cell_none")} columns={[
            { key: "n", label: "№", cell: (x) => x.domain }, { key: "name", label: t("gr_domain"), wide: true, cell: (x) => <button type="button" className="nz-cell" onClick={() => set({ domain: String(x.domain) })}>{x.name}</button> },
            { key: "coverage", label: t("gr_coverage"), cell: (x) => shareOf(x.score.coverage, x.score.decisive, x.score.applicable) }, { key: "pass", label: t("gr_verified_pass"), cell: (x) => shareOf(x.score.verified_pass, x.score.counts.PASS, x.score.applicable) },
            { key: "fail", label: t("gr_v_FAIL"), cell: (x) => x.score.counts.FAIL ? <b className="in-bad">{x.score.counts.FAIL}</b> : x.score.counts.FAIL }, { key: "undecided", label: t("gr_undecided"), cell: (x) => x.score.undecided }]} /></Box>
        </div>
      </>}
      <h2 className="gr-h2">{t("gr_controls")}</h2>
      <div className="cc-filters">
        <label><span>{t("gr_unit")}</span><select value={f.unit} onChange={(event) => set({ unit: event.target.value })}><option value="">{t("all")}</option>{f.unit && !d.units.some((u) => u.code === f.unit) && <option value={f.unit}>{f.unit}</option>}
          {d.units.map((u) => <option key={u.code} value={u.code}>{u.code}{u.name ? ` · ${u.name}` : ""}</option>)}</select></label>
        <label><span>{t("gr_domain")}</span><select value={f.domain} onChange={(event) => set({ domain: event.target.value })}><option value="">{t("all")}</option>{d.domains.map((x) => <option key={x.domain} value={x.domain}>{x.domain}. {x.name}</option>)}</select></label>
        <label><span>{t("gr_verdict")}</span><select value={f.verdict} onChange={(event) => set({ verdict: event.target.value })}><option value="">{t("all")}</option>{VERDICTS.map((v) => <option key={v} value={v}>{t(`gr_v_${v}`)}</option>)}</select></label>
        {filtered && <button type="button" className="btn small" onClick={() => put("")}>{t("gr_filter_clear")}</button>}
        {list.data && <span className="muted" role="status">{t("gr_shown", { n: list.data.controls.length })}</span>}
      </div>
      {list.loading ? <p className="nz-state" role="status">{t("loading")}…</p> : list.error ? <p className="error" role="alert">{errorWords(list.error, locale)}</p>
        : <Table rows={list.data?.controls ?? []} columns={controlColumns(t)} id={(r) => `${r.assignment_id}/${r.control.id}`} size={25} empty={filtered ? t("cc_no_match") : t("gr_nothing_assigned")} />}
    </>}
  </Page>;
}

type Asking = { kind: "attest" } | { kind: "na" } | { kind: "attestation"; row: Attestation; approve: boolean } | { kind: "applicability"; row: Applicability; approve: boolean };
export function ControlPage({ rights, assignment, control }: { rights: Rights; assignment: string; control: string }) {
  const { t, locale } = useWords(), reader = useWorkspace().user;
  const load = useLoad<ControlDetail>(assignment && control ? `/command-center/grc/controls/${encodeURIComponent(assignment)}/${encodeURIComponent(control)}?lang=${locale}` : null);
  const [asking, setAsking] = useState<Asking | null>(null);
  const tools = <><Go to="/command/compliance">{t("gr_all_controls")}</Go><Reload reload={load.reload} /></>;
  if (!assignment || !control) return <Page title={t("gr_control")} tools={<Go to="/command/compliance">{t("gr_all_controls")}</Go>}><p className="error" role="alert">{t("gr_bad_ref")}</p></Page>;
  const d = load.data, r = d?.result, c = d?.control, close = () => setAsking(null), done = () => { close(); load.reload(); };
  const pending = d?.applicability.some((a) => a.state === "requested" || a.state === "approved") ?? false, canAct = may(rights, "execute"), canDecide = may(rights, "approve");
  const decision = (who: string, on: (approve: boolean) => void) => isOwn(who, reader) ? <span className="muted">{t("gr_own")}</span> : canDecide ? <span className="in-buttons">
    <button type="button" className="btn small primary" onClick={() => on(true)}>{t("cc_approve")}</button><button type="button" className="btn small danger" onClick={() => on(false)}>{t("cc_reject")}</button></span> : <span className="muted">{t("cc_cannot_decide")}</span>;
  return <Page title={d && c ? `${d.unit.code} · ${c.id}` : t("gr_control")} note={c?.title} load={load} tools={tools}>
    {d && c && <>
      <Limits rights={rights} need={["execute", "approve"]} />
      <div className="cc-head"><span className="in-row"><VerdictMark value={d.verdict} />{d.demo && <Demo />}<span className="muted">{c.domain}. {c.domain_name} · {t(`gr_m_${c.method}`)} · {d.profile.key} v{d.profile.version}</span></span>
        {r ? <p>{r.reason_text}</p> : <p className="muted">{t("gr_not_assessed_note")}</p>}
        {d.verdict === "STALE" && <p className="in-warn" role="status">⚠ {t("gr_stale_note")}</p>}
        {d.finding && acceptedStillFailing(d.finding.disposition) && <p className="in-warn" role="status">⚠ {t("gr_accepted_note")}</p>}
        <div className="in-buttons">
          {canAct && c.method !== "AUTOMATED" && <button type="button" className="btn small primary" onClick={() => setAsking({ kind: "attest" })}>{t("gr_attest")}</button>}
          {canAct && !pending && <button type="button" className="btn small" onClick={() => setAsking({ kind: "na" })}>{t("gr_na_request")}</button>}
        </div>
      </div>
      <div className="in-grid">
        <Box title={t("gr_requirement")}><Pairs items={[[t("gr_control"), <span key="i" className="cc-id">{c.id}</span>], [t("gr_requirement"), c.title], [t("gr_unit"), <span key="u"><span className="cc-id">{d.unit.code}</span> {d.unit.name}</span>],
          [t("gr_domain"), `${c.domain}. ${c.domain_name}`], [t("gr_method"), t(`gr_m_${c.method}`)], [t("gr_check"), c.check ? <span key="c">{c.check_name} <span className="cc-id">{c.check}</span></span> : t("gr_check_person")],
          [t("cc_severity"), <Mark key="s" value={c.severity} tone={severityTone(c.severity)} label={t(`gr_cr_${c.severity}`)} />], [t("gr_level"), t(`gr_lv_${c.level}`)], [t("gr_valid_for"), t("cc_hours", { n: c.freshness_hours })], [t("gr_owner"), c.owner]]} />
          <h3>{t("gr_params")}</h3><Facts value={c.params} />
          <h3>{t("gr_references")}</h3>{c.references.length ? <><ul>{c.references.map((x) => <li key={x}><span className="cc-id">{x}</span></li>)}</ul><p className="muted">{t("gr_references_note")}</p></> : <p className="muted">{t("gr_nothing_recorded")}</p>}
        </Box>
        <Box title={t("gr_result")}>
          {r ? <><Pairs items={[[t("gr_verdict"), <VerdictMark key="v" value={d.verdict} />], [t("gr_recorded"), d.verdict === r.verdict ? null : <VerdictMark key="w" value={r.verdict} />], [t("cc_reason"), r.reason_text], [t("gr_source"), t(`gr_src_${r.source}`)],
            [t("gr_checked_at"), <At key="c" value={r.checked_at} />], [t("gr_expires_at"), <At key="e" value={r.expires_at} />], [t("gr_population"), r.population], [t("gr_sample"), r.sample]]} />
            <h3>{t("gr_expected")}</h3><Facts value={r.expected} /><h3>{t("gr_observed")}</h3><Facts value={r.observed} />
            <h3>{t("gr_evidence")}</h3>{r.evidence.length ? <ul className="cc-refs">{r.evidence.map((e, n) => <li key={`${e.kind}:${e.id}:${n}`}><span className="chip">{e.kind}</span> {e.label || <span className="cc-id">{e.id}</span>}</li>)}</ul> : <p className="muted">{t("gr_no_evidence")}</p>}
            {r.evidence_hidden > 0 && <p className="muted">{t("gr_evidence_hidden", { n: r.evidence_hidden })}</p>}</>
            : <p className="muted">{t("gr_not_assessed_note")} {canAct ? <Go to="/command/audit-continuous">{t("gr_audit")}</Go> : null}</p>}
        </Box>
        <Box wide title={t("gr_attestations")}>
          <p className="muted">{t("gr_attestations_note")}</p>
          <Table rows={d.attestations} id={(a) => a.id} size={10} empty={c.method === "AUTOMATED" ? t("gr_no_attest_auto") : t("gr_no_attestations")} columns={[
            { key: "at", label: t("cc_created"), cell: (a) => <At value={a.created_at} /> }, { key: "state", label: t("state"), cell: (a) => <Request state={a.state} /> }, { key: "statement", label: t("gr_statement"), wide: true, cell: (a) => a.statement },
            { key: "evidence", label: t("gr_evidence_ref"), wide: true, cell: (a) => a.evidence_ref }, { key: "until", label: t("gr_valid_until"), cell: (a) => <At value={a.valid_until} /> }, { key: "by", label: t("gr_submitter"), cell: (a) => a.submitter },
            { key: "decided", label: t("gr_decision"), wide: true, cell: (a) => a.state === "submitted" ? decision(a.submitter, (approve) => setAsking({ kind: "attestation", row: a, approve })) : <>{a.reviewer} · <At value={a.reviewed_at} />{a.review_note && <small className="muted cc-reason">{a.review_note}</small>}</> }]} />
        </Box>
        <Box wide title={t("gr_applicability")}>
          <p className="muted">{t("gr_applicability_note")}</p>
          <Table rows={d.applicability} id={(a) => a.id} size={10} empty={t("gr_no_applicability")} columns={[
            { key: "at", label: t("cc_created"), cell: (a) => <At value={a.created_at} /> }, { key: "state", label: t("state"), cell: (a) => <Request state={a.state} /> }, { key: "reason", label: t("cc_reason"), wide: true, cell: (a) => a.reason }, { key: "by", label: t("cc_requested_by"), cell: (a) => a.requester },
            { key: "decided", label: t("gr_decision"), wide: true, cell: (a) => <>{a.state === "requested" ? decision(a.requester, (approve) => setAsking({ kind: "applicability", row: a, approve })) : <>{a.decider ?? "—"} · <At value={a.decided_at} />{a.decision_note && <small className="muted cc-reason">{a.decision_note}</small>}</>}
              {canDecide && (a.state === "requested" || a.state === "approved") && <Act path={`/command-center/grc/applicability/${encodeURIComponent(a.id)}/withdraw`} ask={t("gr_na_withdraw_ask")} done={load.reload}>{t("gr_na_withdraw")}</Act>}</> }]} />
        </Box>
        <Box title={t("gr_finding")}>
          {d.finding ? <><Pairs items={[["№", d.finding.seq], [t("gr_kind"), t(`gr_fk_${d.finding.kind}`)], [t("state"), <Mark key="s" value={d.finding.state} tone={findingStateTone(d.finding.state)} label={t(`gr_fs_${d.finding.state}`)} />],
            [t("gr_disposition"), <Standing key="d" disposition={d.finding.disposition} lapsed={d.finding.exception_lapsed} />], [t("gr_owner"), d.finding.owner || <span key="o" className="in-warn">{t("gr_gap_owner_missing")}</span>],
            [t("gr_due"), <span key="u"><At value={d.finding.due_at} />{d.finding.overdue && <> <span className="chip gr-old">{t("gr_overdue")}</span></>}</span>], [t("gr_recurrence"), d.finding.recurrence], [t("gr_exceptions"), d.finding.exceptions.length]]} />
            <p><Go to="/command/remediation">{t("gr_remediation")}</Go></p></> : <p className="muted">{t("gr_no_finding")}</p>}
        </Box>
        <Box title={t("gr_history")}>
          <Table rows={d.history.map((h, n) => ({ ...h, n }))} id={(h) => String(h.n)} size={10} empty={t("gr_no_history")} columns={[{ key: "at", label: t("gr_checked_at"), cell: (h) => <At value={h.checked_at} /> },
            { key: "verdict", label: t("gr_recorded"), cell: (h) => <VerdictMark value={h.verdict} /> }, { key: "reason", label: t("cc_reason"), wide: true, cell: (h) => h.reason_text }, { key: "source", label: t("gr_source"), cell: (h) => t(`gr_src_${h.source}`) },
            { key: "until", label: t("gr_expires_at"), cell: (h) => <At value={h.expires_at} /> }]} />
        </Box>
      </div>
      {asking?.kind === "attest" && <Dialog title={t("gr_attest")} onClose={close}><p className="muted">{t("gr_attest_note")}</p>
        <Form submit={t("gr_attest")} onCancel={close} fields={[{ name: "statement", label: t("gr_statement"), type: "area", required: true, most: 2000, hint: t("gr_min10") }, { name: "evidence_ref", label: t("gr_evidence_ref"), required: true, most: 300, hint: t("gr_evidence_ref_hint") },
          { name: "valid_days", label: t("gr_valid_days"), type: "number", required: true, min: 1, max: 730 }]}
          onSubmit={(v) => !within(v.statement, 10, 2000) ? tooShort("gr_too_short10") : !within(v.evidence_ref, 3, 300) ? tooShort() : nz("/command-center/grc/attestations", { method: "POST", body: { assignment_id: d.assignment_id, control: c.id, statement: v.statement.trim(), evidence_ref: v.evidence_ref, valid_days: Number(v.valid_days) } }).then(done)} /></Dialog>}
      {asking?.kind === "na" && <Dialog title={t("gr_na_request")} onClose={close}><p className="muted">{t("gr_na_note")}</p>
        <Form submit={t("gr_na_request")} onCancel={close} fields={[{ name: "reason", label: t("cc_reason"), type: "area", required: true, most: 1000, hint: t("gr_min10") }]}
          onSubmit={(v) => !within(v.reason, 10, 1000) ? tooShort("gr_too_short10") : nz("/command-center/grc/applicability", { method: "POST", body: { assignment_id: d.assignment_id, control: c.id, reason: v.reason.trim() } }).then(done)} /></Dialog>}
      {asking?.kind === "attestation" && <Decide title={asking.approve ? t("gr_verify") : t("cc_reject")} approve={asking.approve} path={`/command-center/grc/attestations/${encodeURIComponent(asking.row.id)}/review`} onClose={close} done={load.reload}>
        <Pairs items={[[t("gr_statement"), asking.row.statement], [t("gr_evidence_ref"), asking.row.evidence_ref], [t("gr_submitter"), asking.row.submitter]]} /><p className="muted">{t("gr_verify_note")}</p></Decide>}
      {asking?.kind === "applicability" && <Decide title={asking.approve ? t("cc_approve") : t("cc_reject")} approve={asking.approve} path={`/command-center/grc/applicability/${encodeURIComponent(asking.row.id)}/decision`} onClose={close} done={load.reload}>
        <Pairs items={[[t("cc_reason"), asking.row.reason], [t("cc_requested_by"), asking.row.requester]]} /></Decide>}
    </>}
  </Page>;
}

type FindingAsk = { kind: "request" } | { kind: "decide"; row: Exception; approve: boolean } | { kind: "revoke"; row: Exception };
/** One corrective action opened: who owns it, the plan, the moves a person may make, and its exceptions. */
function FindingCard({ f, rights, done, t }: { f: Finding; rights: Rights; done: () => void; t: Words }) {
  const reader = useWorkspace().user;
  const [asking, setAsking] = useState<FindingAsk | null>(null);
  const closed = f.state === "CLOSED_VERIFIED", canAct = may(rights, "execute") && !closed, canDecide = may(rights, "approve"), moves = findingMoves(f.state), close = () => setAsking(null);
  return <Box wide title={<>№ {f.seq} · <span className="cc-id">{f.unit.code} · {f.control}</span></>} tools={<Mark value={f.state} tone={findingStateTone(f.state)} label={t(`gr_fs_${f.state}`)} />}>
    {acceptedStillFailing(f.disposition) && <p className="in-warn" role="status">⚠ {t("gr_accepted_note")}</p>}
    {f.exception_lapsed && <p className="in-warn" role="status">⚠ {t("gr_lapsed_note")}</p>}
    <Pairs items={[[t("gr_requirement"), f.title], [t("gr_control"), <Go key="c" to={controlPath(f.assignment_id, f.control)}>{f.control}</Go>], [t("gr_kind"), t(`gr_fk_${f.kind}`)], [t("gr_verdict"), <VerdictMark key="v" value={f.verdict} />],
      [t("gr_disposition"), <Standing key="d" disposition={f.disposition} lapsed={f.exception_lapsed} />], [t("gr_opened"), <At key="o" value={f.opened_at} />], [t("gr_due"), <span key="u"><At value={f.due_at} />{f.overdue && <> <span className="chip gr-old">{t("gr_overdue")}</span></>}</span>],
      [t("gr_closed"), f.closed_at ? <At key="x" value={f.closed_at} /> : null], [t("gr_recurrence"), f.recurrence], [t("gr_owner"), f.owner], [t("gr_plan"), f.plan]]} />
    <p className="muted">{t("gr_close_note")}</p>
    {canAct && <><h3>{t("gr_finding_edit")}</h3><Form key={`${f.id}:${f.state}:${f.owner}:${f.plan}`} submit={t("save")} fields={[{ name: "owner", label: t("gr_owner"), most: 120, value: f.owner },
      { name: "state", label: t("state"), type: "select", value: f.state, options: [f.state, ...moves].map((s) => [s, t(`gr_fs_${s}`)]) }, { name: "plan", label: t("gr_plan"), type: "area", most: 2000, value: f.plan }]}
      onSubmit={(v) => nz(`/command-center/grc/findings/${encodeURIComponent(f.id)}`, { method: "PUT", body: { owner: v.owner, plan: v.plan.trim(), ...(v.state && v.state !== f.state ? { state: v.state } : {}) } }).then(done)} /></>}
    <h3>{t("gr_exceptions")}</h3>
    {f.kind !== "deviation" ? <p className="muted">{t("gr_exception_evidence")}</p> : <>
      <p className="muted">{t("gr_exception_note")}</p>
      {canAct && !f.exceptions.some((e) => e.state === "requested") && <div className="in-buttons"><button type="button" className="btn small" onClick={() => setAsking({ kind: "request" })}>{t("gr_exception_request")}</button></div>}
      <Table rows={f.exceptions} id={(e) => e.id} size={10} empty={t("gr_no_exceptions")} columns={[
        { key: "at", label: t("cc_created"), cell: (e) => <At value={e.created_at} /> }, { key: "state", label: t("state"), cell: (e) => <Request state={e.state} /> }, { key: "reason", label: t("cc_reason"), wide: true, cell: (e) => e.reason },
        { key: "comp", label: t("gr_compensating"), wide: true, cell: (e) => e.compensating || <span className="muted">—</span> }, { key: "until", label: t("gr_valid_until"), cell: (e) => <At value={e.expires_at} /> }, { key: "by", label: t("cc_requested_by"), cell: (e) => e.requested_by },
        { key: "decided", label: t("gr_decision"), wide: true, cell: (e) => e.state === "requested" ? (isOwn(e.requested_by, reader) ? <span className="muted">{t("gr_own")}</span> : canDecide ? <span className="in-buttons">
          <button type="button" className="btn small primary" onClick={() => setAsking({ kind: "decide", row: e, approve: true })}>{t("gr_accept_risk")}</button><button type="button" className="btn small danger" onClick={() => setAsking({ kind: "decide", row: e, approve: false })}>{t("cc_reject")}</button></span> : <span className="muted">{t("cc_cannot_decide")}</span>)
          : <>{e.decided_by ?? "—"} · <At value={e.decided_at} />{e.decision_note && <small className="muted cc-reason">{e.decision_note}</small>}{e.state === "approved" && canDecide && <button type="button" className="btn small danger" onClick={() => setAsking({ kind: "revoke", row: e })}>{t("gr_revoke")}</button>}</> }]} /></>}
    {asking?.kind === "request" && <Dialog title={t("gr_exception_request")} onClose={close}><p className="in-warn">{t("gr_exception_warn")}</p>
      <Form submit={t("gr_exception_request")} onCancel={close} fields={[{ name: "reason", label: t("cc_reason"), type: "area", required: true, most: 1000, hint: t("gr_min10") }, { name: "compensating", label: t("gr_compensating"), type: "area", most: 1000, hint: t("gr_compensating_hint") },
        { name: "expires", label: t("gr_valid_until"), type: "date", required: true, hint: t("gr_expiry_hint") }]}
        onSubmit={(v) => { const until = endOfDay(v.expires); return !within(v.reason, 10, 1000) ? tooShort("gr_too_short10") : until === null ? tooShort("bad_expiry")
          : nz(`/command-center/grc/findings/${encodeURIComponent(f.id)}/exceptions`, { method: "POST", body: { reason: v.reason.trim(), compensating: v.compensating.trim(), expires_at: until } }).then(() => { close(); done(); }); }} /></Dialog>}
    {asking?.kind === "decide" && <Decide title={asking.approve ? t("gr_accept_risk") : t("cc_reject")} approve={asking.approve} path={`/command-center/grc/exceptions/${encodeURIComponent(asking.row.id)}/decision`} onClose={close} done={done}>
      <Pairs items={[[t("cc_reason"), asking.row.reason], [t("gr_compensating"), asking.row.compensating], [t("gr_valid_until"), <At key="u" value={asking.row.expires_at} />], [t("cc_requested_by"), asking.row.requested_by]]} />
      {asking.approve && <p className="in-warn">{t("gr_exception_warn")}</p>}</Decide>}
    {asking?.kind === "revoke" && <Decide title={t("gr_revoke")} path={`/command-center/grc/exceptions/${encodeURIComponent(asking.row.id)}/revoke`} onClose={close} done={done}>
      <Pairs items={[[t("cc_reason"), asking.row.reason], [t("gr_valid_until"), <At key="u" value={asking.row.expires_at} />]]} /></Decide>}
  </Box>;
}

export function Remediation({ rights }: { rights: Rights }) {
  const { t, locale } = useWords();
  const [query, put] = useAddress(), tab = findingTabOf(query.get("state"));
  const load = useLoad<Findings>(`/command-center/grc/findings?lang=${locale}${tab ? `&state=${tab}` : ""}`);
  const over = useLoad<Overview>(`/command-center/grc/overview?lang=${locale}`);
  const [open, setOpen] = useState<string | null>(null);
  const rows = load.data?.findings ?? [], chosen = rows.find((f) => f.id === open) ?? null, n = over.data?.findings, sla = load.data?.sla_days ?? {}, reload = () => { load.reload(); over.reload(); };
  const columns: Column<Finding>[] = [
    { key: "seq", label: "№", cell: (f) => f.seq }, { key: "unit", label: t("gr_unit"), cell: (f) => <span className="cc-id">{f.unit.code}</span> },
    { key: "control", label: t("gr_control"), wide: true, cell: (f) => <><Go to={controlPath(f.assignment_id, f.control)}><span className="cc-id">{f.control}</span></Go> {f.title}</> },
    { key: "kind", label: t("gr_kind"), cell: (f) => t(`gr_fk_${f.kind}`) }, { key: "state", label: t("state"), cell: (f) => <Mark value={f.state} tone={findingStateTone(f.state)} label={t(`gr_fs_${f.state}`)} /> },
    { key: "disposition", label: t("gr_disposition"), wide: true, cell: (f) => <Standing disposition={f.disposition} lapsed={f.exception_lapsed} /> },
    { key: "severity", label: t("cc_severity"), cell: (f) => <Mark value={f.severity} tone={severityTone(f.severity)} label={t(`gr_cr_${f.severity}`)} /> },
    { key: "owner", label: t("gr_owner"), cell: (f) => f.owner || <span className="in-warn">{t("gr_gap_owner_missing")}</span> },
    { key: "due", label: t("gr_due"), cell: (f) => <><At value={f.due_at} />{f.overdue && <> <span className="chip gr-old">{t("gr_overdue")}</span></>}</> }, { key: "again", label: t("gr_recurrence"), cell: (f) => f.recurrence },
  ];
  return <Page title={t("gr_remediation")} note={t("gr_remediation_note")} load={load} tools={<Reload reload={reload} />}>
    <Limits rights={rights} need={["execute", "approve"]} />
    <Tabs items={[["", t("all")], ["open", t("gr_tab_open")], ["closed", t("gr_tab_closed")]]} value={tab} onChange={(id) => { setOpen(null); put(id ? `state=${id}` : ""); }} />
    {load.data && <>
      {n && <Figures items={[{ label: t("gr_f_open"), value: n.open, tone: n.open ? "warn" : "" }, { label: t("gr_f_deviations"), value: n.deviations, tone: n.deviations ? "bad" : "" }, { label: t("gr_f_overdue"), value: n.overdue, tone: n.overdue ? "bad" : "" },
        { label: t("gr_f_accepted"), value: n.accepted, tone: n.accepted ? "warn" : "", hint: t("gr_accepted_note") }, { label: t("gr_f_lapsed"), value: n.exception_lapsed, tone: n.exception_lapsed ? "bad" : "" },
        { label: t("gr_f_no_owner"), value: n.without_owner, tone: n.without_owner ? "warn" : "" }]} />}
      <p className="muted">{t("gr_close_note")} {Object.keys(sla).length > 0 && <>{t("gr_sla")}: {Object.entries(sla).map(([k, v]) => `${t(`gr_cr_${k}`)} — ${t("gr_days", { n: v })}`).join("; ")}.</>}</p>
      <Table rows={rows} columns={columns} id={(f) => f.id} size={20} onRow={(f) => setOpen(open === f.id ? null : f.id)} chosen={open} empty={tab ? t("cc_no_match") : `${t("gr_no_findings")}`} />
      {!rows.length && !tab && <p className="muted">{t("gr_no_findings_next")} <Go to="/command/compliance">{t("gr_compliance")}</Go> · <Go to="/command/audit-continuous">{t("gr_audit")}</Go></p>}
      {chosen && <div className="in-grid"><FindingCard key={chosen.id} f={chosen} rights={rights} done={reload} t={t} /></div>}
    </>}
  </Page>;
}
