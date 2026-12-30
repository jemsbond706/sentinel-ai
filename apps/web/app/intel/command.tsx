"use client";

import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { useCallback, useState } from "react";
import { nz, NzError } from "../nz";
import { Icon, type IconName } from "../shell/Icon";
import {
  CONNECTOR_STATES, GROUPS, HEALTH, IMPLEMENTATION, MODES, PERIODS, PRIORITIES, age, confidencePercent, connectorTone, filterConnectors, healthTone, implementationTone, levelTone,
  periodOf, plain, planTone, readConnectorFilter, safePath, severityTone, verificationTone, within, writeConnectorFilter,
} from "./command-logic";
import type { Answer, AuditEntry, Briefing, Connector, Control, Integrity, Line, Output, Plan, Plans, Ref, Section, Summary } from "./command-types";
import { Act, At, Box, Dialog, Figures, Form, Go, Mark, Page, Pairs, Table, Tabs, errorWords, useLoad, useWords, type Column } from "./kit";

/** The page's filter lives in its address, so a link shows the same list. Written without a round trip to the server. */
export function useAddress() {
  const query = useSearchParams(), pathname = usePathname();
  const put = useCallback((next: string) => window.history.replaceState(null, "", next ? `${pathname}?${next}` : pathname), [pathname]);
  return [query, put] as const;
}
export const Reload = ({ reload }: { reload: () => void }) => { const { t } = useWords(); return <button type="button" className="btn small" onClick={reload}>{t("cc_refresh")}</button>; };

/** Emergency stop is on: said in words, with who, when and why. Nothing is shown when it is off. */
export function StopBanner({ control }: { control: Control }) {
  const { t } = useWords();
  if (!control.stopped) return null;
  return <div className="cc-stop" role="alert"><Icon name="shieldalert" size={20} /><div><strong>{t("cc_stopped")}</strong><p>{t("cc_stopped_note")}</p>
    <Pairs items={[[t("cc_stopped_by"), control.stopped_by], [t("cc_stopped_at"), <At key="at" value={control.stopped_at} />], [t("cc_reason"), control.reason]]} /></div></div>;
}

/** The records a statement rests on. A link is followed only inside Nazar. */
export function Refs({ refs }: { refs: Ref[] }) {
  const { t } = useWords();
  if (!refs.length) return <p className="muted">{t("cc_no_refs")}</p>;
  return <ul className="cc-refs">{refs.map((r, n) => { const to = safePath(r.href); return <li key={`${r.kind}:${r.id}:${n}`}><span className="chip">{r.kind}</span> {to ? <Go to={to}>{r.label || r.id}</Go> : <span>{r.label || r.id}</span>}</li>; })}</ul>;
}
/** Lines of a briefing: the level in words, the text as the API wrote it, and what it rests on behind "Why?". */
export function SectionLines({ lines }: { lines: Line[] }) {
  const { t } = useWords();
  if (!lines.length) return <p className="muted">{t("cc_section_empty")}</p>;
  return <ul className="cc-lines">{lines.map((l, n) => <li key={n}><Mark value={l.level} tone={levelTone(l.level)} label={t(`cc_level_${l.level}`)} /><div><p>{l.text}</p>
    <details><summary>{t("cc_why")}</summary><Refs refs={l.refs} /></details></div></li>)}</ul>;
}
const Items = ({ title, items }: { title: string; items: unknown[] }) => items.length ? <><h3>{title}</h3><ul>{items.map((x, n) => <li key={n}>{plain(x)}</li>)}</ul></> : null;

/** What an agent concluded: facts apart from hypotheses, with the warnings a reader must not miss. */
export function OutputView({ output }: { output: Output }) {
  const { t } = useWords();
  const sure = confidencePercent(output.confidence), old = age(output.freshness.age_seconds);
  return <div className="cc-output">
    <p className="in-row">{output.demo && <span className="chip demo">DEMO</span>}
      <Mark value={output.severity} tone={severityTone(output.severity)} label={`${t("cc_severity")}: ${t(`cc_sev_${output.severity}`)}`} />
      <span>{t("cc_confidence")}: {sure === null ? "—" : `${sure}%`}</span><span className="muted">{t("cc_rule_version")}: {output.rule_version || "—"}</span></p>
    {output.demo && <p className="in-warn" role="status">{t("cc_demo_note")}</p>}
    {output.status === "evidence_insufficient" && <p className="in-warn" role="status">⚠ {t("cc_insufficient")}</p>}
    {output.freshness.stale && <p className="in-warn" role="status">⚠ {t("cc_stale")}{old ? ` (${t(`cc_age_${old[1]}`, { n: old[0] })})` : ""}</p>}
    <p>{output.summary}</p>
    <Pairs items={[[t("cc_window"), <span key="w"><At value={output.observed_from} /> — <At value={output.observed_to} /></span>], [t("cc_newest"), <At key="n" value={output.freshness.newest_at} />],
      [t("cc_approval_needed"), output.approval_needed ? t("yes") : t("no")]]} />
    <h3>{t("cc_facts")}</h3>
    {output.facts.length ? <ul className="cc-facts">{output.facts.map((f, n) => <li key={n}><p>{f.text}</p><details><summary>{t("cc_why")}</summary><Refs refs={f.refs} /></details></li>)}</ul> : <p className="muted">{t("cc_no_facts")}</p>}
    {output.hypotheses.length > 0 && <><h3>{t("cc_hypotheses")}</h3><p className="muted">{t("cc_hypotheses_note")}</p>
      <ul className="cc-facts">{output.hypotheses.map((f, n) => <li key={n}><p>{f.text}</p><details><summary>{t("cc_why")}</summary><Refs refs={f.refs} /></details></li>)}</ul></>}
    <Items title={t("cc_missing_data")} items={output.missing_data} /><Items title={t("cc_recommendations")} items={output.recommendations} /><Items title={t("cc_proposed")} items={output.proposed_actions} />
  </div>;
}
const Counts = ({ order, values, label, tone }: { order: readonly string[]; values: Record<string, number>; label: (key: string) => string; tone: (key: string) => "good" | "warn" | "bad" | "info" | "" }) =>
  <ul className="cc-counts">{[...order, ...Object.keys(values).filter((k) => !order.includes(k))].map((k) => <li key={k}><Mark value={k} tone={tone(k)} label={label(k)} /><b>{values[k] ?? "—"}</b></li>)}</ul>;

const doors: [string, IconName, string, string][] = [
  ["/command/director", "chat", "cc_director", "cc_door_director"], ["/command/agents", "bot", "cc_agents", "cc_door_agents"], ["/command/tasks", "clipboard", "cc_tasks", "cc_door_tasks"],
  ["/command/connectors", "network", "cc_connectors", "cc_door_connectors"], ["/command/approvals", "check", "cc_approvals", "cc_door_approvals"], ["/command/audit", "shield", "cc_audit", "cc_door_audit"],
  ["/command/settings", "gear", "cc_settings", "cc_door_settings"],
];
/** Control assessment lives inside this direction: its pages are doors of the same home, not a direction of their own. */
const grcDoors: [string, IconName, string, string][] = [
  ["/command/soc-units", "sitemap", "gr_units", "gr_door_units"], ["/command/compliance", "shield", "gr_compliance", "gr_door_compliance"], ["/command/policies", "book", "gr_policies", "gr_door_policies"],
  ["/command/audit-continuous", "activity", "gr_audit", "gr_door_audit"], ["/command/remediation", "bug", "gr_remediation", "gr_door_remediation"], ["/command/soc-effectiveness", "target", "gr_effectiveness", "gr_door_effectiveness"],
  ["/command/head-report", "file", "gr_report", "gr_door_report"],
];
export function CommandHome() {
  const { t, locale, href } = useWords();
  const load = useLoad<Summary>(`/command-center?lang=${locale}`), brief = useLoad<Briefing>(`/command-center/director/briefing?hours=24&lang=${locale}`);
  const d = load.data, top = brief.data?.sections.find((s) => s.key === "overall") ?? brief.data?.sections[0];
  return <Page title="AI Agent Command Center" note={t("cc_home_note")} load={load} tools={<Reload reload={() => { load.reload(); brief.reload(); }} />}>
    {d && <>
      <StopBanner control={d.control} />
      <p className="in-row">{!d.control.stopped && <Mark value="ok" tone="good" label={t("cc_running")} />}<span>{t("cc_mode")}: <strong>{t(`cc_mode_${d.control.mode}`)}</strong></span><span className="muted">{t(`cc_mode_${d.control.mode}_note`)}</span></p>
      <Figures items={[{ label: t("cc_agents"), value: d.counts.agents }, { label: t("cc_h_READY"), value: d.counts.by_health.READY ?? null, tone: "good" },
        { label: t("cc_h_DEGRADED"), value: d.counts.by_health.DEGRADED ?? null, tone: d.counts.by_health.DEGRADED ? "warn" : "" }, { label: t("cc_h_OFFLINE"), value: d.counts.by_health.OFFLINE ?? null, tone: d.counts.by_health.OFFLINE ? "bad" : "" },
        { label: t("cc_tasks_24h"), value: d.tasks.last_24h }, { label: t("cc_failed_24h"), value: d.tasks.failed_24h, tone: d.tasks.failed_24h ? "bad" : "" },
        { label: t("cc_waiting_approval"), value: d.tasks.waiting_approval, tone: d.tasks.waiting_approval ? "warn" : "" }]} />
      <div className="in-grid">
        <Box wide title={t("cc_briefing_top")} tools={<Go to="/command/director">{t("cc_open_director")}</Go>}>
          {brief.loading ? <p className="muted" role="status">{t("loading")}…</p> : brief.error ? <p className="error" role="alert">{errorWords(brief.error, locale)}</p>
            : top ? <><p className="muted">{top.title} · {t("cc_p_24")} · <At value={brief.data?.generated_at} /></p><SectionLines lines={top.lines.slice(0, 6)} /></> : <p className="muted">{t("cc_section_empty")}</p>}
        </Box>
        <Box title={t("cc_by_health")}><Counts order={HEALTH} values={d.counts.by_health} label={(k) => t(`cc_h_${k}`)} tone={healthTone} /></Box>
        <Box title={t("cc_by_implementation")}><Counts order={IMPLEMENTATION} values={d.counts.by_implementation} label={(k) => t(`cc_i_${k}`)} tone={implementationTone} /><p className="muted">{t("cc_implementation_note")}</p></Box>
        <Box title={t("cc_by_group")}><Counts order={GROUPS} values={d.counts.by_group} label={(k) => t(`cc_g_${k}`)} tone={() => ""} /></Box>
        <Box title={t("cc_connectors")}><Counts order={CONNECTOR_STATES} values={d.connectors.by_status} label={(k) => t(`cc_c_${k}`)} tone={connectorTone} /></Box>
      </div>
      <nav aria-label={t("cc_sections")}><ul className="cc-cards">{doors.map(([to, icon, title, note]) => <li key={to}><Link className="cc-card" href={href(to)}><strong><Icon name={icon} /> {t(title)}</strong><p>{t(note)}</p></Link></li>)}</ul></nav>
      <nav aria-label={t("gr_doors")}><h2 className="gr-h2">{t("gr_doors")}</h2><ul className="cc-cards">{grcDoors.map(([to, icon, title, note]) => <li key={to}><Link className="cc-card" href={href(to)}><strong><Icon name={icon} /> {t(title)}</strong><p>{t(note)}</p></Link></li>)}</ul></nav>
    </>}
  </Page>;
}

type Turn = { id: number; question: string; answer: Answer | null; error: string | null };

const Sections = ({ sections }: { sections: Section[] }) => <div className="in-grid">{sections.map((s) => <Box key={s.key} title={s.title} wide={s.key === "overall"}><SectionLines lines={s.lines} /></Box>)}</div>;

export function Director() {
  const { t, locale } = useWords();
  const [query, put] = useAddress(), hours = periodOf(query.get("hours"));
  const load = useLoad<Briefing>(`/command-center/director/briefing?hours=${hours}&lang=${locale}`);
  const [talk, setTalk] = useState<Turn[]>([]), [text, setText] = useState(""), [busy, setBusy] = useState(false);
  const ask = (asked: string) => {
    const question = asked.trim().slice(0, 500);
    if (!question || busy) return;
    setBusy(true); setText("");
    const add = (answer: Answer | null, error: string | null) => setTalk((old) => [...old, { id: old.length, question, answer, error }]);
    nz<Answer>("/command-center/director/ask", { method: "POST", body: { question, hours, lang: locale } }).then((answer) => add(answer, answer ? null : errorWords(null, locale)), (e) => add(null, errorWords(e, locale))).finally(() => setBusy(false));
  };
  const d = load.data, chips = talk.at(-1)?.answer?.suggestions ?? [];
  return <Page title={t("cc_director")} note={t("cc_director_note")} load={load} tools={<Reload reload={load.reload} />}>
    <Tabs items={PERIODS.map((p) => [String(p), t(`cc_p_${p}`)])} value={String(hours)} onChange={(id) => put(id === "24" ? "" : `hours=${id}`)} />
    {d && <>
      <p className="muted in-row"><span>{t("cc_window")}: <At value={d.from} /> — <At value={d.to} /></span><span>{t("cc_generated")}: <At value={d.generated_at} /></span><span>{t("cc_made_by")}: {t(`cc_made_${d.mode}`)}</span></p>
      {d.hidden.length > 0 && <p className="in-warn" role="status">{t("cc_hidden")}: {d.hidden.join(", ")}</p>}
      {d.sections.length ? <Sections sections={d.sections} /> : <p className="muted">{t("cc_section_empty")}</p>}
      <Box wide title={t("cc_ask_title")}>
        <p className="muted">{t("cc_ask_note")}</p>
        {talk.length > 0 && <ol className="cc-talk" aria-live="polite">{talk.map((turn) => <li key={turn.id}><p className="cc-asked"><b>{t("cc_you")}:</b> {turn.question}</p>
          {turn.error ? <p className="error" role="alert">{turn.error}</p> : turn.answer && <>
            {!turn.answer.understood && <p className="in-warn">{t("cc_not_understood")}</p>}
            {turn.answer.sections.map((s) => <section key={s.key}><h3>{s.title}</h3><SectionLines lines={s.lines} /></section>)}</>}</li>)}</ol>}
        <form className="cc-ask" onSubmit={(event) => { event.preventDefault(); ask(text); }}>
          <label><span>{t("cc_question")}</span><input value={text} onChange={(event) => setText(event.target.value)} maxLength={500} autoComplete="off" placeholder={t("cc_question_hint")} /></label>
          <button className="btn small primary" disabled={busy || !text.trim()} aria-busy={busy}>{t("cc_send")}</button>
        </form>
        {chips.length > 0 && <div className="cc-chips" role="group" aria-label={t("cc_suggestions")}>{chips.map((s) => <button key={s} type="button" className="btn small" disabled={busy} onClick={() => ask(s)}>{s}</button>)}</div>}
      </Box>
    </>}
  </Page>;
}

export function Connectors() {
  const { t, locale } = useWords();
  const [query, put] = useAddress(), asked = readConnectorFilter(query);
  const [q, setQ] = useState(asked.q), f = { ...asked, q };
  const load = useLoad<{ connectors: Connector[] }>(`/command-center/connectors?lang=${locale}`);
  const all = load.data?.connectors ?? [], rows = filterConnectors(all, f), categories = [...new Set(all.map((c) => c.category))].sort();
  const set = (patch: Partial<typeof f>) => put(writeConnectorFilter({ ...f, ...patch }));
  const columns: Column<Connector>[] = [
    { key: "name", label: t("cc_connector"), cell: (c) => <><b>{c.name}</b> <span className="cc-id">{c.key}</span></> },
    { key: "category", label: t("cc_category"), cell: (c) => c.category },
    { key: "priority", label: t("cc_priority"), cell: (c) => c.priority },
    { key: "adapter", label: t("cc_adapter"), cell: (c) => <Mark value={c.adapter} tone={c.adapter === "built" ? "info" : ""} label={t(`cc_adapter_${c.adapter}`)} /> },
    { key: "status", label: t("cc_state"), wide: true, cell: (c) => <><Mark value={c.status} tone={connectorTone(c.status)} label={t(`cc_c_${c.status}`)} />{c.reason && <small className="muted cc-reason">{c.reason}</small>}</> },
    { key: "seen", label: t("cc_last_seen"), cell: (c) => <At value={c.last_seen} /> },
    { key: "instances", label: t("cc_instances"), cell: (c) => c.instances },
    { key: "verification", label: t("cc_verification"), cell: (c) => <Mark value={c.verification} tone={verificationTone(c.verification)} label={t(`cc_v_${c.verification}`)} /> },
    { key: "used", label: t("cc_used_by"), wide: true, cell: (c) => c.used_by.length ? <span className="cc-used">{c.used_by.map((id) => <Go key={id} to={`/command/agents/${encodeURIComponent(id)}`}>{id}</Go>)}</span> : <span className="muted">—</span> },
    { key: "open", label: t("cc_setup"), cell: (c) => { const to = safePath(c.href); return to ? <Go to={to}>{t("cc_setup_open")}</Go> : <span className="muted">—</span>; } },
  ];
  return <Page title={t("cc_connectors")} note={t("cc_connectors_note")} load={load} tools={<Reload reload={load.reload} />}>
    <div className="cc-filters">
      <label><span>{t("search")}</span><input type="search" value={q} maxLength={80} onChange={(event) => { setQ(event.target.value); set({ q: event.target.value }); }} /></label>
      <label><span>{t("cc_category")}</span><select value={f.category} onChange={(event) => set({ category: event.target.value })}><option value="">{t("all")}</option>{categories.map((c) => <option key={c} value={c}>{c}</option>)}</select></label>
      <label><span>{t("cc_state")}</span><select value={f.status} onChange={(event) => set({ status: event.target.value })}><option value="">{t("all")}</option>{CONNECTOR_STATES.map((s) => <option key={s} value={s}>{t(`cc_c_${s}`)}</option>)}</select></label>
      <label><span>{t("cc_priority")}</span><select value={f.priority} onChange={(event) => set({ priority: event.target.value })}><option value="">{t("all")}</option>{PRIORITIES.map((p) => <option key={p} value={p}>{p}</option>)}</select></label>
      <span className="muted" role="status">{t("cc_shown", { n: rows.length, total: all.length })}</span>
    </div>
    <Table rows={rows} columns={columns} id={(c) => c.key} size={25} empty={all.length ? t("cc_no_match") : t("cc_no_connectors")} />
  </Page>;
}

function PlanCard({ plan, canDecide, onDecide }: { plan: Plan; canDecide: boolean; onDecide: (approve: boolean) => void }) {
  const { t } = useWords();
  const waiting = plan.state === "WAITING_APPROVAL";
  return <Box wide title={<>{plan.action_text} <span className="cc-id">{plan.target}</span></>} tools={<Mark value={plan.state} tone={planTone(plan.state)} label={t(`cc_pl_${plan.state}`)} />}>
    <Pairs items={[[t("cc_target"), plan.target], [t("cc_reason"), plan.reason], [t("cc_requested_by"), plan.requested_by], [t("cc_requested_at"), <At key="r" value={plan.requested_at} />], [t("cc_expires_at"), <At key="e" value={plan.expires_at} />],
      [t("cc_verdict"), <Mark key="v" value={plan.verdict.code} tone={plan.verdict.allowed ? "good" : "bad"} label={`${plan.verdict.allowed ? t("cc_verdict_allowed") : t("cc_verdict_denied")}: ${plan.verdict.text}`} />],
      [t("cc_decided_by"), plan.decided_by], [t("cc_decided_at"), plan.decided_at ? <At key="d" value={plan.decided_at} /> : null], [t("cc_execution"), plan.execution_text]]} />
    {waiting && (plan.mine ? <p className="muted">{t("cc_own_request")}</p> : canDecide ? <div className="in-buttons"><button type="button" className="btn small primary" onClick={() => onDecide(true)}>{t("cc_approve")}</button>
      <button type="button" className="btn small danger" onClick={() => onDecide(false)}>{t("cc_reject")}</button></div> : <p className="muted">{t("cc_cannot_decide")}</p>)}
  </Box>;
}
const tooShort = () => Promise.reject(new NzError(422, "cc_too_short"));
export function Approvals() {
  const { t, locale } = useWords();
  const load = useLoad<Plans>(`/command-center/plans?lang=${locale}`);
  const [adding, setAdding] = useState(false), [deciding, setDeciding] = useState<{ plan: Plan; approve: boolean } | null>(null);
  const d = load.data;
  return <Page title={t("cc_approvals")} note={t("cc_approvals_note")} load={load} tools={<>{d?.can_propose && <button type="button" className="btn small primary" onClick={() => setAdding(true)}>{t("cc_propose")}</button>}<Reload reload={load.reload} /></>}>
    {d && <>
      <p className="in-warn" role="status">{t("cc_no_execution")}</p>
      {d.plans.length ? <div className="in-grid">{d.plans.map((plan) => <PlanCard key={plan.id} plan={plan} canDecide={d.can_decide} onDecide={(approve) => setDeciding({ plan, approve })} />)}</div> : <p className="muted in-empty">{t("cc_no_plans")}</p>}
      {adding && <Dialog title={t("cc_propose")} onClose={() => setAdding(false)}>
        <Form submit={t("cc_propose_send")} onCancel={() => setAdding(false)} fields={[{ name: "action", label: t("cc_action"), type: "select", options: d.actions.map((a) => [a.key, a.text]), required: true },
          { name: "target", label: t("cc_target"), required: true, most: 200 }, { name: "reason", label: t("cc_reason"), type: "area", required: true, most: 500, hint: t("cc_reason_hint") }]}
          onSubmit={(v) => !within(v.target, 1, 200) || !within(v.reason, 3, 500) ? tooShort() : nz("/command-center/plans", { method: "POST", body: { action: v.action, target: v.target.trim(), reason: v.reason.trim() } }).then(() => { setAdding(false); load.reload(); })} />
      </Dialog>}
      {deciding && <Dialog title={deciding.approve ? t("cc_approve") : t("cc_reject")} onClose={() => setDeciding(null)}>
        <Pairs items={[[t("cc_action"), deciding.plan.action_text], [t("cc_target"), deciding.plan.target], [t("cc_requested_by"), deciding.plan.requested_by], [t("cc_execution"), deciding.plan.execution_text]]} />
        <Form submit={deciding.approve ? t("cc_approve") : t("cc_reject")} onCancel={() => setDeciding(null)} fields={[{ name: "reason", label: t("cc_decision_reason"), type: "area", required: true, most: 500, hint: t("cc_reason_hint") }]}
          onSubmit={(v) => !within(v.reason, 3, 500) ? tooShort() : nz(`/command-center/plans/${encodeURIComponent(deciding.plan.id)}/decision`, { method: "POST", body: { approve: deciding.approve, reason: v.reason.trim() } }).then(() => { setDeciding(null); load.reload(); })} />
      </Dialog>}
    </>}
  </Page>;
}

export function CommandAudit() {
  const { t, locale } = useWords();
  const load = useLoad<{ entries: AuditEntry[] }>(`/command-center/audit?lang=${locale}`), check = useLoad<Integrity>("/command-center/audit/integrity");
  const c = check.data;
  const columns: Column<AuditEntry>[] = [
    { key: "seq", label: "№", cell: (e) => e.seq }, { key: "at", label: t("cc_when"), cell: (e) => <At value={e.at} /> }, { key: "actor", label: t("cc_actor"), cell: (e) => e.actor },
    { key: "action", label: t("cc_action"), cell: (e) => <span className="cc-id">{e.action}</span> }, { key: "text", label: t("cc_what"), wide: true, cell: (e) => e.text },
    { key: "hash", label: t("cc_hash"), cell: (e) => <code className="cc-id" title={e.hash}>{e.hash.slice(0, 12)}</code> },
  ];
  return <Page title={t("cc_audit")} note={t("cc_audit_note")} load={load} tools={<Reload reload={() => { load.reload(); check.reload(); }} />}>
    <Box title={t("cc_integrity")}>
      {check.loading ? <p className="muted" role="status">{t("loading")}…</p> : check.error ? <p className="error" role="alert">{errorWords(check.error, locale)}</p> : c && <p className="in-row">
        <Mark value={c.ok ? "ok" : "broken"} tone={c.ok ? "good" : "bad"} label={c.ok ? t("cc_chain_ok") : t("cc_chain_broken", { n: c.broken_at })} /><span>{t("cc_chain_checked", { n: c.checked })}</span></p>}
      <p className="muted">{t("cc_integrity_note")}</p>
    </Box>
    <Table rows={load.data?.entries ?? []} columns={columns} id={(e) => String(e.seq)} size={25} empty={t("cc_no_audit")} />
  </Page>;
}

export function CommandSettings() {
  const { t, locale } = useWords();
  const load = useLoad<Summary>(`/command-center?lang=${locale}`);
  const [reason, setReason] = useState(""), [confirm, setConfirm] = useState<"stop" | "resume" | null>(null), [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null), [mode, setMode] = useState<string | null>(null);
  const d = load.data, can = d?.can.configure ?? false, canStop = can || (d?.can.approve ?? false), chosen = mode ?? d?.control.mode ?? "";
  const send = (path: string, method: string, body?: unknown) => {
    setBusy(true); setError(null);
    nz(path, { method, body }).then(() => { setConfirm(null); setReason(""); setMode(null); load.reload(); }, (e) => setError(errorWords(e, locale))).finally(() => setBusy(false));
  };
  return <Page title={t("cc_settings")} note={t("cc_settings_note")} load={load} tools={<Reload reload={load.reload} />}>
    {d && <>
      <StopBanner control={d.control} />
      {!can && !canStop && <p className="muted" role="status">{t("cc_no_configure")}</p>}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="in-grid">
        <Box title={t("cc_stop_title")}>
          <p className="in-row"><Mark value={d.control.stopped ? "stopped" : "running"} tone={d.control.stopped ? "bad" : "good"} label={d.control.stopped ? t("cc_stopped") : t("cc_running")} /></p>
          <p className="muted">{t("cc_stop_note")}</p>
          {d.control.stopped ? (confirm === "resume"
            ? <div className="cc-confirm" role="group" aria-label={t("cc_resume")}><p><b>{t("cc_resume_ask")}</b></p><div className="in-buttons"><button type="button" className="btn small primary" disabled={busy} onClick={() => send("/command-center/control/resume", "POST")}>{t("cc_resume_yes")}</button>
              <button type="button" className="btn small" onClick={() => setConfirm(null)}>{t("cancel")}</button></div></div>
            : <button type="button" className="btn small" disabled={!can} onClick={() => setConfirm("resume")}>{t("cc_resume")}</button>)
          : confirm === "stop"
            ? <div className="cc-confirm" role="alertdialog" aria-label={t("cc_stop_button")}><p><b>{t("cc_stop_ask")}</b></p><p>{t("cc_reason")}: {reason.trim()}</p><div className="in-buttons">
              <button type="button" className="btn small danger" disabled={busy} onClick={() => send("/command-center/control/stop", "POST", { reason: reason.trim() })}>{t("cc_stop_yes")}</button>
              <button type="button" className="btn small" onClick={() => setConfirm(null)}>{t("cancel")}</button></div></div>
            : <div className="cc-ask"><label><span>{t("cc_stop_reason")}</span><input value={reason} maxLength={300} disabled={!canStop} onChange={(event) => setReason(event.target.value)} autoComplete="off" /></label>
              <button type="button" className="btn small danger" disabled={!canStop || !within(reason, 3, 300)} onClick={() => setConfirm("stop")}><Icon name="shieldalert" size={16} /> {t("cc_stop_button")}</button></div>}
        </Box>
        <Box title={t("cc_mode")}>
          <fieldset className="cc-modes" disabled={!can}><legend className="muted">{t("cc_mode_legend")}</legend>
            {MODES.map((m) => <label key={m} className="nz-check"><input type="radio" name="mode" value={m} checked={chosen === m} onChange={() => setMode(m)} /><span><b>{t(`cc_mode_${m}`)}</b>{d.control.mode === m ? ` (${t("cc_current")})` : ""} — {t(`cc_mode_${m}_note`)}</span></label>)}
          </fieldset>
          <Act path="/command-center/control/mode" method="PUT" body={{ mode: chosen }} kind="primary" disabled={!can || chosen === d.control.mode} done={() => { setMode(null); load.reload(); }}>{t("save")}</Act>
        </Box>
      </div>
    </>}
  </Page>;
}
