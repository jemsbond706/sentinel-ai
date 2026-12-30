"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { nz } from "../nz";
import { OutputView, Refs, Reload, StopBanner, useAddress } from "./command";
import {
  AGENT_TABS, GROUPS, HEALTH, IMPLEMENTATION, RUN_HOURS, TASK_STATES, connectorChoices, connectorTone, countBy, duration, filterAgents, healthTone, implementationTone, isActive, plain,
  readAgentFilter, readTaskFilter, tabOf, taskTone, writeAgentFilter, writeTaskFilter, type AgentFilter,
} from "./command-logic";
import type { AgentDetail, AgentRow, Summary, Task } from "./command-types";
import { Act, At, Box, Figures, Go, Mark, Page, Pairs, Table, Tabs, errorWords, useLoad, useWords, type Column } from "./kit";

const Health = ({ value }: { value: string }) => { const { t } = useWords(); return <Mark value={value} tone={healthTone(value)} label={t(`cc_h_${value}`)} />; };
const Built = ({ value }: { value: string }) => { const { t } = useWords(); return <Mark value={value} tone={implementationTone(value)} label={t(`cc_i_${value}`)} />; };
export const TaskState = ({ value }: { value: string }) => { const { t } = useWords(); return <Mark value={value} tone={taskTone(value)} label={t(`cc_s_${value}`)} />; };

export function Agents() {
  const { t, locale, href } = useWords();
  const [query, put] = useAddress(), asked = readAgentFilter(query);
  const [q, setQ] = useState(asked.q), f: AgentFilter = { ...asked, q };
  const load = useLoad<{ agents: AgentRow[] }>(`/command-center/agents?lang=${locale}`);
  const all = load.data?.agents ?? [], rows = filterAgents(all, f), groups = countBy(all, (a) => a.group);
  const set = (patch: Partial<AgentFilter>) => put(writeAgentFilter({ ...f, ...patch }));
  const pick = (name: "health" | "implementation" | "connector", label: string, options: [string, string][]) =>
    <label><span>{label}</span><select value={f[name]} onChange={(event) => set({ [name]: event.target.value })}><option value="">{t("all")}</option>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>;
  const columns: Column<AgentRow>[] = [
    { key: "id", label: "ID", cell: (a) => <Go to={`/command/agents/${encodeURIComponent(a.id)}`}><span className="cc-id">{a.id}</span></Go> },
    { key: "name", label: t("cc_agent"), wide: true, cell: (a) => <Go to={`/command/agents/${encodeURIComponent(a.id)}`}>{a.name}</Go> },
    { key: "group", label: t("cc_group"), cell: (a) => t(`cc_g_${a.group}`) },
    { key: "health", label: t("cc_state"), wide: true, cell: (a) => <><Health value={a.health} />{a.reason && <small className="muted cc-reason">{a.reason}</small>}</> },
    { key: "built", label: t("cc_implementation"), cell: (a) => <Built value={a.implementation} /> },
    { key: "connectors", label: t("cc_connectors"), cell: (a) => a.connectors.length },
    { key: "last", label: t("cc_last_run"), cell: (a) => a.last_run ? <TaskState value={a.last_run.state} /> : <span className="muted">{t("cc_never_run")}</span> },
    { key: "schedule", label: t("cc_schedule"), cell: (a) => a.schedule_minutes === null ? <span className="muted">—</span> : t("cc_every_minutes", { n: a.schedule_minutes }) },
  ];
  return <Page title={t("cc_agents")} note={t("cc_agents_note")} load={load} tools={<Reload reload={load.reload} />}>
    <Tabs items={[["", `${t("all")} · ${all.length}`], ...GROUPS.map((g): [string, string] => [g, `${t(`cc_g_${g}`)} · ${groups[g] ?? 0}`])]} value={f.group} onChange={(group) => set({ group })} />
    <div className="cc-filters">
      <label><span>{t("search")}</span><input type="search" value={q} maxLength={80} placeholder={t("cc_search_agents")} onChange={(event) => { setQ(event.target.value); set({ q: event.target.value }); }} /></label>
      {pick("health", t("cc_state"), HEALTH.map((h) => [h, t(`cc_h_${h}`)]))}
      {pick("implementation", t("cc_implementation"), IMPLEMENTATION.map((i) => [i, t(`cc_i_${i}`)]))}
      {pick("connector", t("cc_connector"), connectorChoices(all))}
      <div className="in-buttons" role="group" aria-label={t("cc_view")}>
        <button type="button" className="btn small" aria-pressed={f.view === "cards"} onClick={() => set({ view: "cards" })}>{t("cc_view_cards")}</button>
        <button type="button" className="btn small" aria-pressed={f.view === "table"} onClick={() => set({ view: "table" })}>{t("cc_view_table")}</button>
        <button type="button" className="btn small" aria-pressed={f.dense} onClick={() => set({ dense: !f.dense })}>{t("cc_dense")}</button>
      </div>
      <span className="muted" role="status">{t("cc_shown", { n: rows.length, total: all.length })}</span>
    </div>
    {!rows.length ? <p className="muted in-empty">{all.length ? t("cc_no_match") : t("cc_no_agents")}</p>
      : f.view === "table" ? <Table rows={rows} columns={columns} id={(a) => a.id} size={f.dense ? 40 : 20} />
      : <ul className={`cc-cards${f.dense ? " cc-dense" : ""}`}>{rows.map((a) => <li key={a.id}><Link className="cc-card" href={href(`/command/agents/${encodeURIComponent(a.id)}`)}>
        <strong><span className="cc-id">{a.id}</span> {a.name}</strong>
        <p>{a.purpose}</p>
        <span className="in-row"><Health value={a.health} /><Built value={a.implementation} />{!a.enabled && <span className="chip planned">{t("cc_switched_off")}</span>}</span>
        {a.reason && <small className="muted">{a.reason}</small>}
        <small className="muted">{t(`cc_g_${a.group}`)} · {t("cc_connectors")}: {a.connectors.length} · {t("cc_last_run")}: {a.last_run ? t(`cc_s_${a.last_run.state}`) : t("cc_never_run")}</small>
      </Link></li>)}</ul>}
  </Page>;
}

const taskColumns = (t: (key: string, fill?: Record<string, unknown>) => string, withAgent: boolean): Column<Task>[] => [
  { key: "at", label: t("cc_created"), cell: (x) => <Go to={`/command/tasks/${encodeURIComponent(x.id)}`}><At value={x.created_at} /></Go> },
  ...(withAgent ? [{ key: "agent", label: t("cc_agent"), wide: true, cell: (x: Task) => <Go to={`/command/agents/${encodeURIComponent(x.agent_id)}`}><span className="cc-id">{x.agent_id}</span> {x.agent_name}</Go> }] : []),
  { key: "state", label: t("cc_state"), cell: (x) => <TaskState value={x.state} /> },
  { key: "trigger", label: t("cc_trigger"), cell: (x) => t(`cc_t_${x.trigger}`) },
  { key: "by", label: t("cc_requested_by"), cell: (x) => x.requested_by ?? <span className="muted">—</span> },
  { key: "window", label: t("cc_window"), cell: (x) => t("cc_hours", { n: x.window_hours }) },
  { key: "took", label: t("cc_duration"), cell: (x) => duration(x.duration_ms) ?? <span className="muted">—</span> },
  { key: "result", label: t("cc_result"), wide: true, cell: (x) => x.error ? <span className="in-bad">{x.error}</span> : x.output ? <>{x.output.demo && <span className="chip demo">DEMO</span>} {x.output.summary}</> : <span className="muted">—</span> },
];
const List = ({ title, items }: { title: string; items: unknown[] }) => { const { t } = useWords(); return <Box title={title}>{items.length ? <ul>{items.map((x, n) => <li key={n}>{plain(x)}</li>)}</ul> : <p className="muted">{t("cc_not_declared")}</p>}</Box>; };
const Json = ({ value }: { value: unknown }) => { const { t } = useWords(); return value === null || value === undefined ? <p className="muted">{t("cc_not_declared")}</p> : <pre className="cc-pre" tabIndex={0}>{JSON.stringify(value, null, 2)}</pre>; };

export function AgentPage({ id }: { id: string }) {
  const { t, locale } = useWords();
  const [query, put] = useAddress(), tab = tabOf(query.get("tab"));
  const load = useLoad<AgentDetail>(`/command-center/agents/${encodeURIComponent(id)}?lang=${locale}`), summary = useLoad<Summary>(`/command-center?lang=${locale}`);
  const [hours, setHours] = useState(24), [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null), [started, setStarted] = useState<Task | null>(null);
  const d = load.data, can = summary.data?.can;
  const run = () => {
    setBusy(true); setError(null);
    nz<Task>(`/command-center/agents/${encodeURIComponent(id)}/runs`, { method: "POST", body: { hours, idempotency_key: Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("") } })
      .then((task) => { setStarted(task); load.reload(); }, (e) => setError(errorWords(e, locale))).finally(() => setBusy(false));
  };
  const results = d?.runs.filter((x) => x.output) ?? [], latest = results[0]?.output ?? null;
  return <Page title={d ? `${d.id} · ${d.name}` : t("cc_agent")} note={d?.purpose} load={load} tools={<><Go to="/command/agents">{t("cc_all_agents")}</Go><Reload reload={load.reload} /></>}>
    {d && <>
      {summary.data && <StopBanner control={summary.data.control} />}
      <div className="cc-head">
        <span className="in-row"><Health value={d.health} /><Built value={d.implementation} />{!d.enabled && <span className="chip planned">{t("cc_switched_off")}</span>}<span className="muted">{t(`cc_g_${d.group}`)} · {d.kind}</span></span>
        {d.reason && <p className="muted">{d.reason}</p>}
        <div className="cc-ask">
          <label><span>{t("cc_window")}</span><select value={hours} onChange={(event) => setHours(Number(event.target.value))}>{RUN_HOURS.map((h) => <option key={h} value={h}>{t("cc_hours", { n: h })}</option>)}</select></label>
          <button type="button" className="btn small primary" disabled={!d.can_run || busy} aria-busy={busy} aria-describedby={d.can_run ? undefined : "cc-cannot"} onClick={run}>{t("cc_run")}</button>
          {!d.can_run && <span id="cc-cannot" className="in-warn">{t("cc_cannot_run")}: {d.cannot_run_reason ?? t("cc_reason_unknown")}</span>}
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        {started && <p role="status">{t("cc_task_made")}: <Go to={`/command/tasks/${encodeURIComponent(started.id)}`}>{started.id}</Go> <TaskState value={started.state} /></p>}
      </div>
      <Tabs items={AGENT_TABS.map((x) => [x, t(`cc_tab_${x}`)])} value={tab} onChange={(next) => put(next === "general" ? "" : `tab=${next}`)} />
      {tab === "general" && <div className="in-grid">
        <Box title={t("cc_tab_general")}><Pairs items={[["ID", d.id], [t("cc_slug"), d.slug], [t("cc_group"), t(`cc_g_${d.group}`)], [t("cc_kind"), d.kind], [t("cc_purpose"), d.purpose], [t("cc_version"), d.version], [t("cc_policy_version"), d.policy_version],
          [t("cc_schedule"), d.schedule_minutes === null ? t("cc_no_schedule") : t("cc_every_minutes", { n: d.schedule_minutes })], [t("cc_last_run"), d.last_run ? <TaskState key="l" value={d.last_run.state} /> : t("cc_never_run")]]} /></Box>
        <List title={t("cc_inputs")} items={d.inputs} /><List title={t("cc_outputs")} items={d.outputs} /><List title={t("cc_triggers")} items={d.triggers} /><List title={t("cc_tools")} items={d.tools} />
      </div>}
      {tab === "tasks" && <Table rows={d.runs} columns={taskColumns(t, false)} id={(x) => x.id} size={20} empty={t("cc_no_tasks")} />}
      {tab === "results" && (latest ? <div className="in-grid"><Box wide title={<>{t("cc_latest_result")} · <At value={results[0].finished_at ?? results[0].created_at} /></>}><OutputView output={latest} /></Box>
        {results.length > 1 && <Box wide title={t("cc_earlier_results")}><Table rows={results.slice(1)} columns={taskColumns(t, false)} id={(x) => x.id} size={10} /></Box>}</div> : <p className="muted in-empty">{t("cc_no_results")}</p>)}
      {tab === "evidence" && <div className="in-grid"><Box wide title={t("cc_tab_evidence")}>
        <p className="muted">{t("cc_evidence_note", { n: d.stats.with_evidence, total: d.stats.runs_7d })}</p>
        {latest?.status === "evidence_insufficient" && <p className="in-warn" role="status">⚠ {t("cc_insufficient")}</p>}
        {latest && latest.facts.length ? <ul className="cc-facts">{latest.facts.map((fact, n) => <li key={n}><p>{fact.text}</p><Refs refs={fact.refs} /></li>)}</ul> : <p className="muted">{t("cc_no_facts")}</p>}
      </Box></div>}
      {tab === "connectors" && (d.connectors.length ? <Table rows={d.connectors} id={(c) => c.key} columns={[{ key: "name", label: t("cc_connector"), cell: (c) => <><b>{c.name}</b> <span className="cc-id">{c.key}</span></> },
        { key: "status", label: t("cc_state"), cell: (c) => <Mark value={c.status} tone={connectorTone(c.status)} label={t(`cc_c_${c.status}`)} /> }, { key: "open", label: t("cc_connectors"), cell: () => <Go to="/command/connectors">{t("cc_connectors")}</Go> }]} />
        : <p className="muted in-empty">{t("cc_no_agent_connectors")}</p>)}
      {tab === "journal" && (d.runs.length ? <ol className="cc-journal">{d.runs.map((x) => <li key={x.id}><At value={x.created_at} /> <TaskState value={x.state} /> <span>{t(`cc_t_${x.trigger}`)}{x.requested_by ? ` · ${x.requested_by}` : ""}</span>
        {x.error && <span className="in-bad"> {x.error}</span>} <Go to={`/command/tasks/${encodeURIComponent(x.id)}`}>{t("cc_task_events")}</Go></li>)}</ol> : <p className="muted in-empty">{t("cc_no_tasks")}</p>)}
      {tab === "performance" && <><Figures items={[{ label: t("cc_runs_7d"), value: d.stats.runs_7d }, { label: t("cc_failed_7d"), value: d.stats.failed_7d, tone: d.stats.failed_7d ? "bad" : "" },
        { label: t("cc_avg_time"), value: duration(d.stats.avg_ms) }, { label: t("cc_with_evidence"), value: d.stats.with_evidence }]} /><p className="muted">{t("cc_performance_note")}</p></>}
      {tab === "settings" && <div className="in-grid">
        <Box title={t("cc_tab_settings")}><Pairs items={[[t("cc_enabled"), d.enabled ? t("yes") : t("no")], [t("cc_visible"), d.visible ? t("yes") : t("no")], [t("cc_policy_version"), d.policy_version],
          [t("cc_schedule"), d.schedule_minutes === null ? t("cc_no_schedule") : t("cc_every_minutes", { n: d.schedule_minutes })]]} />
          {can?.configure ? <Act path={`/command-center/agents/${encodeURIComponent(id)}`} method="PUT" body={{ enabled: !d.enabled }} ask={d.enabled ? t("cc_disable_ask") : t("cc_enable_ask")} kind={d.enabled ? "danger" : "primary"} done={load.reload}>{d.enabled ? t("cc_disable") : t("cc_enable")}</Act>
            : <p className="muted">{t("cc_no_configure")}</p>}</Box>
        <Box title={t("cc_scopes")}>{d.scopes.length ? <ul>{d.scopes.map((s) => <li key={`${s.module}:${s.action}`}><code className="cc-id">{s.module}:{s.action}</code></li>)}</ul> : <p className="muted">{t("cc_not_declared")}</p>}<p className="muted">{t("cc_scopes_note")}</p></Box>
        <List title={t("cc_tools")} items={d.tools} />
      </div>}
      {tab === "tests" && <div className="in-grid"><List title={t("cc_tab_tests")} items={d.tests} />
        <Box title={t("cc_input_schema")}><Json value={d.input_schema} /></Box><Box title={t("cc_output_schema")}><Json value={d.output_schema} /></Box></div>}
    </>}
  </Page>;
}

export function Tasks() {
  const { t, locale } = useWords();
  const [query, put] = useAddress(), f = readTaskFilter(query);
  const load = useLoad<{ tasks: Task[] }>(`/command-center/tasks?lang=${locale}${f.agent ? `&agent=${f.agent}` : ""}${f.state ? `&state=${f.state}` : ""}`), agents = useLoad<{ agents: AgentRow[] }>(`/command-center/agents?lang=${locale}`);
  const set = (patch: Partial<typeof f>) => put(writeTaskFilter({ ...f, ...patch }));
  const names = agents.data?.agents ?? [];
  return <Page title={t("cc_tasks")} note={t("cc_tasks_note")} load={load} tools={<Reload reload={load.reload} />}>
    <div className="cc-filters">
      <label><span>{t("cc_agent")}</span><select value={f.agent} onChange={(event) => set({ agent: event.target.value })}><option value="">{t("all")}</option>
        {f.agent && !names.some((a) => a.id === f.agent) && <option value={f.agent}>{f.agent}</option>}{names.map((a) => <option key={a.id} value={a.id}>{a.id} · {a.name}</option>)}</select></label>
      <label><span>{t("cc_state")}</span><select value={f.state} onChange={(event) => set({ state: event.target.value })}><option value="">{t("all")}</option>{TASK_STATES.map((s) => <option key={s} value={s}>{t(`cc_s_${s}`)}</option>)}</select></label>
    </div>
    <Table rows={load.data?.tasks ?? []} columns={taskColumns(t, true)} id={(x) => x.id} size={25} empty={f.agent || f.state ? t("cc_no_match") : t("cc_no_tasks")} />
  </Page>;
}

export function TaskPage({ id }: { id: string }) {
  const { t, locale } = useWords();
  const load = useLoad<Task>(`/command-center/tasks/${encodeURIComponent(id)}?lang=${locale}`), summary = useLoad<Summary>(`/command-center?lang=${locale}`);
  const d = load.data, active = d ? isActive(d.state) : false, reload = load.reload;
  // A task that is still going is asked about again every few seconds; a finished one is left alone.
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => { if (!document.hidden) reload(); }, 5000);
    return () => window.clearInterval(timer);
  }, [active, reload]);
  return <Page title={d ? `${t("cc_task")} · ${d.agent_id} ${d.agent_name}` : t("cc_task")} load={load} tools={<><Go to="/command/tasks">{t("cc_all_tasks")}</Go><Reload reload={reload} /></>}>
    {d && <div className="in-grid">
      <Box title={t("cc_task")} tools={<TaskState value={d.state} />}>
        <Pairs items={[["ID", <code key="i" className="cc-id">{d.id}</code>], [t("cc_agent"), <Go key="a" to={`/command/agents/${encodeURIComponent(d.agent_id)}`}>{d.agent_id} · {d.agent_name}</Go>], [t("cc_trigger"), t(`cc_t_${d.trigger}`)],
          [t("cc_requested_by"), d.requested_by], [t("cc_created"), <At key="c" value={d.created_at} />], [t("cc_started"), d.started_at ? <At key="s" value={d.started_at} /> : null], [t("cc_finished"), d.finished_at ? <At key="f" value={d.finished_at} /> : null],
          [t("cc_duration"), duration(d.duration_ms)], [t("cc_window"), t("cc_hours", { n: d.window_hours })]]} />
        {d.error && <p className="in-bad" role="alert">{t("cc_error")}: {d.error}</p>}
        {active && <><p className="muted" role="status">{t("cc_task_live")}</p>{summary.data?.can.execute && <Act path={`/command-center/tasks/${encodeURIComponent(d.id)}/cancel`} ask={t("cc_cancel_ask")} kind="danger" done={reload}>{t("cc_cancel_task")}</Act>}</>}
      </Box>
      <Box title={t("cc_task_events")}>{d.events?.length ? <ol className="cc-journal">{d.events.map((e, n) => <li key={n}><At value={e.at} /> <span className="chip">{e.kind}</span> {e.text}</li>)}</ol> : <p className="muted">{t("cc_no_events")}</p>}</Box>
      <Box wide title={t("cc_result")}>{d.output ? <OutputView output={d.output} /> : <p className="muted">{active ? t("cc_result_pending") : t("cc_no_result")}</p>}</Box>
    </div>}
  </Page>;
}
