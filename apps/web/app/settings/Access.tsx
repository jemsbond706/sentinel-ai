"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { boardCopy, errorText, fill } from "../boards/copy";
import { when } from "../boards/format";
import type { Library } from "../boards/types";
import { words } from "../boards/types";
import { say, workspaceIds, workspaces } from "../workspaces";
import type { Locale } from "../messages";
import { nz, NzError } from "../nz";
import { roleName } from "../shell/main-nav";
import { copy } from "../ui-copy";
import { modes, type Mode } from "../preferences";
import { settingsCopy } from "./copy";

type Matrix = Record<string, string[]>;
type User = {
  id: string; username: string; first_name: string; last_name: string; middle_name: string; email: string; phone: string; employee_id: string; position: string; mode: Mode; auth_source: "local" | "ldap"; disabled: boolean; must_change_password: boolean;
  expires_at: string | null; session_minutes: number | null; platform_operator: boolean; role_key: string; custom_role_id: string | null; custom_role: string | null; scope: "organization" | "units"; units: string[]; modules: string[] | null; workspaces: string[] | null;
  allow_export: boolean; allow_ai: boolean; home_dashboard: string | null; sessions: number | null;
};
type Users = { users: User[]; me: string; can_manage: boolean };
type Role = { id: string; name: string; permissions: Matrix; mode: Mode; dashboard: string; people: number };
type Roles = { modules: string[]; actions: string[]; standard: { key: string; mode: Mode; dashboard: string; permissions: Matrix }[]; custom: Role[]; mine: Matrix; can_manage: boolean };
type Unit = { id: string; parent_id: string | null; kind: string; name: string; assets: number; people: number };
type Units = { units: Unit[]; assets: { id: string; name: string; address: string; unit_id: string | null }[] };
type Approvals = { approvals: { id: string; kind: string; summary: string; requested_at: string; state: string; requested_by: string; decided_by: string | null; decided_at: string | null; mine: boolean }[]; policy: string[]; kinds: string[]; can_decide: boolean; can_configure: boolean };
type Event = { id: number; at: string; actor: string; action: string; target: string; details: Record<string, unknown> };
const TABS = ["people", "roles", "structure", "approvals", "audit"] as const;
type Tab = (typeof TABS)[number];
type Secret = { name: string; password?: string | null; code?: string | null };

export function Access({ locale, rights }: { locale: Locale; rights: Matrix }) {
  const t = settingsCopy[locale].access;
  const can = (module: string, action = "view") => rights[module]?.includes(action) ?? false;
  const tabs = TABS.filter((x) => (x === "approvals" ? can("approvals") : x === "audit" ? can("audit") : can("iam")));
  const [tab, setTab] = useState<Tab>(tabs[0] ?? "people");
  const [users, setUsers] = useState<Users | null>(null);
  const [roles, setRoles] = useState<Roles | null>(null);
  const [units, setUnits] = useState<Units | null>(null);
  const [approvals, setApprovals] = useState<Approvals | null>(null);
  const [events, setEvents] = useState<Event[] | null>(null);
  const [note, setNote] = useState<{ text: string; bad?: boolean } | null>(null);
  const [secret, setSecret] = useState<Secret | null>(null);
  const problem = useCallback((code: string) => t.problems[code] ?? errorText(locale, code), [t, locale]);
  const load = useCallback(async (which: Tab) => {
    try {
      if (which === "people" || which === "roles" || which === "structure") {
        const [u, r, s] = await Promise.all([nz<Users>("/iam/users"), nz<Roles>("/iam/roles"), nz<Units>("/iam/units")]);
        setUsers(u); setRoles(r); setUnits(s);
      } else if (which === "approvals") setApprovals(await nz<Approvals>("/approvals"));
      else setEvents((await nz<{ events: Event[] }>("/iam/audit")).events);
    } catch (e) { setNote({ text: problem(e instanceof NzError ? e.code : "error"), bad: true }); }
  }, [problem]);
  // eslint-disable-next-line react-hooks/set-state-in-effect -- starts requests; results arrive later
  useEffect(() => { void load(tab); }, [load, tab]);
  const act = async (work: () => Promise<string | void>) => { setNote(null); try { const text = await work(); if (text) setNote({ text }); await load(tab); return true; } catch (e) { setNote({ text: problem(e instanceof NzError ? e.code : "error"), bad: true }); return false; } };

  return <div className="nz-admin">
    <div className="nz-bar"><h1 className="nz-title">{t.title}</h1></div>
    <nav className="nz-tabs" aria-label={t.title}>{tabs.map((x) => <button key={x} type="button" aria-current={tab === x ? "page" : undefined} onClick={() => { setNote(null); setTab(x); }}>{t.tabs[x]}</button>)}</nav>
    {note && <p className={note.bad ? "error" : "panel"} role={note.bad ? "alert" : "status"}>{note.text}</p>}
    {secret && <div className="nz-secret" role="status">{secret.password && <><p>{fill(t.oneTime, { name: secret.name })}</p><p><code data-testid="one-time-password">{secret.password}</code></p></>}{secret.code && <><p>{fill(t.mfaOnce, { name: secret.name })}</p><p><code data-testid="enrollment-code">{secret.code}</code></p></>}<button type="button" className="btn small" onClick={() => setSecret(null)}>{t.close}</button></div>}
    {tab === "people" && users && roles && units && <People locale={locale} users={users} roles={roles} units={units.units} act={act} onSecret={setSecret} />}
    {tab === "roles" && roles && <RoleEditor locale={locale} roles={roles} act={act} />}
    {tab === "structure" && units && <Structure locale={locale} data={units} manage={users?.can_manage ?? false} act={act} />}
    {tab === "approvals" && approvals && <section className="panel">
      {approvals.can_configure && <fieldset className="nz-fieldset"><legend>{t.needApproval}</legend>{approvals.kinds.map((k) => <label key={k} className="nz-check"><input type="checkbox" checked={approvals.policy.includes(k)} onChange={(e) => void act(async () => { await nz("/approvals/policy", { method: "PUT", body: { kinds: e.target.checked ? [...approvals.policy, k] : approvals.policy.filter((x) => x !== k) } }); })} />{t.operations[k]}</label>)}</fieldset>}
      {!approvals.approvals.length ? <p className="muted">{t.noApprovals}</p> : <table className="nz-table"><tbody>{approvals.approvals.map((a) => <tr key={a.id}><td>{when(a.requested_at)}</td><td>{t.operations[a.kind]}</td><td>{a.summary}</td><td>{a.requested_by}</td><td>{t.states[a.state]}{a.decided_by ? ` · ${a.decided_by}` : ""}</td>
        <td>{a.state === "pending" && (a.mine ? <span className="muted">{t.own}</span> : approvals.can_decide && <span className="nz-bar" style={{ margin: 0 }}><button type="button" className="btn small primary" onClick={() => void act(async () => { await nz(`/approvals/${a.id}/decision`, { body: { approve: true } }); })}>{t.approve}</button><button type="button" className="btn small" onClick={() => void act(async () => { await nz(`/approvals/${a.id}/decision`, { body: { approve: false } }); })}>{t.reject}</button></span>)}</td></tr>)}</tbody></table>}
    </section>}
    {tab === "audit" && events && <section className="panel nz-table-wrap"><table className="nz-table"><tbody>{events.map((e) => <tr key={e.id}><td>{when(e.at, true)}</td><td>{e.actor}</td><td><code>{e.action}</code></td><td>{e.target}</td><td title={JSON.stringify(e.details)}><code>{JSON.stringify(e.details)}</code></td></tr>)}</tbody></table></section>}
  </div>;
}

type Act = (work: () => Promise<string | void>) => Promise<boolean>;

function People({ locale, users, roles, units, act, onSecret }: { locale: Locale; users: Users; roles: Roles; units: Unit[]; act: Act; onSecret: (s: Secret) => void }) {
  const t = settingsCopy[locale].access, m = copy[locale].modes;
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<User | "new" | null>(null);
  const [now] = useState(() => Date.now());
  const shown = users.users.filter((u) => `${u.username} ${u.first_name} ${u.last_name} ${u.position} ${u.email} ${roleName(locale, u.role_key)}`.toLowerCase().includes(q.toLowerCase()));
  const role = (u: User) => u.custom_role ?? roleName(locale, u.role_key);
  return <>
    <div className="nz-bar"><label className="nz-find"><span className="sr-only">{t.search}</span><input type="search" placeholder={t.search} value={q} onChange={(e) => setQ(e.target.value)} /></label><span className="nz-gap" />{users.can_manage && <button type="button" className="btn small primary" onClick={() => setOpen("new")}>+ {t.add}</button>}</div>
    {open && <PersonForm key={open === "new" ? "new" : open.id} locale={locale} user={open === "new" ? null : open} self={open !== "new" && open.id === users.me} roles={roles} units={units} onClose={() => setOpen(null)} onSave={(body) => act(async () => {
      if (open === "new") {
        const made = await nz<{ username: string; one_time_password: string | null; enrollment_code: string | null; approval: string | null }>("/iam/users", { body });
        if (made.one_time_password || made.enrollment_code) onSecret({ name: made.username, password: made.one_time_password, code: made.enrollment_code }); setOpen(null);
        return made.approval ? t.asked : undefined;
      }
      const got = await nz<{ approval: string | null }>(`/iam/users/${open.id}`, { method: "PUT", body }); setOpen(null);
      return got.approval ? t.asked : undefined;
    })} />}
    <div className="panel nz-table-wrap"><table className="nz-table"><thead><tr>{[t.username, t.person, t.position, t.role, t.mode, t.scope, t.sessions, "Status", ""].map((h, i) => <th key={i} scope="col">{h}</th>)}</tr></thead><tbody>{shown.map((u) => {
      const expired = u.expires_at !== null && Date.parse(u.expires_at) <= now;
      return <tr key={u.id}><td><b>{u.username}</b>{u.id === users.me && <small className="muted"> ({t.me})</small>}</td><td>{[u.last_name, u.first_name, u.middle_name].filter(Boolean).join(" ") || "—"}</td><td>{u.position || "—"}</td><td>{role(u)}</td><td>{m[u.mode].name}</td>
        <td>{u.scope === "organization" ? t.scopeAll : u.units.map((id) => units.find((x) => x.id === id)?.name).filter(Boolean).join(", ") || "—"}</td><td>{u.sessions ?? t.unknown}</td>
        <td><span className={`nz-status v-${u.disabled || expired ? "offline" : u.must_change_password ? "medium" : "online"}`}><i aria-hidden="true" />{u.disabled ? t.off : expired ? t.expired : u.must_change_password ? t.mustChange : t.active}</span></td>
        <td>{users.can_manage && (!u.platform_operator || u.id === users.me) && <span className="nz-bar" style={{ margin: 0, flexWrap: "nowrap" }}><button type="button" className="btn small" onClick={() => setOpen(u)}>{t.edit}</button>{u.id !== users.me && <><button type="button" className="btn small" disabled={u.auth_source === "ldap"} onClick={() => void act(async () => { const got = await nz<{ username: string; one_time_password: string }>(`/iam/users/${u.id}/reset-password`, { method: "POST" }); onSecret({ name: got.username, password: got.one_time_password }); })}>{t.reset}</button>
          <button type="button" className="btn small" onClick={() => void act(async () => { const got = await nz<{ username: string; enrollment_code: string }>(`/iam/users/${u.id}/enrollment-code`, { method: "POST" }); onSecret({ name: got.username, code: got.enrollment_code }); })}>{t.mfaCode}</button>
          <button type="button" className="btn small" disabled={u.sessions === 0} onClick={() => void act(async () => { await nz(`/iam/users/${u.id}/end-sessions`, { method: "POST" }); })}>{t.end}</button></>}</span>}</td></tr>;
    })}</tbody></table></div></>;
}

const within = (mine: Matrix, theirs: Matrix) => Object.entries(theirs).every(([k, actions]) => actions.every((a) => mine[k]?.includes(a)));

function PersonForm({ locale, user, self, roles, units, onSave, onClose }: { locale: Locale; user: User | null; self: boolean; roles: Roles; units: Unit[]; onSave: (body: object) => Promise<boolean>; onClose: () => void }) {
  const t = settingsCopy[locale].access, m = copy[locale].modes;
  const [role, setRole] = useState(user?.custom_role_id ? `custom:${user.custom_role_id}` : user?.role_key ?? "viewer");
  const [scope, setScope] = useState(user?.scope ?? "organization");
  const [boards, setBoards] = useState<Library["dashboards"]>([]);
  const [busy, setBusy] = useState(false);
  useEffect(() => { void nz<Library>("/dashboards?limit=200").then((r) => setBoards(r.dashboards.filter((d) => d.template || d.visibility === "org")), () => undefined); }, []);
  const chosen = role.startsWith("custom:") ? roles.custom.find((r) => r.id === role.slice(7)) : roles.standard.find((r) => r.key === role);
  const local = user?.expires_at ? new Date(new Date(user.expires_at).getTime() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) : "";
  const submit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const f = new FormData(event.currentTarget), s = (k: string) => String(f.get(k) ?? "").trim();
    const same = self && user; // own access is sent back unchanged; the API refuses anything else
    const limited = f.getAll("modules").map(String), spaces = f.getAll("workspaces").map(String);
    setBusy(true);
    await onSave({
      ...(user ? {} : { username: s("username") }), first_name: s("first"), last_name: s("last"), middle_name: s("middle"), email: s("email"), phone: s("phone"), employee_id: s("employee"), position: s("position"), auth_source: same ? user.auth_source : s("source") || "local",
      ...(role.startsWith("custom:") ? { role_key: null, custom_role_id: role.slice(7) } : { role_key: role }), mode: s("mode") || null, home_dashboard: s("home") || null,
      scope, units: scope === "units" ? f.getAll("units") : [], modules: same ? user.modules : limited.length ? limited : null, workspaces: same ? user.workspaces : spaces.length === workspaceIds.length ? null : spaces, allow_export: same ? user.allow_export : f.get("export") === "on", allow_ai: same ? user.allow_ai : f.get("ai") === "on",
      expires_at: same ? user.expires_at : s("expires") ? new Date(s("expires")).toISOString() : null, session_minutes: s("minutes") ? Number(s("minutes")) : null, disabled: same ? user.disabled : f.get("disabled") === "on",
    });
    setBusy(false);
  };
  return <form className="panel" onSubmit={(e) => void submit(e)} aria-label={user ? t.edit : t.add}>
    <fieldset className="nz-fieldset"><legend>{t.person}</legend>
      <label>{t.username}{user ? <input value={user.username} disabled /> : <input name="username" required minLength={3} maxLength={64} pattern="[A-Za-z0-9._\-]+" autoComplete="off" autoCapitalize="none" />}</label>
      {([["last", t.last, user?.last_name], ["first", t.first, user?.first_name], ["middle", t.middle, user?.middle_name], ["position", t.position, user?.position], ["employee", t.employee, user?.employee_id], ["phone", t.phone, user?.phone]] as const).map(([k, l, v]) => <label key={k}>{l}<input name={k} maxLength={k === "position" ? 120 : k === "employee" || k === "phone" ? 40 : 80} defaultValue={v} /></label>)}
      <label>{t.email}<input name="email" type="email" maxLength={200} defaultValue={user?.email} /></label></fieldset>
    <fieldset className="nz-fieldset"><legend>{t.accessSet}</legend>
      <label>{t.role}<select value={role} disabled={self} onChange={(e) => setRole(e.target.value)}><optgroup label={t.standard}>{roles.standard.map((r) => <option key={r.key} value={r.key} disabled={!within(roles.mine, r.permissions)}>{roleName(locale, r.key)}</option>)}</optgroup>
        {roles.custom.length > 0 && <optgroup label={t.custom}>{roles.custom.map((r) => <option key={r.id} value={`custom:${r.id}`} disabled={!within(roles.mine, r.permissions)}>{r.name}</option>)}</optgroup>}</select></label>
      <label>{t.mode}<select name="mode" defaultValue={user?.mode ?? ""}><option value="">{t.modeAuto}{chosen ? ` (${m[chosen.mode].name})` : ""}</option>{modes.map((x) => <option key={x} value={x}>{m[x].name}</option>)}</select></label>
      <label>{t.home}<select key={boards.length} name="home" defaultValue={user?.home_dashboard ?? ""}><option value="">{t.homeAuto}</option>{boards.map((b) => <option key={b.id} value={b.id}>{words(b.name, locale)}</option>)}</select></label>
      <label>{t.scope}<select value={scope} disabled={self} onChange={(e) => setScope(e.target.value as User["scope"])}><option value="organization">{t.scopeAll}</option><option value="units">{t.scopeUnits}</option></select></label>
      {scope === "units" && <div className="wide nz-bar">{units.map((u) => <label key={u.id} className="nz-check"><input type="checkbox" name="units" value={u.id} disabled={self} defaultChecked={user?.units.includes(u.id)} />{u.name} <small className="muted">{t.kinds[u.kind]}</small></label>)}</div>}
      <label className="nz-check"><input type="checkbox" name="export" disabled={self} defaultChecked={user?.allow_export ?? true} />{t.exportOk}</label><label className="nz-check"><input type="checkbox" name="ai" disabled={self} defaultChecked={user?.allow_ai ?? true} />{t.aiOk}</label>
      <fieldset className="wide"><legend>{t.workspaces}</legend><div className="nz-bar">{workspaceIds.map((x) => <label key={x} className="nz-check"><input type="checkbox" name="workspaces" value={x} defaultChecked={!user?.workspaces || user.workspaces.includes(x)} />{say(workspaces[x].name, locale)}</label>)}</div></fieldset>
      <details className="wide"><summary>{t.modules}</summary><p className="muted">{t.modulesHint}</p><div className="nz-bar">{roles.modules.filter((x) => chosen?.permissions[x]).map((x) => <label key={x} className="nz-check"><input type="checkbox" name="modules" value={x} disabled={self} defaultChecked={user?.modules?.includes(x) ?? false} />{t.modulesMap[x]}</label>)}</div></details></fieldset>
    <fieldset className="nz-fieldset"><legend>{t.session}</legend><label>{t.source}<select name="source" disabled={self} defaultValue={user?.auth_source ?? "local"}><option value="local">{t.sources.local}</option><option value="ldap">{t.sources.ldap}</option></select></label><label>{t.expires}<input type="datetime-local" name="expires" disabled={self} defaultValue={local} /></label><label>{t.minutes}<input type="number" name="minutes" min={5} max={1440} placeholder="480" defaultValue={user?.session_minutes ?? ""} /></label>
      <label className="nz-check"><input type="checkbox" name="disabled" disabled={self} defaultChecked={user?.disabled} />{t.disabled}</label></fieldset>
    <div className="nz-bar"><button className="btn small primary" disabled={busy}>{t.save}</button><button type="button" className="btn small" onClick={onClose}>{t.cancel}</button></div>
  </form>;
}

function RoleEditor({ locale, roles, act }: { locale: Locale; roles: Roles; act: Act }) {
  const t = settingsCopy[locale].access;
  const [chosen, setChosen] = useState(roles.standard[0].key);
  const [draft, setDraft] = useState<{ id?: string; name: string; permissions: Matrix; mode: Mode; dashboard: string } | null>(null);
  const role = roles.custom.find((r) => r.id === chosen);
  const standard = roles.standard.find((r) => r.key === chosen);
  const matrix = draft?.permissions ?? role?.permissions ?? standard?.permissions ?? {};
  const toggle = (module: string, action: string) => setDraft((d) => {
    if (!d) return d;
    const now = d.permissions[module] ?? [], next = now.includes(action) ? (action === "view" ? [] : now.filter((a) => a !== action)) : [...now, ...(now.includes("view") || action === "view" ? [] : ["view"]), action];
    const permissions = { ...d.permissions, [module]: next };
    if (!next.length) delete permissions[module];
    return { ...d, permissions };
  });
  return <section className="panel">
    <div className="nz-bar">
      <label className="nz-inline">{t.role}<select value={chosen} disabled={Boolean(draft)} onChange={(e) => setChosen(e.target.value)}><optgroup label={t.standard}>{roles.standard.map((r) => <option key={r.key} value={r.key}>{roleName(locale, r.key)}</option>)}</optgroup>{roles.custom.length > 0 && <optgroup label={t.custom}>{roles.custom.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}</optgroup>}</select></label>
      {role && <span className="muted">{fill(t.people, { n: role.people })}</span>}<span className="nz-gap" />
      {roles.can_manage && !draft && <><button type="button" className="btn small" onClick={() => { const base = role ?? standard!; setDraft({ name: "", mode: base.mode, dashboard: base.dashboard, permissions: Object.fromEntries(Object.entries(base.permissions).map(([k, v]) => [k, v.filter((a) => roles.mine[k]?.includes(a))])) }); }}>{t.copyRole}</button>
        {role && <><button type="button" className="btn small" onClick={() => setDraft({ ...role })}>{t.edit}</button><button type="button" className="btn small" disabled={role.people > 0} onClick={() => void act(async () => { await nz(`/iam/roles/${role.id}`, { method: "DELETE" }); setChosen(roles.standard[0].key); })}>{t.remove}</button></>}</>}
      {draft && <><input className="nz-name" aria-label={t.roleTitle} placeholder={t.roleTitle} value={draft.name} maxLength={80} onChange={(e) => setDraft({ ...draft, name: e.target.value })} /><button type="button" className="btn small primary" disabled={draft.name.trim().length < 2} onClick={() => void act(async () => { await nz(draft.id ? `/iam/roles/${draft.id}` : "/iam/roles", { method: draft.id ? "PUT" : "POST", body: { name: draft.name, permissions: draft.permissions, mode: draft.mode, dashboard: draft.dashboard } }); setDraft(null); })}>{t.save}</button><button type="button" className="btn small" onClick={() => setDraft(null)}>{t.cancel}</button></>}
    </div>
    <div className="nz-matrix" tabIndex={0} role="region" aria-label={t.tabs.roles}><table><thead><tr><th />{roles.actions.map((a) => <th key={a} scope="col">{t.actionsMap[a]}</th>)}</tr></thead><tbody>{roles.modules.map((x) => <tr key={x}><th scope="row">{t.modulesMap[x]}</th>{roles.actions.map((a) => {
      const on = matrix[x]?.includes(a) ?? false, label = `${t.modulesMap[x]}: ${t.actionsMap[a]}`, may = roles.mine[x]?.includes(a);
      return <td key={a} className={on ? "yes" : "no"}>{draft ? <input type="checkbox" aria-label={label} checked={on} disabled={!may} title={may ? undefined : t.mineOnly} onChange={() => toggle(x, a)} /> : <span role="img" aria-label={`${label}: ${boardCopy[locale].values[String(on)]}`}>{on ? "✓" : "·"}</span>}</td>;
    })}</tr>)}</tbody></table></div></section>;
}

function Structure({ locale, data, manage, act }: { locale: Locale; data: Units; manage: boolean; act: Act }) {
  const t = settingsCopy[locale].access;
  const [picked, setPicked] = useState<string[]>([]);
  const children = useMemo(() => { const map = new Map<string | null, Unit[]>(); data.units.forEach((u) => map.set(u.parent_id, [...(map.get(u.parent_id) ?? []), u])); return map; }, [data]);
  const tree = (parent: string | null) => <ul className={parent ? "" : "nz-tree"} role="list">{(children.get(parent) ?? []).map((u) => <li key={u.id}><span className="row"><b>{u.name}</b><small className="muted">{t.kinds[u.kind]} · {u.assets} · {fill(t.people, { n: u.people })}</small>{manage && !children.get(u.id) && <button type="button" className="nz-link" aria-label={`${t.remove}: ${u.name}`} onClick={() => void act(async () => { await nz(`/iam/units/${u.id}`, { method: "DELETE" }); })}>{t.remove}</button>}</span>{children.get(u.id) && tree(u.id)}</li>)}</ul>;
  return <div className="nz-two-col"><section className="panel">{tree(null)}
    {manage && <form className="nz-bar" style={{ marginTop: ".6rem" }} onSubmit={(e) => { e.preventDefault(); const el = e.currentTarget, f = new FormData(el); void act(async () => { await nz("/iam/units", { body: { name: f.get("name"), kind: f.get("kind"), parent_id: f.get("parent") || null } }); el.reset(); }); }}>
      <input name="name" required maxLength={120} aria-label={t.unit} placeholder={t.unit} style={{ width: "14rem" }} /><select name="kind" aria-label={t.kinds.branch} defaultValue="branch" style={{ width: "auto" }}>{Object.entries(t.kinds).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
      <select name="parent" aria-label={t.parent} style={{ width: "auto" }}><option value="">{t.top}</option>{data.units.map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}</select><button className="btn small primary">{t.newUnit}</button></form>}</section>
    <section className="panel"><h2>{t.assets}</h2><div style={{ maxHeight: "24rem", overflow: "auto" }}>{data.assets.map((a) => <label key={a.id} className="nz-check"><input type="checkbox" disabled={!manage} checked={picked.includes(a.id)} onChange={(e) => setPicked(e.target.checked ? [...picked, a.id] : picked.filter((x) => x !== a.id))} />{a.name} <code>{a.address}</code><small className="muted">{data.units.find((u) => u.id === a.unit_id)?.name ?? t.unplaced}</small></label>)}</div>
      {manage && <form className="nz-bar" style={{ marginTop: ".6rem" }} onSubmit={(e) => { e.preventDefault(); const unit = new FormData(e.currentTarget).get("unit"); void act(async () => { await nz("/iam/placement", { method: "PUT", body: { asset_ids: picked, unit_id: unit || null } }); setPicked([]); }); }}><select name="unit" aria-label={t.unit} style={{ width: "auto" }}><option value="">{t.unplaced}</option>{data.units.map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}</select><button className="btn small primary" disabled={!picked.length}>{t.place}</button></form>}</section></div>;
}
