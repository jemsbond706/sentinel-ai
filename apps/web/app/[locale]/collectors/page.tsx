import { headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { createCollector, reissueToken, revokeCollector, saveTargets } from "../../collectors-actions";
import { collectorsCopy, isCollectorCode, type CollectorState } from "../../collectors-copy";
import { CreateCollectorForm, ReissueButton } from "../../collectors-forms";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { InfoNote } from "../../info-note";

type Target = {
  asset_id: string; name: string; address: string; reachable: boolean | null; latency_ms: number | null; observed_at: string | null;
  snmp_ok: boolean | null; snmp_version: "v2c" | "v3" | null; snmp_error: "timeout" | "auth" | "error" | "unavailable" | null;
  sys_name: string | null; vendor_label: string | null; uptime_seconds: number | null;
};
type Collector = {
  id: string; name: string; state: CollectorState; interval_seconds: number; created_at: string; created_by: string | null;
  enrolled_at: string | null; last_seen_at: string | null; agent_version: string | null; agent_host: string | null;
  online: boolean; enrollment_open: boolean; targets: Target[];
};
type Asset = { id: string; name: string; address: string; collector_id: string | null; in_scope: boolean; scope_reason: string };
type Data = { role: "admin" | "viewer"; collectors: Collector[]; assets: Asset[] };
type Event = { id: number; collector_id: string; name: string | null; action: keyof (typeof collectorsCopy)["en"]["actions"]; detail: string; occurred_at: string; actor: string | null };

const HOST = /^[a-zA-Z0-9.\-]+(:\d{1,5})?$/;

export default async function Collectors({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = collectorsCopy[locale];
  const result = (await searchParams).result;
  const response = await inventoryRequest("/collectors");
  const data: Data | null = response?.ok ? await response.json() : null;
  const admin = data?.role === "admin";
  const eventsResponse = admin ? await inventoryRequest("/collectors/events") : null;
  const events: Event[] = eventsResponse?.ok ? await eventsResponse.json() : [];
  const host = (await headers()).get("host") ?? "";
  const origin = `${process.env.SESSION_COOKIE_SECURE === "true" ? "https" : "http"}://${HOST.test(host) ? host : "nazar.example"}`;
  const when = formatWhen(locale);

  return (
    <AppShell locale={locale}>
      <div className="inventory collectors-page">
        <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
        <InfoNote locale={locale}>{t.rule}</InfoNote>
        {isCollectorCode(result) && <p className={result === "saved" ? "banner" : "error"} role="status">{t.results[result]}</p>}
        {!data ? <p className="error" role="alert">{t.error}</p> : <>
          {admin ? (
            <section className="panel inventory-panel" aria-labelledby="col-new">
              <h2 id="col-new">{t.create}</h2>
              <CreateCollectorForm locale={locale} origin={origin} action={createCollector.bind(null, locale)} />
            </section>
          ) : <p className="muted small">{t.viewerNote}</p>}

          <section className="panel inventory-panel" aria-labelledby="col-list">
            <h2 id="col-list">{t.list} <span className="count">{data.collectors.length}</span></h2>
            {!data.collectors.length ? <p className="muted">{t.none}</p> : (
              <ul className="finding-list" role="list">
                {data.collectors.map((c) => (
                  <li key={c.id} className="panel finding">
                    <p>
                      <strong>{c.name}</strong>{" "}
                      <span className={`chip kind-chip ${c.state === "active" && c.online ? "kind-live" : "kind-planned"}`}>
                        {c.state === "active" ? `${c.online ? "●" : "○"} ${c.online ? t.online : t.offline}` : t.states[c.state]}
                      </span>
                      {c.state === "pending" && !c.enrollment_open && <span className="chip sev sev-medium"> {t.expired}</span>}
                      <span className="muted small"> · {t.every.replace("{n}", String(c.interval_seconds))}</span>
                    </p>
                    <dl className="finding-body">
                      {c.last_seen_at && <><dt>{t.seen}</dt><dd>{when(c.last_seen_at)}</dd></>}
                      {c.agent_host && <><dt>{t.host}</dt><dd><code>{c.agent_host}</code>{c.agent_version ? ` · ${t.version} ${c.agent_version}` : ""}</dd></>}
                      <dt>{t.targets}</dt>
                      <dd>{!c.targets.length ? t.noTargets : (
                        <ul className="collector-targets" role="list">{c.targets.map((x) => (
                          <li key={x.asset_id}>
                            <span className={`chip sev sev-${x.reachable === null ? "info" : x.reachable ? "low" : "critical"}`}>
                              {x.reachable === null ? t.noData : x.reachable ? t.up : t.down}
                            </span>{" "}
                            {x.name} <code className="small">{x.address}</code>
                            {x.reachable && x.latency_ms !== null && <span className="muted small"> · {x.latency_ms} ms</span>}
                            {x.observed_at && <span className="muted small"> · {when(x.observed_at)}</span>}
                            {x.snmp_version && (
                              <span className="small snmp-line">
                                <span className={`chip kind-chip ${x.snmp_ok ? "kind-live" : "kind-planned"}`}>SNMP{x.snmp_version}</span>{" "}
                                {[x.vendor_label, x.sys_name].filter(Boolean).join(" · ")}
                                {x.snmp_ok && x.uptime_seconds !== null && <span className="muted"> · {t.snmp.uptime.replace("{d}", String(Math.floor(x.uptime_seconds / 86400)))}</span>}
                                {!x.snmp_ok && x.snmp_error && <span className="muted"> · {t.snmp.errors[x.snmp_error]}</span>}
                              </span>)}
                          </li>))}
                        </ul>)}
                      </dd>
                    </dl>
                    {admin && c.state !== "revoked" && <>
                      <details>
                        <summary>{t.assign}</summary>
                        {!data.assets.length ? <p className="muted small">{t.noAssets}</p> : (
                          <form action={saveTargets.bind(null, locale, c.id)} className="inventory-form">
                            <p className="muted small">{t.assignHint}</p>
                            <fieldset className="collector-checks">
                              <legend className="sr-only">{t.assign}</legend>
                              {data.assets.map((a) => {
                                const other = a.collector_id !== null && a.collector_id !== c.id;
                                const disabled = other || (!a.in_scope && a.collector_id !== c.id);
                                return (
                                  <label key={a.id} className="collector-check">
                                    <input type="checkbox" name="asset_id" value={a.id} defaultChecked={a.collector_id === c.id} disabled={disabled} />
                                    {" "}{a.name} <code className="small">{a.address}</code>
                                    {other ? <span className="muted small"> · {t.otherCollector}</span>
                                      : !a.in_scope && <span className="muted small"> · {t.outOfScope}</span>}
                                  </label>
                                );
                              })}
                            </fieldset>
                            <button type="submit" className="btn small">{t.saveTargets}</button>
                          </form>
                        )}
                      </details>
                      <div className="collector-actions">
                        {c.state === "pending" && <ReissueButton locale={locale} origin={origin} action={reissueToken.bind(null, locale, c.id, c.name)} />}
                        <form action={revokeCollector.bind(null, locale, c.id)} title={t.revokeConfirm}>
                          <button type="submit" className="btn small danger">{t.revoke}</button>
                        </form>
                        <span className="muted small">{t.revokeConfirm}</span>
                      </div>
                    </>}
                  </li>
                ))}
              </ul>
            )}
          </section>

          {admin && events.length > 0 && (
            <section className="panel inventory-panel" aria-labelledby="col-audit">
              <h2 id="col-audit">{t.audit}</h2>
              <div className="table-wrap"><table className="sec-table stack-mobile">
                <thead><tr>{Object.values(t.cols).map((col) => <th key={col} scope="col">{col}</th>)}</tr></thead>
                <tbody>{events.slice(0, 50).map((e) => (
                  <tr key={e.id}>
                    <td data-label={t.cols.when}>{when(e.occurred_at)}</td>
                    <td data-label={t.cols.collector}>{e.name ?? "—"}</td>
                    <td data-label={t.cols.action}>{t.actions[e.action] ?? e.action}</td>
                    <td data-label={t.cols.detail} className="small">{e.action === "refused" && /^\d+$/.test(e.detail) ? t.refusedDetail.replace("{n}", e.detail) : e.detail || "—"}</td>
                    <td data-label={t.cols.by}>{e.actor ?? "—"}</td>
                  </tr>))}
                </tbody>
              </table></div>
            </section>
          )}
        </>}
      </div>
    </AppShell>
  );
}
