import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import type { Asset } from "../../../api";
import { isLocale } from "../../../messages";
import { CreatePanel, Kpis, formatWhen } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { AutoFilter } from "../../../page-tools";
import { Submit } from "../../../submit";
import { createSource, deleteSource, setSourceChannel, setSourceEnabled } from "../../../syslog-actions";
import { isSyslogCode, syslogCopy, tone, type MessagePage, type Receiver, type SyslogSource } from "../../../syslog-copy";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const one = (value: string | string[] | undefined) => (typeof value === "string" ? value : "");

const channels = ["any", "tcp", "tls"] as const;

export default async function Syslog({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = syslogCopy[locale];
  const search = await searchParams;
  const severity = /^[0-7]$/.test(one(search.severity)) ? one(search.severity) : "";
  const source = UUID.test(one(search.source)) ? one(search.source) : "";
  const q = one(search.q).trim().slice(0, 100);
  const before = /^[1-9]\d{0,17}$/.test(one(search.before)) ? one(search.before) : "";
  const result = isSyslogCode(search.result) ? search.result : null;

  const query = new URLSearchParams();
  if (severity) query.set("severity", severity);
  if (source) query.set("source_id", source);
  if (q) query.set("q", q);
  if (before) query.set("before", before);
  query.set("limit", "100");
  const [sourcesResponse, messagesResponse, assetsResponse] = await Promise.all([
    inventoryRequest("/syslog/sources"),
    inventoryRequest(`/syslog/messages?${query}`),
    inventoryRequest("/assets?limit=100"),
  ]);
  const sourcesBody: { sources: SyslogSource[]; receiver: Receiver; role: "admin" | "viewer" } | null =
    sourcesResponse?.ok ? await sourcesResponse.json() : null;
  const page: MessagePage | null = messagesResponse?.ok ? await messagesResponse.json() : null;
  const assets: Asset[] = assetsResponse?.ok ? await assetsResponse.json() : [];
  const admin = sourcesBody?.role === "admin";
  // Without any source nothing can arrive, so an empty organization starts on the Sources tab.
  const tab = search.tab === "sources" || search.tab === "messages" ? search.tab
    : sourcesBody && !sourcesBody.sources.length ? "sources" : "messages";
  const failed = result !== null && !["saved", "deleted", "enabled", "disabled"].includes(result);
  const receiver = sourcesBody?.receiver;
  const when = formatWhen(locale);
  const filtered = Boolean(severity || source || q || before);
  const counts = page?.last_24h ?? [];
  const sum = (from: number, to: number) => counts.slice(from, to + 1).reduce((a, b) => a + b, 0);
  const keep = (extra: Record<string, string>) => {
    const next = new URLSearchParams({ tab: "messages" });
    if (severity) next.set("severity", severity);
    if (source) next.set("source", source);
    if (q) next.set("q", q);
    for (const [key, value] of Object.entries(extra)) if (value) next.set(key, value);
    const text = next.toString();
    return `/${locale}/syslog${text ? `?${text}` : ""}`;
  };

  return (
    <>
      <div className="inventory secops syslog">
        <header className="page-head">
          <div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div>
          <div className="page-actions">{admin ? <Link className="btn primary" href={`/${locale}/syslog?tab=sources&new=1#new`}>+ {t.add}</Link> : sourcesBody && <p className="readonly-note">{t.viewer}</p>}</div>
        </header>
        {result && <p className={["error", "invalid_network", "network_too_large", "network_not_allowed", "network_overlaps",
          "duplicate_name", "too_many_sources", "asset_not_found"].includes(result) ? "error" : "panel"}
          role={result === "saved" || result === "deleted" || result === "enabled" || result === "disabled" ? "status" : "alert"}>{t.results[result]}</p>}
        {(!sourcesBody || !page) && <p className="error" role="alert">{t.results.error}</p>}

        {receiver && <section className={`panel receiver ${receiver.online ? "is-online" : "is-offline"}`} aria-labelledby="receiver-title">
          <h2 id="receiver-title"><span className="pulse" aria-hidden="true" />{t.receiver}: {receiver.online ? t.online : t.offline}</h2>
          {!receiver.online && <p className="muted">{t.offlineHint}</p>}
          {receiver.port !== undefined && <dl className="kv-grid">
            <div><dt>{t.port}</dt><dd><code>{receiver.port}</code></dd></div>
            <div><dt>{t.retention}</dt><dd>{receiver.retention_days} {t.days}</dd></div>
            <div><dt>{t.rate}</dt><dd>{receiver.rate_per_source} {t.perSecond} · {t.burst} {receiver.burst_per_source}</dd></div>
            <div><dt>{t.heartbeat}</dt><dd>{receiver.heartbeat_at ? when(receiver.heartbeat_at) : t.neverSeen}</dd></div>
          </dl>}
          <details className="howto"><summary>{t.howTo}</summary><p className="muted">{t.howToText}</p></details>
        </section>}

        <nav className="tabs" aria-label={t.title}>
          <Link href={`/${locale}/syslog?tab=messages`} aria-current={tab === "messages" ? "page" : undefined}>{t.messages}</Link>
          <Link href={`/${locale}/syslog?tab=sources`} aria-current={tab === "sources" ? "page" : undefined}>
            {t.sources} <span className="count">{sourcesBody?.sources.length ?? 0}</span></Link>
        </nav>

        {tab === "messages" && page && <Kpis items={[
          { label: t.kpi.errors, value: sum(0, 3), tone: sum(0, 3) ? "critical" : "ok" },
          { label: t.kpi.warnings, value: sum(4, 4), tone: sum(4, 4) ? "medium" : "muted" },
          { label: t.kpi.info, value: sum(5, 6), tone: "low" },
          { label: t.kpi.debug, value: sum(7, 7), tone: "muted" },
          { label: t.kpi.sources, value: sourcesBody ? sourcesBody.sources.filter((s) => s.enabled).length : "—", tone: "ok" },
        ]} />}
        {tab === "messages" && page?.last_24h_capped && <p className="muted"><small>{t.kpi.capped}</small></p>}

        {tab === "messages" && <section className="panel inventory-panel" aria-labelledby="messages-title">
          <h2 id="messages-title">{t.messages}</h2>
          <AutoFilter>
            <input type="hidden" name="tab" value="messages" />
            <label>{t.severityCeiling}<select name="severity" defaultValue={severity}>
              <option value="">{t.all}</option>
              {t.severity.map((label, index) => <option key={label} value={index}>{index < 7 ? `≤ ${label}` : label}</option>)}
            </select></label>
            <label>{t.source}<select name="source" defaultValue={source}>
              <option value="">{t.all}</option>
              {sourcesBody?.sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select></label>
            <label>{t.search}<input type="search" name="q" defaultValue={q} maxLength={100} placeholder={t.searchHint} /></label>
            <button className="btn">{t.filter}</button>
            <Link className="btn small" href={keep({})}>{t.refresh}</Link>
          </AutoFilter>
          <p className="muted"><small>{t.plainText}</small></p>
          {page && !page.messages.length && <p className="muted">{filtered ? t.emptyFiltered : t.empty}</p>}
          {!!page?.messages.length && <ol className="syslog-list" aria-label={t.messages} tabIndex={0}>
            {page.messages.map((m) => (
              <li key={m.id} className={`syslog-row sev-${tone(m.severity)}`}>
                <details>
                  <summary>
                    <time dateTime={m.received_at}>{when(m.received_at)}</time>
                    <span className={`chip sev sev-${tone(m.severity)}`}>{t.severity[m.severity]}</span>
                    <span className="syslog-host">{m.hostname ?? m.sender}{m.app ? ` · ${m.app}` : ""}</span>
                    <span className="syslog-msg">{m.message}</span>
                  </summary>
                  <dl className="kv-grid">
                    <div><dt>{t.source}</dt><dd>{m.source_name ?? "—"}{m.asset_name ? ` · ${m.asset_name}` : ""}</dd></div>
                    <div><dt>{t.sender}</dt><dd><code>{m.sender}</code> · {m.transport.toUpperCase()}</dd></div>
                    <div><dt>{t.facility}</dt><dd>{page.facilities[m.facility] ?? m.facility} ({m.facility})</dd></div>
                    <div><dt>{t.format}</dt><dd>{m.format}</dd></div>
                    {m.event_time && <div><dt>{t.eventTime}</dt><dd>{when(m.event_time)}</dd></div>}
                    {m.procid && <div><dt>{t.procid}</dt><dd><code>{m.procid}</code></dd></div>}
                    {m.msgid && <div><dt>{t.msgid}</dt><dd><code>{m.msgid}</code></dd></div>}
                    <div className="wide"><dt>{t.message}</dt><dd className="pre">{m.message}</dd></div>
                  </dl>
                </details>
              </li>
            ))}
          </ol>}
          {(before || page?.next_before) && <p className="pager">
            {before && <Link href={keep({})}>{t.newest}</Link>}
            {page?.next_before && <Link href={keep({ before: String(page.next_before) })}>{t.older}</Link>}
          </p>}
        </section>}

        {tab === "sources" && admin && <CreatePanel title={t.add}
          open={search.new === "1" || failed || (sourcesBody !== null && !sourcesBody.sources.length)}>
          <form className="inventory-form scope-form" action={createSource.bind(null, locale)}>
            <label>{t.name}<input name="name" required minLength={2} maxLength={80} /></label>
            <label>{t.network}<input name="network" required maxLength={50} placeholder="192.0.2.0/24" />
              <small className="muted">{t.networkHint}</small></label>
            <label>{t.asset}<select name="asset_id" defaultValue="">
              <option value="">{t.noAsset}</option>
              {assets.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.address})</option>)}
            </select></label>
            <label>{t.channel}<select name="transport" defaultValue="any">{channels.map((c) => <option key={c} value={c}>{t.channels[c]}</option>)}</select>
              <small className="muted">{t.channelHint}</small></label>
            <Submit label={t.add} pending={t.saving} />
          </form>
        </CreatePanel>}

        {tab === "sources" && <section className="panel inventory-panel" aria-labelledby="sources-title">
          <h2 id="sources-title">{t.sources}</h2>
          <p className="muted">{t.sourcesIntro}</p>
          {sourcesBody?.sources.some((s) => s.trimmed_at) && <p className="error" role="status">{t.trimmed}</p>}
          {sourcesBody && !sourcesBody.sources.length && <p className="muted">{t.noSources}</p>}
          {!!sourcesBody?.sources.length && <div className="table-wrap"><table className="sec-table stack-mobile">
            <thead><tr>
              <th scope="col">{t.name}</th><th scope="col">{t.network}</th><th scope="col">{t.asset}</th><th scope="col">{t.channel}</th>
              <th scope="col">{t.received}</th><th scope="col">{t.dropped}</th><th scope="col">{t.lastSeen}</th>
              <th scope="col">{t.enabled}</th>{admin && <th scope="col"><span className="sr-only">{t.remove}</span></th>}
            </tr></thead>
            <tbody>{sourcesBody.sources.map((s) => (
              <tr key={s.id} className={s.enabled ? "" : "is-disabled"}>
                <td data-label={t.name}>{s.name}</td>
                <td data-label={t.network}><code>{s.network}</code></td>
                <td data-label={t.asset}>{s.asset_name ?? "—"}</td>
                <td data-label={t.channel}>{admin ? <form action={setSourceChannel.bind(null, locale, s.id)} className="nz-bar">
                  <select name="transport" defaultValue={s.transport} aria-label={`${t.channel}: ${s.name}`}>{channels.map((c) => <option key={c} value={c}>{t.channels[c]}</option>)}</select>
                  <button className="btn small">OK</button></form> : t.channels[s.transport]}{s.refused > 0 && <small className="warn"> {t.refused}: {s.refused.toLocaleString(locale)}</small>}</td>
                <td data-label={t.received}>{s.received.toLocaleString(locale)}</td>
                <td data-label={t.dropped} className={s.dropped ? "warn" : ""}>{s.dropped.toLocaleString(locale)}</td>
                <td data-label={t.lastSeen}>{s.last_seen ? <><time dateTime={s.last_seen}>{when(s.last_seen)}</time>{s.last_sender && <small className="muted"> · {s.last_sender}</small>}</> : t.neverSeen}</td>
                <td data-label={t.enabled}>{admin ? <form action={setSourceEnabled.bind(null, locale, s.id, !s.enabled)}>
                  <button className="btn small" aria-pressed={s.enabled}>{s.enabled ? t.disable : t.enable}</button>
                </form> : (s.enabled ? t.enabled : t.disabledLabel)}</td>
                {admin && <td><details className="confirm">
                  <summary className="btn small danger">{t.remove}</summary>
                  <form action={deleteSource.bind(null, locale, s.id)}>
                    <small className="muted">{t.removeHint}</small>
                    <button className="btn small danger">{t.removeConfirm}</button>
                  </form>
                </details></td>}
              </tr>
            ))}</tbody>
          </table></div>}
        </section>}
      </div>
    </>
  );
}
