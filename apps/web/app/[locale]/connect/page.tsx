import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { load } from "../../api";
import { AppShell } from "../../app-shell";
import { inventoryCopy } from "../../inventory";
import {
  addNetwork, addProfile, importDiscovery, removeNetwork, removeProfile, startDiscovery,
} from "../../live-actions";
import { live, nav, relative } from "../../live-copy";
import { isLocale } from "../../messages";
import { MonitoringRefresh } from "../../monitoring-refresh";
import { Notice } from "../../notice";
import { SyslogGuide } from "../../syslog-guide";
import { Submit } from "../../submit";

type NetworkRow = { id: string; name: string; cidr: string; assets: number };
type Profile = { id: string; name: string; version: "v2c" | "v3"; port: number; username: string | null;
  auth_protocol: string | null; priv_protocol: string | null };
type Job = { id: string; kind: "discovery" | "probe"; cidr: string | null; status: "queued" | "running" | "done" | "failed";
  created_at: string; finished_at: string | null; scanned: number; found: number; error: string | null;
  tcp_ports: number[]; requested_by: string | null };
type Result = { address: string; latency_ms: number | null; icmp: boolean; open_ports: number[]; snmp: boolean;
  sys_name: string | null; sys_descr: string | null; vendor_label: string | null; kind: keyof (typeof inventoryCopy)["en"]["kinds"];
  asset_id: string | null };

export default async function Connect({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const query = await searchParams;
  const t = live[locale];
  const kinds = inventoryCopy[locale].kinds;
  const access = await load<{ role: "admin" | "viewer" }>("/inventory/access");
  if (access.status === 401 || access.status === null) redirect(`/${locale}/sign-in`);
  const admin = access.data?.role === "admin";
  const selectedJob = typeof query.job === "string" && /^[\da-f-]{36}$/i.test(query.job) ? query.job : null;
  const [networks, profiles, jobs, job, overview] = await Promise.all([
    load<NetworkRow[]>("/networks"),
    load<{ secrets_ready: boolean; profiles: Profile[] }>("/snmp-profiles"),
    admin ? load<Job[]>("/discovery/jobs") : Promise.resolve({ data: null, status: null }),
    admin && selectedJob ? load<Job & { results: Result[] }>(`/discovery/jobs/${selectedJob}`) : Promise.resolve({ data: null, status: null }),
    load<{ services: { syslog: { port: number; online: boolean } | null }; schedule: { enabled: boolean } | null }>("/overview"),
  ]);
  const discoveryJobs = (jobs.data ?? []).filter((item) => item.kind === "discovery");
  const current = job.data;
  const pending = current && (current.status === "queued" || current.status === "running");
  const syslogPort = overview.data?.services.syslog?.port ?? 514;

  return (
    <AppShell locale={locale} area="connect" title={nav[locale].connect}
      intro={t.connectIntro} actions={<MonitoringRefresh label={t.refresh} pending="…" />}>
      {access.status === 403 && <p className="notice" role="status">{t.noMembership}</p>}
      <Notice locale={locale} query={query} />
      {typeof query.imported === "string" && <p className="notice good" role="status">+{query.imported}</p>}

      <ol className="steps">
        <li className="panel step" id="networks">
          <h2>{t.networks}</h2>
          <p className="muted">{t.networksHelp}</p>
          {networks.data?.length ? <ul className="rows" role="list">
            {networks.data.map((network) => (
              <li key={network.id}>
                <strong>{network.name}</strong>
                <code>{network.cidr}</code>
                <span className="muted">{network.assets} {t.assetsIn}</span>
                {admin && <form action={removeNetwork.bind(null, locale, network.id)}>
                  <button className="button ghost small">{t.remove}</button>
                </form>}
              </li>
            ))}
          </ul> : <p className="empty">{t.noNetworks}</p>}
          {admin && <form className="inventory-form" action={addNetwork.bind(null, locale)}>
            <label>{t.networkName}<input name="name" maxLength={120} placeholder={locale === "uz" ? "Bosh ofis LAN" : "Office LAN"} /></label>
            <label>{t.cidr}<input name="cidr" required maxLength={49} placeholder="192.168.1.0/24" spellCheck={false} /></label>
            <Submit label={t.add} pending="…" />
          </form>}
        </li>

        <li className="panel step" id="snmp">
          <h2>{t.snmp}</h2>
          <p className="muted">{t.snmpHelp}</p>
          {profiles.data && !profiles.data.secrets_ready && <p className="notice error">{t.secretsMissing}</p>}
          {profiles.data?.profiles.length ? <ul className="rows" role="list">
            {profiles.data.profiles.map((profile) => (
              <li key={profile.id}>
                <strong>{profile.name}</strong>
                <span className="tag">SNMP{profile.version}</span>
                <span className="muted">{profile.version === "v3" ? `${profile.username} · ${profile.auth_protocol}/${profile.priv_protocol}` : "community ••••"} · {t.port} {profile.port}</span>
                {admin && <form action={removeProfile.bind(null, locale, profile.id)}>
                  <button className="button ghost small">{t.remove}</button>
                </form>}
              </li>
            ))}
          </ul> : <p className="empty">{t.noProfiles}</p>}
          {admin && <div className="split">
            <form className="inventory-form boxed" action={addProfile.bind(null, locale)}>
              <h3>SNMPv3 authPriv</h3>
              <input type="hidden" name="version" value="v3" />
              <label>{t.networkName}<input name="name" required maxLength={120} placeholder="core-v3" /></label>
              <label>{t.username}<input name="username" required maxLength={64} autoComplete="off" spellCheck={false} /></label>
              <label>{t.authProtocol}<select name="auth_protocol" defaultValue="SHA-256">
                <option>SHA</option><option>SHA-256</option><option>SHA-512</option></select></label>
              <label>{t.authKey}<input name="auth_key" type="password" required minLength={8} maxLength={128} autoComplete="new-password" /></label>
              <label>{t.privProtocol}<select name="priv_protocol" defaultValue="AES-128">
                <option>AES-128</option><option>AES-256</option></select></label>
              <label>{t.privKey}<input name="priv_key" type="password" required minLength={8} maxLength={128} autoComplete="new-password" /></label>
              <label>{t.port}<input name="port" type="number" min={1} max={65535} defaultValue={161} /></label>
              <Submit label={t.add} pending="…" />
            </form>
            <form className="inventory-form boxed" action={addProfile.bind(null, locale)}>
              <h3>SNMP v2c</h3>
              <input type="hidden" name="version" value="v2c" />
              <label>{t.networkName}<input name="name" required maxLength={120} placeholder="branch-v2c" /></label>
              <label>{t.community}<input name="community" type="password" required maxLength={128} autoComplete="new-password" /></label>
              <label>{t.port}<input name="port" type="number" min={1} max={65535} defaultValue={161} /></label>
              <Submit label={t.add} pending="…" />
            </form>
          </div>}
        </li>

        <li className="panel step" id="discovery">
          <h2>{t.discovery}</h2>
          <p className="muted">{t.discoveryHelp}</p>
          {admin && <form className="inventory-form" action={startDiscovery.bind(null, locale)}>
            <label>{t.cidr}<input name="cidr" required maxLength={49} spellCheck={false}
              defaultValue={networks.data?.[0]?.cidr && Number(networks.data[0].cidr.split("/")[1]) >= 22 ? networks.data[0].cidr : ""}
              placeholder="192.168.1.0/24" /></label>
            <label>{t.ports}<input name="ports" defaultValue="22, 80, 443, 8291" maxLength={60} /></label>
            <label>{t.profile}<select name="snmp_profile_id" defaultValue={profiles.data?.profiles[0]?.id ?? ""}>
              <option value="">{t.none}</option>
              {profiles.data?.profiles.map((profile) => <option key={profile.id} value={profile.id}>{profile.name}</option>)}
            </select></label>
            <Submit label={t.scan} pending="…" />
          </form>}
          {current && <section className="job-result" aria-live="polite">
            <h3>{t.results}: <code>{current.cidr}</code> · <span className={`tag ${current.status}`}>{t.jobStatus[current.status]}</span></h3>
            {pending && <p className="muted">{t.jobStatus.running}… {t.refresh} ↻</p>}
            {current.error && <p className="notice error">{current.error}</p>}
            {current.status === "done" && (current.results.length ? <form action={importDiscovery.bind(null, locale, current.id)}>
              <div className="table-wrap"><table className="table">
                <thead><tr><th scope="col"><span className="sr-only">✓</span></th><th scope="col">IP</th><th scope="col">{t.sysName}</th>
                  <th scope="col">{t.vendor}</th><th scope="col">{inventoryCopy[locale].kind}</th><th scope="col">{t.tcpPorts}</th><th scope="col">{t.latency}</th></tr></thead>
                <tbody>
                  {current.results.map((result) => (
                    <tr key={result.address}>
                      <td>{result.asset_id ? <span title={t.alreadyAdded}>✓</span>
                        : <input type="checkbox" name="address" value={result.address} defaultChecked aria-label={result.address} />}</td>
                      <td><code>{result.address}</code></td>
                      <td>{result.asset_id ? <Link href={`/${locale}/assets?asset=${result.asset_id}`}>{result.sys_name ?? result.address}</Link> : result.sys_name ?? "—"}</td>
                      <td>{result.vendor_label ?? "—"}{result.snmp && <span className="tag">SNMP</span>}</td>
                      <td>{kinds[result.kind]}</td>
                      <td>{result.open_ports.join(", ") || "—"}</td>
                      <td>{result.latency_ms === null ? "—" : `${result.latency_ms} ms`}</td>
                    </tr>
                  ))}
                </tbody>
              </table></div>
              <Submit label={t.importSelected} pending="…" />
            </form> : <p className="empty">{t.noResults}</p>)}
          </section>}
          {discoveryJobs.length > 0 && <>
            <h3>{t.jobs}</h3>
            <ul className="rows" role="list">
              {discoveryJobs.map((item) => (
                <li key={item.id}>
                  <Link href={`/${locale}/connect?job=${item.id}#discovery`}><code>{item.cidr}</code></Link>
                  <span className={`tag ${item.status}`}>{t.jobStatus[item.status]}</span>
                  <span className="muted">{item.found} {t.found} · {item.scanned} {t.scanned}</span>
                  <span className="muted">{relative(locale, item.created_at)}{item.requested_by ? ` · ${item.requested_by}` : ""}</span>
                </li>
              ))}
            </ul>
          </>}
        </li>

        <li className="panel step" id="schedule">
          <h2>{t.schedule}</h2>
          <p className="muted">{t.scheduleHelp}</p>
          <p><span className={`tag ${overview.data?.schedule?.enabled ? "done" : "queued"}`}>
            {overview.data?.schedule?.enabled ? t.done : "—"}</span>{" "}
            <Link href={`/${locale}/monitoring`}>{t.toMonitoring} →</Link></p>
        </li>

        <li className="panel step" id="syslog">
          <h2>{t.syslogTitle}</h2>
          <p className="muted">{t.syslogHelp}</p>
          <p className="target">{t.syslogTarget}: <code>{t.yourIp}</code> · {t.syslogPort} <code>{syslogPort}</code> (UDP/TCP)</p>
          <p className="notice">{t.syslogBind}</p>
          <SyslogGuide locale={locale} port={syslogPort} />
        </li>
      </ol>
    </AppShell>
  );
}
