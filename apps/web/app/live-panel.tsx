import Link from "next/link";
import { load } from "./api";
import type { CheckDetail } from "./inventory";
import { probeAsset, saveMonitoring } from "./live-actions";
import { duration, live, relative } from "./live-copy";
import type { Locale } from "./messages";
import { Submit } from "./submit";

type Monitoring = {
  id: string; address: string; simulated: boolean; live: boolean; check_icmp: boolean; tcp_ports: number[];
  snmp_profile_id: string | null; syslog_enabled: boolean; vendor_label: string | null; sys_name: string | null;
  sys_descr: string | null; uptime_seconds: number | null; facts_at: string | null; last_log_at: string | null;
  detail: CheckDetail | null; observed_at: string | null; in_scope: boolean;
};
type Log = { id: number; received_at: string; severity: number | null; message: string };

function Check({ label, ok, error, latency }: { label: string; ok: boolean; error: string | null; latency: number | null }) {
  return (
    <li className={`check-chip ${ok ? "up" : "down"}`}>
      <span className="dot" aria-hidden="true" />{label}
      <span>{ok ? (latency === null ? "OK" : `${latency} ms`) : error ?? "—"}</span>
    </li>
  );
}

export async function LivePanel({ locale, id, canEdit, query }: {
  locale: Locale; id: string; canEdit: boolean; query: Record<string, string | string[] | undefined>;
}) {
  const t = live[locale];
  const [monitoring, profiles, logs] = await Promise.all([
    load<Monitoring>(`/assets/${id}/monitoring`),
    load<{ profiles: { id: string; name: string; version: string }[] }>("/snmp-profiles"),
    load<Log[]>(`/logs?asset_id=${id}&limit=5`),
  ]);
  const view = monitoring.data;
  if (!view) return null;
  const code = typeof query.code === "string" ? t.codes[query.code] : null;
  return (
    <section className="live-panel" id="live" aria-labelledby="live-title">
      <div className="panel-head"><h3 id="live-title">{t.liveChecks}</h3>
        {view.live && <span className="tag done">{locale === "uz" ? "Real" : "Live"}</span>}</div>
      {query.probe === "queued" && query.result === "saved" && <p className="notice good" role="status">{t.probeQueued}</p>}
      {query.result === "error" && <p className="notice error" role="alert">{code ?? t.failed}</p>}
      {view.simulated ? <p className="muted">{t.simulatedNote}</p> : <>
        {!view.in_scope && <p className="notice">{t.outOfScope} <Link href={`/${locale}/connect#networks`}>→</Link></p>}
        {view.detail && <>
          <p className="muted">{t.lastCheck}: {relative(locale, view.observed_at)}</p>
          <ul className="check-chips" role="list">
            {view.detail.icmp && <Check label="ICMP" ok={view.detail.icmp.ok} error={view.detail.icmp.error} latency={view.detail.icmp.latency_ms} />}
            {view.detail.tcp.map((port) => <Check key={port.port} label={`TCP ${port.port}`} ok={port.ok} error={port.error} latency={port.latency_ms} />)}
            {view.detail.snmp && <Check label="SNMP" ok={view.detail.snmp.ok} error={view.detail.snmp.error} latency={view.detail.snmp.latency_ms} />}
          </ul>
        </>}
        {canEdit && <form className="inventory-form live-form" action={saveMonitoring.bind(null, locale, view.id)}>
          <label className="monitoring-toggle"><input type="checkbox" name="live" defaultChecked={view.live} /> {t.liveEnabled}</label>
          <label className="monitoring-toggle"><input type="checkbox" name="check_icmp" defaultChecked={view.check_icmp} /> {t.icmp}</label>
          <label>{t.tcpPorts}<input name="tcp_ports" defaultValue={view.tcp_ports.join(", ")} placeholder="22, 443" maxLength={60} /></label>
          <label>{t.profile}<select name="snmp_profile_id" defaultValue={view.snmp_profile_id ?? ""}>
            <option value="">{t.none}</option>
            {profiles.data?.profiles.map((profile) => <option key={profile.id} value={profile.id}>{profile.name} · {profile.version}</option>)}
          </select></label>
          <label className="monitoring-toggle"><input type="checkbox" name="syslog_enabled" defaultChecked={view.syslog_enabled} /> {t.syslogEnabled}</label>
          <Submit label={t.save} pending="…" />
        </form>}
        {canEdit && view.in_scope && <form action={probeAsset.bind(null, locale, view.id)} className="inline-form">
          <Submit label={t.probe} pending="…" />
        </form>}
        <dl className="facts">
          <div><dt>{t.vendor}</dt><dd>{view.vendor_label ?? "—"}</dd></div>
          <div><dt>{t.sysName}</dt><dd>{view.sys_name ?? "—"}</dd></div>
          <div><dt>{t.uptime}</dt><dd>{duration(locale, view.uptime_seconds)}</dd></div>
          <div><dt>{t.lastLog}</dt><dd>{relative(locale, view.last_log_at)}</dd></div>
          {view.sys_descr && <div className="wide"><dt>{t.sysDescr}</dt><dd>{view.sys_descr}</dd></div>}
        </dl>
        {logs.data && logs.data.length > 0 && <>
          <h3>{t.logsTitle}</h3>
          <ul className="mini-logs" role="list">
            {logs.data.map((log) => (
              <li key={log.id}><span className={`sev sev-${log.severity ?? 6}`}>{log.severity === null ? "—" : t.severities[log.severity]}</span>
                <span>{log.message}</span></li>
            ))}
          </ul>
          <Link href={`/${locale}/logs?asset=${view.id}`}>{t.open} →</Link>
        </>}
      </>}
    </section>
  );
}
