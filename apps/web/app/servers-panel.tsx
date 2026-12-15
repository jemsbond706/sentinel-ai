import { metricsCopy } from "./metrics-copy";
import type { Locale } from "./messages";
import { inventoryRequest } from "./session";

type Server = {
  instance: string; name: string; up: boolean; state: "healthy" | "warning" | "critical" | "down"; reasons: string[];
  cpu: number | null; memory: number | null; disk: number | null; load: number | null; cores: number | null; uptime: number | null;
};
type Body = { state: "ok" | "not_configured" | "not_shared" | "unreachable"; servers: Server[] };
const icon = { healthy: "✓", warning: "!", critical: "‼", down: "✕" } as const;

function Meter({ value, label, none }: { value: number | null; label: string; none: string }) {
  if (value === null) return <span className="muted small">{none}</span>;
  const tone = value >= 90 ? "critical" : value >= 80 ? "high" : "ok";
  return (
    <span className="meter" title={`${label} ${value}%`}>
      <span className={`meter-bar tone-${tone}`} style={{ width: `${Math.min(value, 100)}%` }} />
      <span className="meter-value">{value.toFixed(0)}%</span>
    </span>
  );
}

/** Real server metrics from Prometheus; honest words when not connected or not answering. */
export async function ServersPanel({ locale }: { locale: Locale }) {
  const t = metricsCopy[locale];
  const response = await inventoryRequest("/metrics/servers");
  const body: Body | null = response?.ok ? await response.json() : null;
  const uptime = (seconds: number | null) => seconds === null ? t.noValue
    : seconds >= 86400 ? `${Math.floor(seconds / 86400)} ${t.days}` : `${Math.floor(seconds / 3600)} ${t.hours}`;
  return (
    <section className="panel inventory-panel servers-panel" aria-labelledby="servers-title">
      <h2 id="servers-title">{t.title} {body?.state === "ok" && <span className="chip kind-chip kind-live">{t.source}</span>}</h2>
      {!body || body.state === "unreachable" ? <p className="banner stale" role="status">{t.unreachable}</p>
        : body.state === "not_configured" ? <p className="banner demo" role="status">{t.notConfigured}</p>
        : body.state === "not_shared" ? <p className="banner" role="status">{t.notShared}</p>
        : !body.servers.length ? <p className="muted">{t.empty}</p>
        : <div className="table-wrap"><table className="sec-table stack-mobile">
            <thead><tr>{Object.values(t.cols).map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
            <tbody>{body.servers.map((s) => (
              <tr key={s.instance}>
                <td data-label={t.cols.server}><strong>{s.name}</strong><br /><span className="muted small">{s.instance}{s.cores ? ` · ${s.cores} ${t.cores}` : ""}</span></td>
                <td data-label={t.cols.state}>
                  <span className={`chip server-state state-${s.state}`}>{icon[s.state]} {t.states[s.state]}</span>
                  {s.reasons.length > 0 && <><br /><span className="muted small">{s.reasons.map((r) => t.reasons[r as keyof typeof t.reasons] ?? r).join(", ")}</span></>}
                </td>
                <td data-label={t.cols.cpu}><Meter value={s.cpu} label="CPU" none={t.noValue} /></td>
                <td data-label={t.cols.memory}><Meter value={s.memory} label="RAM" none={t.noValue} /></td>
                <td data-label={t.cols.disk}><Meter value={s.disk} label="Disk" none={t.noValue} /></td>
                <td data-label={t.cols.load}>{s.load ?? t.noValue}</td>
                <td data-label={t.cols.uptime}>{uptime(s.uptime)}</td>
              </tr>))}
            </tbody>
          </table></div>}
    </section>
  );
}
