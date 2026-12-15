import Link from "next/link";
import type { Locale } from "./messages";
import { siemCopy } from "./siem-copy";

export type SiemEvent = {
  id: number; occurred_at: string; family: "attack" | "system"; vendor: string | null; category: string;
  state: "problem" | "recovered" | "info" | null; severity: "critical" | "high" | "medium" | "low" | "information";
  name: string; subject: string | null; device: string | null; src_ip: string | null; dst_ip: string | null;
  src_port: number | null; dst_port: number | null; src_country: string | null; action: string | null;
  repeats: number | null; message: string; source: string | null;
};
export const sevClass: Record<SiemEvent["severity"], string> = { critical: "critical", high: "high", medium: "medium", low: "low", information: "info" };

export function SevChip({ locale, severity }: { locale: Locale; severity: SiemEvent["severity"] }) {
  return <span className={`chip sev sev-${sevClass[severity]}`}>{siemCopy[locale].severities[severity]}</span>;
}

export function EventTable({ locale, events, when }: { locale: Locale; events: SiemEvent[]; when: (v: string) => string }) {
  const t = siemCopy[locale];
  return (
    <div className="table-wrap"><table className="sec-table stack-mobile">
      <thead><tr>{[t.cols.time, t.cols.event, t.cols.severity, t.cols.ip, t.cols.device, t.cols.details].map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
      <tbody>{events.map((e) => (
        <tr key={e.id} className={`sev-${sevClass[e.severity]}`}>
          <td data-label={t.cols.time}>{when(e.occurred_at)}</td>
          <td data-label={t.cols.event}>
            <strong>{e.family === "attack" ? e.name : t.categories[e.category] ?? e.category}</strong>
            {e.family === "system" && e.subject ? ` — ${e.subject}` : ""}
            <br /><span className="muted small">{t.families[e.family]}{e.state ? ` · ${t.states[e.state]}` : ""}{e.vendor ? ` · ${e.vendor}` : ""}</span>
          </td>
          <td data-label={t.cols.severity}><SevChip locale={locale} severity={e.severity} /></td>
          <td data-label={t.cols.ip}>{e.src_ip ? <><Link href={`/${locale}/siem?ip=${encodeURIComponent(e.src_ip)}`}><code>{e.src_ip}</code></Link>{e.src_country ? <span className="muted small"> · {e.src_country}</span> : null}{e.dst_port ? <span className="muted small"> → {e.dst_port}</span> : null}</> : "—"}</td>
          <td data-label={t.cols.device}>{[e.source, e.device].filter(Boolean).join(" · ") || "—"}</td>
          <td data-label={t.cols.details} className="small">{e.message || "—"}{e.repeats ? ` (×${e.repeats})` : ""}{e.action ? ` · ${e.action}` : ""}</td>
        </tr>))}
      </tbody>
    </table></div>
  );
}

export function Timeline({ locale, rows, hours }: { locale: Locale; rows: { hour: string; attacks: number; problems: number }[]; hours: number }) {
  const t = siemCopy[locale];
  const byHour = new Map(rows.map((r) => [new Date(r.hour).getTime(), r]));
  const now = new Date(); now.setUTCMinutes(0, 0, 0);
  const span = Math.min(hours, 168);
  const step = hours > 168 ? 24 : 1;
  const buckets: { at: number; attacks: number; problems: number }[] = [];
  for (let i = Math.ceil(span / step) - 1; i >= 0; i--) {
    const at = now.getTime() - i * step * 3600_000;
    let attacks = 0, problems = 0;
    for (let h = 0; h < step; h++) { const r = byHour.get(at - h * 3600_000); if (r) { attacks += r.attacks; problems += r.problems; } }
    buckets.push({ at, attacks, problems });
  }
  const max = Math.max(1, ...buckets.map((b) => b.attacks + b.problems));
  return (
    <figure className="siem-timeline" aria-label={t.timeline}>
      <div className="tl-bars">{buckets.map((b) => (
        <span key={b.at} className="tl-bar" title={`${new Date(b.at).toISOString().slice(0, 13).replace("T", " ")}:00 UTC · ${b.attacks} ${t.timelineAttacks} · ${b.problems} ${t.timelineProblems}`}>
          <span className="tl-seg attack" style={{ height: `${(b.attacks / max) * 100}%` }} />
          <span className="tl-seg problem" style={{ height: `${(b.problems / max) * 100}%` }} />
        </span>))}
      </div>
      <figcaption className="muted small"><span className="dot attack" /> {t.timelineAttacks} <span className="dot problem" /> {t.timelineProblems}</figcaption>
    </figure>
  );
}
