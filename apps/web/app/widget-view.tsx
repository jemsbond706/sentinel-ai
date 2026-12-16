import { Bar, Donut, Gauge, Sparkline, TimeBars } from "./viz/Charts";
import type { Metrics, Viz } from "./dashboard-studio-copy";
import { studioCopy } from "./dashboard-studio-copy";
import type { Locale } from "./messages";

type Tone = "healthy" | "critical" | "high" | "medium" | "info" | "muted" | "accent";
type T = (typeof studioCopy)["en"];
const SEV_TONE: Record<string, Tone> = { critical: "critical", high: "high", medium: "medium", low: "info" };

const hhmm = (iso: string) => {
  const d = new Date(iso);
  return `${String(d.getHours()).padStart(2, "0")}:00`;
};

function Stat({ value, sub, tone = "accent" }: { value: number | string; sub?: string; tone?: Tone }) {
  return (
    <div className="widget-stat">
      <b style={{ color: `var(--c-${tone})` }}>{value}</b>
      {sub && <small className="muted">{sub}</small>}
    </div>
  );
}

function SevBars({ data, t }: { data: Record<string, number>; t: T }) {
  const max = Math.max(...Object.values(data), 1);
  return (
    <div className="widget-sevbars">
      {(["critical", "high", "medium", "low"] as const).map((k) => (
        <div key={k} className="sevbar-row">
          <span className="sevbar-label">{t.sev[k]}</span>
          <Bar value={data[k]} max={max} tone={SEV_TONE[k]} label={`${t.sev[k]}: ${data[k]}`} />
          <b className="sevbar-n">{data[k]}</b>
        </div>
      ))}
    </div>
  );
}

function SevDonut({ data, t }: { data: Record<string, number>; t: T }) {
  const slices = (["critical", "high", "medium", "low"] as const).map((k) => ({
    key: k, label: t.sev[k], value: data[k], tone: SEV_TONE[k],
  }));
  const total = slices.reduce((s, x) => s + x.value, 0);
  if (total === 0) return <p className="muted small">{t.empty}</p>;
  return <Donut slices={slices} label="severity" />;
}

/** Draws one catalog widget with live metrics, in the chosen viz. Pure and client-safe. */
export function WidgetView({ locale, widget, viz, metrics }: {
  locale: Locale; widget: string; viz: Viz; metrics: Metrics;
}) {
  const t = studioCopy[locale];
  switch (widget) {
    case "events_timeline": {
      const vals = metrics.events_timeline.by_hour.map((b) => b.events);
      const hours = metrics.events_timeline.by_hour;
      if (viz === "line") return <Sparkline values={vals} label={t.widgets.events_timeline} width={240} height={64} />;
      return (
        <TimeBars values={vals} label={t.widgets.events_timeline}
          first={hours.length ? hhmm(hours[0].hour) : ""} last={hours.length ? hhmm(hours[hours.length - 1].hour) : ""}
          empty={t.empty} />
      );
    }
    case "posture":
      return (
        <Gauge value={metrics.posture.score} band={metrics.posture.band}
          label={t.widgets.posture} display={`${metrics.posture.score}`} />
      );
    case "open_incidents":
      return (
        <Stat value={metrics.open_incidents.open} tone={metrics.open_incidents.open ? "high" : "healthy"}
          sub={`${metrics.open_incidents.critical} ${t.critical}`} />
      );
    case "attackers":
      return <Stat value={metrics.attackers.count} tone={metrics.attackers.count ? "high" : "healthy"} sub={t.attackers} />;
    case "log_sources":
      return <Stat value={metrics.log_sources.active} tone="accent" sub={t.sources} />;
    case "automation_rules":
      return <Stat value={metrics.automation_rules.enabled} tone="healthy" sub={t.rules} />;
    case "active_playbooks":
      return <Stat value={metrics.active_playbooks.running} tone="accent" sub={t.playbooks} />;
    case "attacks_severity":
      return viz === "bars" ? <SevBars data={metrics.attacks_severity} t={t} /> : <SevDonut data={metrics.attacks_severity} t={t} />;
    case "vulns_severity":
      return viz === "donut" ? <SevDonut data={metrics.vulns_severity} t={t} /> : <SevBars data={metrics.vulns_severity} t={t} />;
    case "risk_assets":
      if (!metrics.risk_assets.length) return <p className="muted small">{t.empty}</p>;
      return (
        <table className="widget-table">
          <thead><tr><th>{t.asset}</th><th>{t.sev.critical}</th><th>{t.sev.high}</th></tr></thead>
          <tbody>
            {metrics.risk_assets.map((a) => (
              <tr key={a.name}>
                <td>{a.name}{a.kev && <span className="chip sev-critical" style={{ marginLeft: ".3rem" }}>KEV</span>}</td>
                <td>{a.critical}</td><td>{a.high}</td>
              </tr>
            ))}
          </tbody>
        </table>
      );
    default:
      return <p className="muted small">{t.empty}</p>;
  }
}
