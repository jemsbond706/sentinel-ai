import Link from "next/link";
import { notFound } from "next/navigation";
import { load } from "../api";
import { AppShell } from "../app-shell";
import { live, relative } from "../live-copy";
import { isLocale, messages, type Locale } from "../messages";
import { currentSession } from "../session";

const siteCounts = [12, 8, 4];
const activity = [2, 4, 3, 6, 4, 2, 3];

type Heartbeat = { seen_at: string; online: boolean; detail: Record<string, number> } | null;
type Overview = {
  role: "admin" | "viewer";
  assets: { total: number; live: number; simulated: number; up: number; down: number; unknown: number; syslog: number };
  open_alerts: number;
  alerts: { id: string; device_name: string; opened_at: string; acknowledged_at: string | null }[];
  logs: { total: number; errors: number };
  hourly: { hour: string; total: number; errors: number }[];
  vendors: { vendor: string; label: string; n: number }[];
  networks: number;
  schedule: { enabled: boolean; interval_seconds: number; last_run: string | null } | null;
  services: { collector: Heartbeat; syslog: (NonNullable<Heartbeat> & { port: number }) | null };
  generated_at: string;
};

function Demo({ locale }: { locale: Locale }) {
  const t = messages[locale];
  const metrics = [
    { name: t.sites, value: siteCounts.length, description: t.monitored, icon: "▦" },
    { name: t.assets, value: siteCounts.reduce((total, count) => total + count, 0), description: t.inventoried, icon: "◇" },
    { name: t.alertMetric, value: t.alertNames.length, description: t.requiresReview, icon: "!" },
  ];
  return <>
    <p className="demo-banner"><strong>{t.demo}</strong><span>{t.demoDetail}</span></p>
    <dl className="metrics">
      {metrics.map(({ name, value, description, icon }) => (
        <div className="panel metric" key={name}>
          <dt>{name}</dt>
          <dd>
            <span className="metric-value">{value}</span>
            <span className="metric-description">{description}</span>
            <span className="metric-icon" aria-hidden="true">{icon}</span>
          </dd>
        </div>
      ))}
    </dl>
    <div className="content-grid">
      <section className="panel chart" aria-labelledby="activity-title">
        <h2 id="activity-title">{t.trend}</h2>
        <p className="period">{t.period}</p>
        <ol className="bars">
          {activity.map((count, index) => (
            <li key={t.days[index]}>
              <span className="bar-track" aria-hidden="true"><span className="bar" style={{ height: `${count / 6 * 100}%` }} /></span>
              <span className="day">{t.days[index]}</span>
              <span className="sr-only"> {count}</span>
            </li>
          ))}
        </ol>
      </section>
      <section className="panel" id="alerts" aria-labelledby="alerts-title">
        <h2 id="alerts-title">{t.activeAlerts}</h2>
        <ul className="alerts">
          {t.alertNames.map((name) => (
            <li key={name}>
              <span className="alert-icon" aria-hidden="true">!</span>
              <div><strong>{name}</strong><span>{t.siteNames[1]}</span></div>
            </li>
          ))}
        </ul>
      </section>
    </div>
    <section className="panel" id="sites" aria-labelledby="sites-title">
      <h2 id="sites-title">{t.sites}</h2>
      <ul className="sites">
        {t.siteNames.map((name, index) => (
          <li key={name}>
            <strong>{name}</strong>
            <span>{siteCounts[index]} {t.assets.toLocaleLowerCase(locale)}</span>
            <span className={`status ${index === 1 ? "attention" : ""}`}>{index === 1 ? t.attention : t.operational}</span>
          </li>
        ))}
      </ul>
    </section>
  </>;
}

function Service({ locale, name, beat, extra }: { locale: Locale; name: string; beat: Heartbeat; extra?: string }) {
  const t = live[locale];
  const state = !beat ? "never" : beat.online ? "online" : "offline";
  return (
    <li className="service">
      <span className={`dot ${state}`} aria-hidden="true" />
      <div><strong>{name}</strong><span>{t[state]}{beat ? ` · ${t.lastSeen.toLowerCase()} ${relative(locale, beat.seen_at)}` : ""}</span>
        {extra && <span>{extra}</span>}</div>
    </li>
  );
}

function Live({ locale, view, profiles }: { locale: Locale; view: Overview; profiles: number }) {
  const t = live[locale];
  const now = new Date(view.generated_at).getTime();
  const hours = Array.from({ length: 24 }, (_, index) => {
    const start = new Date(now - (23 - index) * 3600_000);
    start.setMinutes(0, 0, 0);
    const hit = view.hourly.find((row) => new Date(row.hour).getTime() === start.getTime());
    return { start, total: hit?.total ?? 0, errors: hit?.errors ?? 0 };
  });
  const peak = Math.max(1, ...hours.map((hour) => hour.total));
  const vendorPeak = Math.max(1, ...view.vendors.map((vendor) => vendor.n));
  const steps = [
    { label: t.stepNetwork, done: view.networks > 0, href: "/connect#networks" },
    { label: t.stepSnmp, done: profiles > 0, href: "/connect#snmp" },
    { label: t.stepDiscover, done: view.assets.live > 0, href: "/connect#discovery" },
    { label: t.stepSchedule, done: Boolean(view.schedule?.enabled), href: "/monitoring" },
    { label: t.stepSyslog, done: view.assets.syslog > 0, href: "/connect#syslog" },
  ];
  const kpis = [
    { label: t.total, value: view.assets.total, note: `${view.assets.live} ${t.liveDevices} · ${view.assets.simulated} ${t.simulatedDevices}`, tone: "" },
    { label: t.up, value: view.assets.up, note: `${view.assets.unknown} ${t.unknown.toLowerCase()}`, tone: "good" },
    { label: t.down, value: view.assets.down, note: "", tone: view.assets.down ? "bad" : "" },
    { label: t.openAlerts, value: view.open_alerts, note: "", tone: view.open_alerts ? "warn" : "" },
    { label: t.logs24, value: view.logs.total, note: "", tone: "" },
    { label: t.errors24, value: view.logs.errors, note: "", tone: view.logs.errors ? "bad" : "" },
  ];
  return <>
    <dl className="kpis">
      {kpis.map((kpi) => (
        <div className={`panel kpi ${kpi.tone}`} key={kpi.label}>
          <dt>{kpi.label}</dt>
          <dd><span className="kpi-value">{kpi.value.toLocaleString(locale)}</span>{kpi.note && <span className="kpi-note">{kpi.note}</span>}</dd>
        </div>
      ))}
    </dl>
    {steps.some((step) => !step.done) && <section className="panel checklist" aria-labelledby="checklist-title">
      <h2 id="checklist-title">{t.checklist}</h2>
      <p className="muted">{t.checklistIntro}</p>
      <ol>
        {steps.map((step) => (
          <li key={step.label} className={step.done ? "done" : ""}>
            <span className="check" aria-hidden="true">{step.done ? "✓" : ""}</span>
            <span>{step.label}</span>
            {step.done ? <span className="sr-only">{t.done}</span> : <Link href={`/${locale}${step.href}`}>{t.open}</Link>}
          </li>
        ))}
      </ol>
    </section>}
    <div className="dash-grid">
      <section className="panel" aria-labelledby="logs-title">
        <div className="panel-head"><h2 id="logs-title">{t.logsChart}</h2><Link href={`/${locale}/logs`}>{t.open}</Link></div>
        <p className="period">{t.logsChartPeriod}</p>
        <ol className="spark" aria-label={t.logsChart}>
          {hours.map((hour) => (
            <li key={hour.start.toISOString()} title={`${hour.start.getHours()}:00 · ${hour.total}`}>
              <span className="spark-bar" style={{ height: `${Math.max(2, hour.total / peak * 100)}%` }}>
                {hour.errors > 0 && <span className="spark-errors" style={{ height: `${hour.errors / hour.total * 100}%` }} />}
              </span>
              <span className="sr-only">{hour.start.getHours()}:00 — {hour.total}</span>
            </li>
          ))}
        </ol>
      </section>
      <section className="panel" aria-labelledby="services-title">
        <h2 id="services-title">{t.services}</h2>
        <ul className="services">
          <Service locale={locale} name={t.collector} beat={view.services.collector} />
          <Service locale={locale} name={t.syslog} beat={view.services.syslog}
            extra={view.services.syslog ? `UDP/TCP ${view.services.syslog.port} · ${view.services.syslog.detail?.stored ?? 0} ✓ · ${view.services.syslog.detail?.unknown_source ?? 0} ✗` : undefined} />
        </ul>
      </section>
      <section className="panel" aria-labelledby="recent-title">
        <div className="panel-head"><h2 id="recent-title">{t.recentAlerts}</h2><Link href={`/${locale}/monitoring`}>{t.open}</Link></div>
        {view.alerts.length ? <ul className="alerts">
          {view.alerts.map((alert) => (
            <li key={alert.id}>
              <span className="alert-icon" aria-hidden="true">!</span>
              <div><strong>{alert.device_name}</strong><span>{relative(locale, alert.opened_at)}</span></div>
            </li>
          ))}
        </ul> : <p className="empty">{t.noAlerts}</p>}
      </section>
      <section className="panel" aria-labelledby="vendors-title">
        <h2 id="vendors-title">{t.vendors}</h2>
        {view.vendors.length ? <ul className="meter-list">
          {view.vendors.map((vendor) => (
            <li key={vendor.vendor}>
              <span>{vendor.label}</span>
              <span className="meter" aria-hidden="true"><span style={{ width: `${vendor.n / vendorPeak * 100}%` }} /></span>
              <strong>{vendor.n}</strong>
            </li>
          ))}
        </ul> : <p className="empty">{t.noVendors}</p>}
      </section>
    </div>
  </>;
}

export default async function Home({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = messages[locale];
  const session = await currentSession();
  const [overview, profiles] = session?.username
    ? await Promise.all([load<Overview>("/overview"), load<{ profiles: unknown[] }>("/snmp-profiles")])
    : [null, null];
  const view = overview?.data;
  return (
    <AppShell locale={locale} area="overview" title={view ? live[locale].dashboard : t.title}
      intro={view ? live[locale].dashboardIntro : t.intro}>
      {session?.username && overview?.status === 403 && <p className="notice" role="status">{live[locale].noMembership}</p>}
      {view ? <Live locale={locale} view={view} profiles={profiles?.data?.profiles.length ?? 0} /> : <Demo locale={locale} />}
    </AppShell>
  );
}
