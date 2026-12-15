import { messages, type Locale } from "../messages";
import { copy } from "../ui-copy";

const siteCounts = [12, 8, 4];
const activity = [2, 4, 3, 6, 4, 2, 3];

/** Signed-out preview. Every number here is a fixed sample and is labelled as demo data. */
export function DemoDashboard({ locale, unavailable }: { locale: Locale; unavailable: boolean }) {
  const t = messages[locale];
  const ui = copy[locale];
  const metrics = [
    { name: t.sites, value: siteCounts.length, description: t.monitored },
    { name: t.assets, value: siteCounts.reduce((total, count) => total + count, 0), description: t.inventoried },
    { name: t.alertMetric, value: t.alertNames.length, description: t.requiresReview },
  ];
  return (
    <div className="dash demo-dash">
      {unavailable && <p className="error" role="alert">{t.unavailable}</p>}
      <header className="page-head" id="overview">
        <div>
          <h1>{t.title}</h1>
          <p className="muted">{t.intro}</p>
        </div>
      </header>
      <p className="banner demo demo-banner"><strong>{t.demo}</strong><span>{t.demoDetail}</span></p>
      <p className="muted small">{ui.dash.demoSignIn}</p>
      <dl className="metrics">
        {metrics.map(({ name, value, description }) => (
          <div className="widget metric kind-demo" key={name}>
            <dt>{name}</dt>
            <dd><span className="kpi-value">{value}</span><span className="kpi-hint">{description}</span></dd>
          </div>
        ))}
      </dl>
      <div className="content-grid">
        <section className="widget kind-demo" aria-labelledby="activity-title">
          <header><h2 id="activity-title">{t.trend}</h2><span className="chip demo">{ui.states.kind.demo}</span></header>
          <p className="muted small">{t.period}</p>
          <ol className="bars-demo">
            {activity.map((count, index) => (
              <li key={t.days[index]}>
                <span className="bar-track" aria-hidden="true"><span className="bar" style={{ height: `${(count / 6) * 100}%` }} /></span>
                <span className="day">{t.days[index]}</span>
                <span className="sr-only"> {count}</span>
              </li>
            ))}
          </ol>
        </section>
        <section className="widget kind-demo" id="alerts" aria-labelledby="alerts-title">
          <header><h2 id="alerts-title">{t.activeAlerts}</h2><span className="chip demo">{ui.states.kind.demo}</span></header>
          <ul className="alert-list" role="list">
            {t.alertNames.map((name) => (
              <li key={name}><span className="pill open">!</span><strong>{name}</strong><span className="muted small">{t.siteNames[1]}</span></li>
            ))}
          </ul>
        </section>
      </div>
      <section className="widget kind-demo" id="sites" aria-labelledby="sites-title">
        <header><h2 id="sites-title">{t.sites}</h2><span className="chip demo">{ui.states.kind.demo}</span></header>
        <ul className="sites" role="list">
          {t.siteNames.map((name, index) => (
            <li key={name}>
              <strong>{name}</strong>
              <span className="muted">{siteCounts[index]} {t.assets.toLocaleLowerCase(locale)}</span>
              <span className={`pill ${index === 1 ? "open" : "ack"}`}>{index === 1 ? t.attention : t.operational}</span>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
