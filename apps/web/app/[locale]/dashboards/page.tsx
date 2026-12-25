import Link from "next/link";
import { notFound } from "next/navigation";
import { isOk, loadAccess } from "../../api";
import { AppShell } from "../../shell/AppShell";
import { isLocale } from "../../messages";
import { inventoryRequest } from "../../session";
import { createDashboard } from "../../dashboard-studio-actions";
import { DashboardStudio } from "../../dashboard-studio";
import { studioCopy, type Dashboard, type Metrics, type WidgetSpec } from "../../dashboard-studio-copy";

async function getJson<T>(path: string): Promise<T | null> {
  try {
    const r = await inventoryRequest(path);
    return r?.ok ? ((await r.json()) as T) : null;
  } catch {
    return null;
  }
}

export default async function DashboardsPage({
  params,
  searchParams,
}: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<{ id?: string; error?: string }>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const { id, error } = await searchParams;
  const t = studioCopy[locale];

  const [access, list, metricsData, catalogData] = await Promise.all([
    loadAccess(),
    getJson<{ dashboards: Dashboard[] }>("/custom-dashboards"),
    getJson<Metrics>("/custom-dashboards/metrics"),
    getJson<{ widgets: WidgetSpec[] }>("/custom-dashboards/catalog"),
  ]);
  const canEdit = isOk(access) && access.data?.role === "admin";
  const dashboards = Array.isArray(list?.dashboards) ? list.dashboards : [];
  const current = id ? dashboards.find((d) => d.id === id) : undefined;

  return (
    <AppShell locale={locale}>
      <div className="inventory">
        <header className="page-head">
          <div>
            <h1>{t.title}</h1>
            <p className="muted">{canEdit ? t.subtitle : t.readOnly}</p>
          </div>
        </header>

        {!Array.isArray(list?.dashboards) || (current && (!metricsData || !catalogData)) ? (
          <p role="alert">{t.unavailable}</p>
        ) : current && metricsData && catalogData ? (
          <DashboardStudio key={`${current.id}:${canEdit}`} canEdit={canEdit} locale={locale} dashboard={current} metrics={metricsData} catalog={catalogData.widgets} />
        ) : (
          <>
            {canEdit && <>
              {error && <p className="error" role="alert">{t.namePlaceholder}</p>}
              <section className="panel inventory-panel">
                <h2>{t.create}</h2>
                <form className="inventory-form studio-create" action={createDashboard.bind(null, locale)}>
                  <label>{t.nameLabel}
                    <input name="name" required maxLength={120} placeholder={t.namePlaceholder} />
                  </label>
                  <button className="button">{t.newDashboard}</button>
                </form>
              </section>
            </>}

            <section className="panel inventory-panel">
              <h2>{t.mine}</h2>
              {dashboards.length === 0 ? (
                <p className="muted">{canEdit ? t.emptyList : t.empty}</p>
              ) : (
                <ul className="studio-list" role="list">
                  {dashboards.map((d) => (
                    <li key={d.id}>
                      <Link href={`/${locale}/dashboards?id=${d.id}`} className="studio-list-card">
                        <strong>{d.name}</strong>
                        <small className="muted">{d.layout.length} widget</small>
                        <span className="studio-open">{t.open} →</span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </>
        )}
      </div>
    </AppShell>
  );
}
