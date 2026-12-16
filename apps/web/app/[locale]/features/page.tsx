import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { isOk, loadAccess } from "../../api";
import { FEATURE_GROUPS } from "../../features-catalog";
import { setFeature } from "../../features-actions";
import { featuresCopy } from "../../features-copy";
import { isLocale } from "../../messages";
import { modeCookie, parseMode } from "../../preferences";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { navLabels } from "../../shell/labels";
import { zonesCopy } from "../../zones-copy";

async function getState(): Promise<Record<string, boolean>> {
  try {
    const r = await inventoryRequest("/features");
    if (r?.ok) return ((await r.json()).features ?? {}) as Record<string, boolean>;
  } catch {
    /* fall through to defaults */
  }
  return {};
}

export default async function FeaturesPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = featuresCopy[locale];
  const mode = parseMode((await cookies()).get(modeCookie)?.value);
  const labels = navLabels(locale, mode);
  const z = zonesCopy[locale];
  const access = await loadAccess();
  const admin = isOk(access) && access.data.role === "admin";
  const state = await getState();
  const total = Object.values(state).filter(Boolean).length;

  return (
    <AppShell locale={locale}>
      <div className="inventory">
        <header className="page-head">
          <div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div>
          <span className="chip">{t.enabledCount.replace("{n}", String(total))}</span>
        </header>
        {!admin && <p className="banner" role="note">{t.adminOnly}</p>}
        {FEATURE_GROUPS.map((group) => (
          <section key={group.zone} className="panel inventory-panel" aria-labelledby={`feat-${group.zone}`}>
            <h2 id={`feat-${group.zone}`}>{z.zones[group.zone].title}</h2>
            <ul className="feature-list" role="list">
              {group.keys.map((key) => {
                const on = state[key] !== false;
                return (
                  <li key={key} className={`feature-row ${on ? "on" : "off"}`}>
                    <div className="feature-text">
                      <strong>{labels[key]}</strong>
                      <small className="muted">{z.describe[key] ?? ""}</small>
                    </div>
                    <span className="chip feature-state">{on ? t.on : t.off}</span>
                    {admin && (
                      <form action={setFeature.bind(null, locale, key)}>
                        <input type="hidden" name="enabled" value={on ? "0" : "1"} />
                        <button className={`btn small${on ? " feature-ghost" : ""}`}>{on ? t.disable : t.enable}</button>
                      </form>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        ))}
      </div>
    </AppShell>
  );
}
