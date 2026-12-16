import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { Direction } from "../../directions";
import { isLocale } from "../../messages";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { HOURS, hoursOf } from "../../siem-copy";
import { ThreatMap, type GeoFeed } from "../../threat-map";
import { threatMapCopy } from "../../threat-map-copy";
import { liveCopy } from "../../live-copy";

const one = (v: string | string[] | undefined) => (typeof v === "string" ? v : undefined);

/** Live attack map from the organization's own SIEM attack events. Demo mode is explicit and labelled. */
export default async function ThreatMapPage({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = threatMapCopy[locale];
  const search = await searchParams;
  const hours = hoursOf(one(search.hours));
  const demo = one(search.demo) === "1";
  const response = await inventoryRequest(`/siem/geo?hours=${hours}`);
  const feed: GeoFeed | null = response?.ok ? await response.json() : null;
  const base = `/${locale}/threat-map`;
  return (
    <AppShell locale={locale}>
      <Direction locale={locale} id="blue" head={{ title: t.title, intro: t.intro }}>
        <nav className="chips" aria-label={t.hours}>
          {HOURS.map((h) => (
            <Link key={h} className="chip" aria-current={h === hours ? "page" : undefined} href={`${base}?hours=${h}${demo ? "&demo=1" : ""}`}>
              {t.period.replace("{h}", String(h))}
            </Link>
          ))}
          <Link className="chip" href={demo ? `${base}?hours=${hours}` : `${base}?hours=${hours}&demo=1`}>{demo ? t.hideDemo : t.showDemo}</Link>
        </nav>
        {!feed ? <p className="error" role="alert">{t.error}</p> : <>
          {!feed.geoip && !demo && <p className="banner" role="note">{t.noDb}</p>}
          <ThreatMap key={`${hours}-${demo}`} locale={locale} initial={feed} t={t} demo={demo} fullscreenLabels={{ on: liveCopy[locale].common.fullscreen, off: liveCopy[locale].common.exitFullscreen }} />
          <p className="muted small">{t.attribution}</p>
        </>}
      </Direction>
    </AppShell>
  );
}
