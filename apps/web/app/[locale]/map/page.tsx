import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { load } from "../../api";
import { AppShell } from "../../app-shell";
import { isLocale } from "../../messages";
import { sec } from "../../security-copy";
import { ThreatMap, type GeoFeed } from "../../threat-map";

export default async function MapPage({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = sec[locale];
  const demo = (await searchParams).demo === "1";
  const feed = await load<GeoFeed>("/geo/traffic?minutes=60&limit=200");
  if (feed.status === 401 || feed.status === null) redirect(`/${locale}/sign-in`);
  const data: GeoFeed = feed.data ?? {
    site: { site_name: "HQ", site_lat: 41.31, site_lon: 69.28 }, events: [], countries: [],
    totals: { total: 0, deny: 0, threat: 0, allow: 0, unlocated: 0 }, geoip: null,
  };
  return (
    <AppShell locale={locale} area="map" title={t.map} intro={t.mapIntro}
      actions={<Link className="button ghost" href={`/${locale}/map${demo ? "" : "?demo=1"}`}>{demo ? t.showLive : t.showDemo}</Link>}>
      {!data.geoip && !demo && <p className="notice">{t.geoMissing}</p>}
      {data.totals.unlocated > 0 && !demo && <p className="muted small">{data.totals.unlocated} {t.unlocated}</p>}
      <ThreatMap key={demo ? "demo" : "live"} locale={locale} initial={demo ? { ...data, events: [], countries: [] } : data}
        labels={t.mapLabels} demo={demo} />
      <p className="muted small attribution">{t.attribution}</p>
    </AppShell>
  );
}
