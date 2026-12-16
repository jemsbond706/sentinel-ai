import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { threatLevel } from "../../ops-console";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { SocConsole, type SocSoar, type SocSummary } from "../../soc-console";
import { SOC_HOURS, socCopy, socHoursOf } from "../../soc-copy";
import { SocLive } from "../../soc-live";
import type { SiemEvent } from "../../siem-ui";

async function getJson<T>(path: string): Promise<T | null> {
  try {
    const r = await inventoryRequest(path);
    return r?.ok ? ((await r.json()) as T) : null;
  } catch {
    return null;
  }
}
const one = (v: string | string[] | undefined) => (typeof v === "string" ? v : undefined);

export default async function SocPage({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = socCopy[locale];
  const hours = socHoursOf(one((await searchParams).hours));

  const [summary, list, overview, security] = await Promise.all([
    getJson<SocSummary>(`/siem/summary?hours=${hours}`),
    getJson<{ events: SiemEvent[] }>(`/siem/events?hours=${hours}&limit=40`),
    getJson<SocSoar & { role: string }>("/automation"),
    getJson<{ posture: { score: number; grade: "good" | "fair" | "poor" } }>("/dashboard/security"),
  ]);

  const soar: SocSoar = overview ?? { rules: [], runs: [], waiting: {}, stats: { runs_24h: 0, enabled: 0, rules: 0 } };
  const attackCounts = summary?.counts.attack ?? {};
  const level = summary
    ? threatLevel({
        critical: summary.counts.attack.critical ?? 0,
        high: summary.counts.attack.high ?? 0,
        open: summary.open_problems.length,
        attacks: Object.values(attackCounts).reduce((a, b) => a + (b ?? 0), 0),
        criticalAttacks: summary.counts.attack.critical ?? 0,
      })
    : 5;

  return (
    <AppShell locale={locale}>
      <div className="inventory soc-page">
        <header className="page-head">
          <div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div>
          <div className="soc-head-tools">
            <SocLive locale={locale} />
            <nav className="seg-links" aria-label={t.window}>
              {SOC_HOURS.map((h) => (
                <Link key={h} href={`/${locale}/soc?hours=${h}`} aria-current={h === hours ? "page" : undefined} className={h === hours ? "active" : ""}>{t.hours[h]}</Link>
              ))}
            </nav>
          </div>
        </header>
        {!summary ? (
          <p className="error" role="alert">SIEM</p>
        ) : (
          <SocConsole locale={locale} level={level} summary={summary} events={list?.events ?? []}
            soar={soar} posture={security?.posture ?? null} />
        )}
      </div>
    </AppShell>
  );
}
