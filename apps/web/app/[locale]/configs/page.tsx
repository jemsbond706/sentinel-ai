import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { HOURS, hoursOf, siemCopy } from "../../siem-copy";
import type { SiemEvent } from "../../siem-ui";

const TABS = ["config", "auth", "reboot"] as const;
type Tab = (typeof TABS)[number];
const one = (v: string | string[] | undefined) => (typeof v === "string" ? v : undefined);

export default async function Configs({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = siemCopy[locale];
  const c = t.configs;
  const search = await searchParams;
  const tab: Tab = (TABS as readonly string[]).includes(one(search.tab) ?? "") ? (one(search.tab) as Tab) : "config";
  const hours = hoursOf(one(search.hours) ?? "168");
  const response = await inventoryRequest(`/siem/events?${new URLSearchParams({ family: "system", category: tab, hours: String(hours), limit: "200" })}`);
  const list: { events: SiemEvent[] } | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  return (
    <AppShell locale={locale}>
      <div className="inventory configs-page">
        <header className="page-head">
          <div><h1>{c.title}</h1><p className="muted">{c.intro}</p></div>
          <nav className="seg-links" aria-label={t.window}>
            {HOURS.map((h) => <Link key={h} href={`/${locale}/configs?tab=${tab}&hours=${h}`} aria-current={h === hours ? "page" : undefined} className={h === hours ? "active" : ""}>{t.hours[h]}</Link>)}
          </nav>
        </header>
        <nav className="seg-links tabs-row" aria-label={c.title}>
          {TABS.map((k) => <Link key={k} href={`/${locale}/configs?tab=${k}&hours=${hours}`} aria-current={k === tab ? "page" : undefined} className={k === tab ? "active" : ""}>{c.tabs[k]}</Link>)}
        </nav>
        <section className="panel inventory-panel" aria-labelledby="cfg">
          <h2 id="cfg">{c.tabs[tab]} <span className="count">{list?.events.length ?? 0}</span></h2>
          {!list ? <p className="error" role="alert">{t.error}</p> : !list.events.length ? <p className="muted">{c.none}</p> : (
            <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr>{[t.cols.time, t.cols.device, t.cols.event, t.cols.details].map((x) => <th key={x} scope="col">{x}</th>)}</tr></thead>
              <tbody>{list.events.map((e) => (
                <tr key={e.id} className={e.state === "problem" ? "sev-medium" : ""}>
                  <td data-label={t.cols.time}>{when(e.occurred_at)}</td>
                  <td data-label={t.cols.device}>{[e.source, e.device].filter(Boolean).join(" · ") || "—"}{e.vendor ? <span className="muted small"> · {e.vendor}</span> : null}</td>
                  <td data-label={t.cols.event}>{e.subject ? <strong>{e.subject}</strong> : "—"}{tab === "auth" ? <span className="muted small"> · {e.state === "problem" ? c.failed : c.ok}</span> : null}</td>
                  <td data-label={t.cols.details}><code className="log-line">{e.message}</code></td>
                </tr>))}
              </tbody>
            </table></div>
          )}
        </section>
      </div>
    </AppShell>
  );
}
