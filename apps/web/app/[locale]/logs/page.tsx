import { notFound, redirect } from "next/navigation";
import { LiveLog } from "../../live-log";
import { clearActivityLog } from "../../logs-actions";
import { logsCopy, type LogEvent, type LogStats } from "../../logs-copy";
import { isLocale } from "../../messages";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";

type Reset = { id: number; actor: string | null; bytes_removed: number; occurred_at: string };
const results = ["cleared", "error"] as const;

export default async function Logs({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = logsCopy[locale];
  const requested = (await searchParams).result;
  const result = results.find((r) => r === requested);

  const logResponse = await inventoryRequest("/activity?level=info&level=warning&level=error&level=security&limit=300");
  if (logResponse?.status === 403) return <AppShell locale={locale}><p className="error" role="alert">{t.unavailable}</p></AppShell>;
  const body: { events: LogEvent[]; stats: LogStats; role: "admin" | "viewer" } | null = logResponse?.ok ? await logResponse.json() : null;
  const admin = body?.role === "admin";
  const resetResponse = admin ? await inventoryRequest("/activity/resets") : null;
  const resets: Reset[] = resetResponse?.ok ? await resetResponse.json() : [];
  const format = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

  return (
    <AppShell locale={locale}>
      <div className="inventory">
        <header className="page-head">
          <div><h1>{t.title}</h1><p className="muted">{t.intro}</p><p className="muted"><small>{t.privacy}</small></p></div>
        </header>
        {result && <p className={result === "error" ? "error" : "panel"} role={result === "error" ? "alert" : "status"}>{t.results[result]}</p>}
        {!body && <p className="error" role="alert">{t.unavailable}</p>}
        <LiveLog locale={locale} initial={body?.events ?? []} initialStats={body?.stats ?? null} />
        <section className="panel inventory-panel" aria-labelledby="clear-title">
          <h2 id="clear-title">{t.clear.title}</h2>
          {!admin ? <p className="muted">{t.clear.viewer}</p> : <form className="inventory-form" action={clearActivityLog.bind(null, locale)}>
            <p>{t.clear.body}</p>
            <label className="log-check"><input type="checkbox" name="confirm" required />{t.clear.confirm}</label>
            <Submit label={t.clear.submit} pending={t.clear.pending} />
          </form>}
          {admin && <>
            <h3>{t.clear.history}</h3>
            {!resets.length ? <p className="muted">{t.clear.none}</p> : <ul className="device-list" role="list">
              {resets.map((reset) => <li key={reset.id}>
                <time dateTime={reset.occurred_at}>{format.format(new Date(reset.occurred_at))} UTC</time>
                <span>{reset.actor ?? "—"}</span><span>{reset.bytes_removed} {t.clear.bytes}</span>
              </li>)}
            </ul>}
          </>}
        </section>
      </div>
    </AppShell>
  );
}
