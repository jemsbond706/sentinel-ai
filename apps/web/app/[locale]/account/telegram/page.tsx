import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../../messages";
import { formatWhen } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { AppShell } from "../../../shell/AppShell";
import { createLinkCode, saveTelegram, unlinkTelegram } from "../../../telegram-actions";
import { isTelegramResult, telegramCopy } from "../../../telegram-copy";
import { LinkCodeForm } from "../../../telegram-form";

type Status = {
  linked: boolean;
  link: { mode: string; locale: string; notify: boolean; linked_at: string } | null;
  bot: { online: boolean; username: string | null };
};

export default async function TelegramPage({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = telegramCopy[locale];
  const { result } = await searchParams;
  const response = await inventoryRequest("/telegram/link");
  const status: Status | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  return (
    <AppShell locale={locale}>
      <div className="inventory narrow-page telegram-page">
        <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
        {isTelegramResult(result) && <p className={result === "error" ? "error" : "banner"} role="status">{t.results[result]}</p>}
        {!status ? <p className="banner forbidden" role="alert">{response?.status === 403 ? t.results.not_linked : t.results.error}</p> : <>
          <section className="panel inventory-panel" aria-labelledby="tg-state">
            <h2 id="tg-state">
              {status.linked ? <span className="chip kind-chip kind-live">✓ {t.linked}</span> : <span className="chip">{t.notLinked}</span>}{" "}
              {status.bot.online ? <span className="chip kind-chip kind-live">● {t.botOnline}{status.bot.username ? ` · @${status.bot.username}` : ""}</span>
                : <span className="chip kind-chip kind-planned">○ {t.botOffline}</span>}
            </h2>
            {status.link && <p className="muted small">{t.linked} {when(status.link.linked_at)}</p>}
            {!status.bot.online && <p className="muted small">{t.botOfflineHint}</p>}
            <ol className="steps">{t.steps.map((step) => <li key={step}>{step}</li>)}</ol>
            <LinkCodeForm locale={locale} linked={status.linked} action={createLinkCode.bind(null, locale)} />
          </section>
          {status.link && <section className="panel inventory-panel" aria-label={t.notify}>
            <form action={saveTelegram.bind(null, locale)} className="inline-form">
              <label><input type="checkbox" name="notify" defaultChecked={status.link.notify} /> {t.notify}</label>
              <button type="submit" className="btn small">{t.save}</button>
            </form>
            <form action={unlinkTelegram.bind(null, locale)} className="inline-form">
              <button type="submit" className="btn small danger">{t.unlink}</button>
              <span className="muted small">{t.unlinkHint}</span>
            </form>
          </section>}
          <p className="muted small">{t.privacy}</p>
        </>}
      </div>
    </AppShell>
  );
}
