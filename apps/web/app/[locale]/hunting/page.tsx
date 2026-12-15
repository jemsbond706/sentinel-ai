import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { HOURS, hoursOf, siemCopy } from "../../siem-copy";

type Line = { id: number; received_at: string; sender: string; severity: number; hostname: string | null; app: string | null; message: string; source: string | null };
const one = (v: string | string[] | undefined) => (typeof v === "string" ? v : undefined);

function Mark({ text, q }: { text: string; q: string }) {
  if (!q) return <>{text}</>;
  const parts: React.ReactNode[] = [];
  const lower = text.toLowerCase(), needle = q.toLowerCase();
  let from = 0, at = lower.indexOf(needle), key = 0;
  while (at >= 0 && key < 20) {
    parts.push(text.slice(from, at), <mark key={key++}>{text.slice(at, at + q.length)}</mark>);
    from = at + q.length; at = lower.indexOf(needle, from);
  }
  parts.push(text.slice(from));
  return <>{parts}</>;
}

export default async function Hunting({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = siemCopy[locale];
  const search = await searchParams;
  const q = (one(search.q) ?? "").trim().slice(0, 100);
  const hours = hoursOf(one(search.hours));
  const response = q.length >= 2 ? await inventoryRequest(`/siem/search?${new URLSearchParams({ q, hours: String(hours), limit: "200" })}`) : null;
  const result: { lines: Line[]; truncated: boolean } | null = response?.ok ? await response.json() : null;
  const when = formatWhen(locale);
  return (
    <AppShell locale={locale}>
      <div className="inventory hunting-page">
        <header className="page-head"><div><h1>{t.huntTitle}</h1><p className="muted">{t.huntIntro}</p></div></header>
        <form className="filters hunt-form" method="get" action={`/${locale}/hunting`} role="search">
          <label className="grow">{t.hunt.q}<input name="q" defaultValue={q} minLength={2} maxLength={100} required autoFocus /></label>
          <label>{t.window}<select name="hours" defaultValue={String(hours)}>{HOURS.map((h) => <option key={h} value={h}>{t.hours[h]}</option>)}</select></label>
          <button type="submit" className="btn">{t.hunt.search}</button>
        </form>
        <p className="muted small">{t.hunt.hint}</p>
        {q.length >= 2 && (!result ? <p className="error" role="alert">{t.error}</p> : (
          <section className="panel inventory-panel" aria-labelledby="res">
            <h2 id="res">{t.hunt.results} <span className="count">{result.lines.length}{result.truncated ? "+" : ""}</span>
              {" "}<Link className="small" href={`/${locale}/siem?${new URLSearchParams(/^[0-9a-f:.]+$/i.test(q) ? { ip: q, hours: String(hours) } : { q, hours: String(hours) })}`}>{t.pivotEvents} →</Link></h2>
            {result.truncated && <p className="muted small">{t.hunt.truncated}</p>}
            {!result.lines.length ? <p className="muted">{t.hunt.none}</p> : (
              <div className="table-wrap"><table className="sec-table stack-mobile">
                <thead><tr>{[t.cols.time, t.cols.source, t.cols.line].map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
                <tbody>{result.lines.map((l) => (
                  <tr key={l.id}>
                    <td data-label={t.cols.time}>{when(l.received_at)}</td>
                    <td data-label={t.cols.source}>{l.source ?? "—"}<br /><code className="small">{l.sender}</code></td>
                    <td data-label={t.cols.line}><code className="log-line"><Mark text={l.message} q={q} /></code></td>
                  </tr>))}
                </tbody>
              </table></div>
            )}
          </section>
        ))}
      </div>
    </AppShell>
  );
}
