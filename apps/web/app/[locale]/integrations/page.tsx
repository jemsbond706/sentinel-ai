import { notFound, redirect } from "next/navigation";
import { askIntel } from "../../intel-actions";
import { SIGNUP, intelCopy, isIntelResult, privacyTone, verdictTone, type PrivacyKind, type Verdict } from "../../intel-copy";
import { isLocale } from "../../messages";
import { formatWhen } from "../../secops-ui";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";

type Status = {
  worker: { online: boolean }; cached_addresses: number;
  feeds: { feed: string; label: string; strong: boolean; fetched_at?: string | null; entries?: number; error?: string | null }[];
  providers: { name: string; label: string; env: string; configured: boolean; daily_budget: number; keyless?: boolean }[];
};
type Privacy = {
  kind: PrivacyKind; operator: string | null; operator_url: string | null; protocols: string[]; anonymity: string | null;
  detected_by: string[]; isp: string | null; organisation: string | null; asn: string | null; range: string | null;
  hostname: string | null; usage: string | null; city: string | null; region: string | null; country: string | null;
  country_code: string | null; timezone: string | null; risks: Record<string, number>; recent_abuse: boolean;
  links: Record<string, string>;
};
type Known = {
  ip: string; verdict: Verdict; fetched_at: string | null; profile?: Privacy | null;
  feeds: { feed: string; label: string; note: string | null; strong: boolean }[];
  providers: {
    abuseipdb?: { score: number; reports: number; isp: string | null; usage: string | null; link: string };
    greynoise?: { seen: boolean; noise: boolean; riot: boolean; classification: string | null; name: string | null; link: string };
    otx?: { pulses: number; link: string };
    virustotal?: { malicious: number; engines: number; link: string };
    threatfox?: { hits: number; malware: string | null; threat: string | null; link: string };
  };
};
const IP = /^[0-9a-fA-F.:]{3,45}$/;

export default async function Integrations({ params, searchParams }: {
  params: Promise<{ locale: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const t = intelCopy[locale];
  const search = await searchParams;
  const ip = typeof search.ip === "string" && IP.test(search.ip.trim()) ? search.ip.trim() : "";
  const result = search.result;
  const [statusResponse, ipResponse] = await Promise.all([
    inventoryRequest("/intel/status"),
    ip ? inventoryRequest(`/intel/ip/${encodeURIComponent(ip)}`) : Promise.resolve(null),
  ]);
  const status: Status | null = statusResponse?.ok ? await statusResponse.json() : null;
  const known: Known | null = ipResponse?.ok ? await ipResponse.json() : null;
  const when = formatWhen(locale);
  const p = known?.providers;
  const v = known?.profile;
  const joined = (...parts: (string | null | undefined)[]) => parts.filter(Boolean).join(" · ");
  const place = v ? [v.city, v.region, v.country].filter(Boolean).join(", ") + (v.country_code ? ` (${v.country_code})` : "") : "";

  return (
    <AppShell locale={locale}>
      <div className="inventory integrations-page">
        <header className="page-head"><div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div></header>
        {isIntelResult(result) && <p className={result === "queued" ? "banner" : "error"} role="status">{t.results[result]}{result === "queued" ? ` ${t.askHint}` : ""}</p>}
        {!status ? <p className="error" role="alert">{t.error}</p> : <>
          <p className="muted small">{status.worker.online
            ? <span className="chip kind-chip kind-live">● {t.worker.on}</span>
            : <span className="chip kind-chip kind-planned">○ {t.worker.off}</span>}
            {" "}· {t.cached}: {status.cached_addresses}</p>

          <section className="panel inventory-panel" aria-labelledby="chk">
            <h2 id="chk">{t.check}</h2>
            <form className="filters" method="get">
              <label className="grow">{t.ip}<input name="ip" defaultValue={ip} placeholder="45.155.205.233" maxLength={45} required /></label>
              <button className="btn small" type="submit">{t.show}</button>
            </form>
            {ip && (
              <form action={askIntel.bind(null, locale)} className="inline-form">
                <input type="hidden" name="ip" value={ip} />
                <button className="btn small ghost" type="submit">{t.ask}</button>
              </form>
            )}
            {ip && ipResponse && !ipResponse.ok && <p className="error">{t.results.not_public}</p>}
            {known && (
              <div className="intel-card">
                <p><code>{known.ip}</code> <span className={`chip sev sev-${verdictTone[known.verdict]}`}>{t.verdicts[known.verdict]}</span>
                  {known.fetched_at && <span className="muted small"> · {when(known.fetched_at)}</span>}</p>
                {v && <>
                  <h3 className="small">{t.privacy.title}</h3>
                  <p><span className={`chip sev sev-${privacyTone[v.kind]}`}>{t.privacy.kinds[v.kind]}</span>
                    {v.operator && v.kind !== "tor" && <> <strong>{v.operator_url && /^https:\/\//.test(v.operator_url)
                      ? <a href={v.operator_url} rel="noreferrer noopener" target="_blank">{v.operator}</a> : v.operator}</strong></>}</p>
                  <dl className="finding-body">
                    {(v.protocols.length > 0 || v.anonymity) && <><dt>{t.privacy.protocols}</dt>
                      <dd>{joined(v.protocols.join(", "), v.anonymity ? `${t.privacy.anonymity}: ${v.anonymity}` : null)}</dd></>}
                    {v.isp && <><dt>{t.privacy.isp}</dt><dd>{v.isp}</dd></>}
                    {(v.organisation || v.asn) && <><dt>{t.privacy.org}</dt><dd>{joined(v.organisation, v.asn)}</dd></>}
                    {(v.range || v.usage) && <><dt>{t.privacy.net}</dt><dd>{joined(v.range, v.usage)}</dd></>}
                    {v.hostname && <><dt>{t.privacy.host}</dt><dd><code>{v.hostname}</code></dd></>}
                    {place.trim() && <><dt>{t.privacy.location}</dt><dd>{joined(place.trim(), v.timezone)}</dd></>}
                    {Object.keys(v.risks).length > 0 && <><dt>{t.privacy.risk}</dt>
                      <dd>{Object.entries(v.risks).map(([n, r]) => `${n} ${r}/100`).join(" · ")}{v.recent_abuse ? ` · ⚠ ${t.privacy.abuse}` : ""}</dd></>}
                    {v.detected_by.length > 0 && <><dt>{t.privacy.by}</dt><dd>{v.detected_by.join(", ")}</dd></>}
                    {Object.keys(v.links).length > 0 && <><dt>{t.privacy.links}</dt>
                      <dd>{Object.entries(v.links).filter(([, url]) => /^https:\/\//.test(url)).map(([n, url], i) => <span key={n}>{i > 0 && " · "}<a href={url} rel="noreferrer noopener" target="_blank">{n}</a></span>)}</dd></>}
                  </dl>
                  <h3 className="small">{t.reputation}</h3>
                </>}
                <dl className="finding-body">
                  <dt>{t.lists}</dt>
                  <dd>{known.feeds.length ? known.feeds.map((f) => f.label + (f.note ? ` (${f.note})` : "")).join(", ") : t.none}</dd>
                  {p?.abuseipdb && <><dt><a href={p.abuseipdb.link} rel="noreferrer noopener" target="_blank">AbuseIPDB</a></dt>
                    <dd>{p.abuseipdb.score}% · {p.abuseipdb.reports} {t.reports}{p.abuseipdb.isp ? ` · ${p.abuseipdb.isp}` : ""}{p.abuseipdb.usage ? ` · ${p.abuseipdb.usage}` : ""}</dd></>}
                  {p?.greynoise?.seen && <><dt><a href={p.greynoise.link} rel="noreferrer noopener" target="_blank">GreyNoise</a></dt>
                    <dd>{[p.greynoise.classification, p.greynoise.riot ? "RIOT" : p.greynoise.noise ? "scanner" : null, p.greynoise.name].filter(Boolean).join(" · ")}</dd></>}
                  {p?.virustotal && <><dt><a href={p.virustotal.link} rel="noreferrer noopener" target="_blank">VirusTotal</a></dt>
                    <dd>{p.virustotal.malicious}/{p.virustotal.engines} {t.engines}</dd></>}
                  {p?.otx && <><dt><a href={p.otx.link} rel="noreferrer noopener" target="_blank">AlienVault OTX</a></dt><dd>{p.otx.pulses} {t.pulses}</dd></>}
                  {p?.threatfox && p.threatfox.hits > 0 && <><dt><a href={p.threatfox.link} rel="noreferrer noopener" target="_blank">ThreatFox</a></dt>
                    <dd>{[p.threatfox.malware, p.threatfox.threat].filter(Boolean).join(" · ")}</dd></>}
                </dl>
                {p && !Object.keys(p).length && <p className="muted small">{t.noAnswers}</p>}
              </div>
            )}
          </section>

          <section className="panel inventory-panel" aria-labelledby="prov">
            <h2 id="prov">{t.providers}</h2>
            <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr>{[t.cols.service, t.cols.status, t.cols.key, t.cols.budget].map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
              <tbody>{status.providers.map((s) => (
                <tr key={s.name}>
                  <td data-label={t.cols.service}><strong>{s.label}</strong></td>
                  <td data-label={t.cols.status}>{s.configured
                    ? <span className="chip kind-chip kind-live">● {s.keyless ? t.onKeyless : t.on}</span>
                    : <><span className="chip kind-chip kind-planned">○ {t.off}</span> <a className="small" href={SIGNUP[s.name]} rel="noreferrer noopener" target="_blank">{t.signup} ↗</a></>}</td>
                  <td data-label={t.cols.key}><code>{s.env}</code></td>
                  <td data-label={t.cols.budget}>{s.daily_budget}</td>
                </tr>))}
              </tbody>
            </table></div>
            <p className="muted small">{t.howTo}</p>
          </section>

          <section className="panel inventory-panel" aria-labelledby="feeds">
            <h2 id="feeds">{t.feeds}</h2>
            <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr>{[t.cols.source, t.cols.status, t.cols.entries, t.cols.updated].map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
              <tbody>{status.feeds.map((f) => (
                <tr key={f.feed}>
                  <td data-label={t.cols.source}><strong>{f.label}</strong>{f.strong && <span className="muted small"> · {t.strong}</span>}</td>
                  <td data-label={t.cols.status}>{f.error
                    ? <span className="chip sev sev-high" title={f.error}>{t.failed}</span>
                    : f.fetched_at ? <span className="chip kind-chip kind-live">{t.ok}</span> : <span className="muted small">{t.never}</span>}</td>
                  <td data-label={t.cols.entries}>{f.entries ? f.entries.toLocaleString(locale === "uz" ? "uz-Latn" : locale) : "—"}</td>
                  <td data-label={t.cols.updated}>{f.fetched_at ? when(f.fetched_at) : "—"}</td>
                </tr>))}
              </tbody>
            </table></div>
          </section>
        </>}
      </div>
    </AppShell>
  );
}
