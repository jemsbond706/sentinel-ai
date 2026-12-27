import { resolveNavigation } from "../../../monitoring/navigation";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { InventoryShell } from "../../../inventory-chrome";
import { deleteAsset, saveAsset, simulateDiscovery } from "../../../inventory-actions";
import { inventoryCopy, kinds, status, type Asset, type Sample } from "../../../inventory";
import { isLocale, type Locale } from "../../../messages";
import { inventoryRequest } from "../../../session";

type Change = {
  id: number; asset_id: string; actor: string | null; name: string; address: string; occurred_at: string;
  action: keyof (typeof inventoryCopy)["en"]["changeActions"];
};
type Audit = {
  id: string; scope: string; occurred_at: string; matched: number;
  outcome: keyof (typeof inventoryCopy)["en"]["outcomes"];
};

function AssetForm({ locale, asset }: { locale: Locale; asset?: Asset }) {
  const t = inventoryCopy[locale];
  return (
    <form className="inventory-form" action={saveAsset.bind(null, locale, asset?.id ?? null)}>
      <label>{t.name}<input name="name" required maxLength={120} defaultValue={asset?.name} /></label>
      <label>{t.address}<input name="address" required maxLength={45} defaultValue={asset?.address} /></label>
      <label>{t.kind}<select name="kind" defaultValue={asset?.kind ?? "server"}>
        {kinds.map((kind) => <option key={kind} value={kind}>{t.kinds[kind]}</option>)}
      </select></label>
      <button className="button">{asset ? t.save : t.add}</button>
    </form>
  );
}

export default async function Inventory({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = inventoryCopy[locale];
  const response = await inventoryRequest("/inventory/access");
  if (!response || response.status === 401) redirect(`/${locale}/sign-in`);
  const canEdit = response.ok && (await response.json()).role === "admin";
  const search = await resolveNavigation(locale, "assets", await searchParams);
  const query = new URLSearchParams();
  const q = typeof search.q === "string" ? search.q.slice(0, 120) : "";
  if (q) query.set("q", q);
  if (kinds.some((kind) => kind === search.kind)) query.set("kind", String(search.kind));
  if (["up", "down", "unknown"].some((value) => value === search.status)) query.set("status", String(search.status));
  const offset = Number(search.offset);
  const start = Number.isInteger(offset) && offset >= 0 && offset <= 10000 ? offset : 0;
  const list = response.ok
    ? await inventoryRequest(`/assets?${query}&limit=26&offset=${start}`)
    : null;
  const rows: Asset[] = list?.ok ? await list.json() : [];
  const selectedId = typeof search.asset === "string" && /^[\da-f-]{36}$/i.test(search.asset)
    ? search.asset : null;
  const detail = response.ok && selectedId ? await inventoryRequest("/assets/" + selectedId) : null;
  const selected: Asset | null = detail?.ok ? await detail.json() : null;
  const history = selected ? await inventoryRequest(`/assets/${selected.id}/history`) : null;
  const samples: Sample[] = history?.ok ? await history.json() : [];
  const audit = canEdit ? await inventoryRequest("/discovery/audit") : null;
  const audits: Audit[] = audit?.ok ? await audit.json() : [];
  const changeResponse = canEdit ? await inventoryRequest("/inventory/audit") : null;
  const changes: Change[] = changeResponse?.ok ? (await changeResponse.json()).slice(0, 20) : [];
  const labels = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
  const page = rows.slice(0, 25);
  const alerts = page.filter((row) => row.reachable === false);

  function inventoryLink(values: Record<string, string>) {
    return `/${locale}/assets?${new URLSearchParams({ ...Object.fromEntries(query), ...values })}`;
  }

  return (
    <InventoryShell locale={locale} area="assets">
      {!list?.ok ? <p className="panel" role="status">{t.unavailable}</p> : <>
        {search.result === "saved" && <p className="panel" role="status">{t.saved}</p>}
        {search.result === "error" && <p className="error" role="alert">{t.error}</p>}
        {search.result === "limited" && <p className="error" role="alert">{t.limited}</p>}
        <section className="panel inventory-panel">
          <form className="inventory-form">
            <label>{t.search}<input name="q" defaultValue={q} maxLength={120} /></label>
            <label>{t.kind}<select name="kind" defaultValue={query.get("kind") ?? ""}>
              <option value="">{t.all}</option>
              {kinds.map((kind) => <option key={kind} value={kind}>{t.kinds[kind]}</option>)}
            </select></label>
            <label>{t.status}<select name="status" defaultValue={query.get("status") ?? ""}>
              <option value="">{t.all}</option>
              {(["up", "down", "unknown"] as const).map((key) => <option key={key} value={key}>{t[key]}</option>)}
            </select></label>
            <button className="button">{t.filter}</button>
          </form>
          <ul className="device-list" role="list">
            {page.map((asset) => <li key={asset.id}>
              <Link href={inventoryLink({ asset: asset.id, offset: String(start) })}>{asset.name}</Link>
              <code>{asset.address}</code><span>{t.kinds[asset.kind]}</span>
              <span className={`device-status ${status(asset.reachable)}`}>{t[status(asset.reachable)]}</span>
            </li>)}
          </ul>
          {!page.length && <p>{t.empty}</p>}
          <div className="inventory-pages">
            {start > 0 && <Link href={inventoryLink({ offset: String(Math.max(0, start - 25)) })}>{t.previous}</Link>}
            {rows.length > 25 && start < 10000 && <Link href={inventoryLink({ offset: String(start + 25) })}>{t.next}</Link>}
          </div>
        </section>
        {selected && <section className="panel inventory-panel" aria-labelledby="selected-asset">
          <h2 id="selected-asset">{selected.name}</h2>
          {canEdit && <>
            <AssetForm locale={locale} asset={selected} />
            <form action={deleteAsset.bind(null, locale, selected.id)} className="delete-form">
              <label><input type="checkbox" name="confirm" required /> {t.confirm}</label>
              <button className="button">{t.delete}</button>
            </form>
          </>}
          <h3>{t.history}</h3>
          {!samples.length ? <p>{t.noHistory}</p> : <ul className="device-list" role="list">
            {samples.map((sample) => <li key={sample.observed_at}>
              <time dateTime={sample.observed_at}>{labels.format(new Date(sample.observed_at))} UTC</time>
              <span>{sample.reachable ? t.up : t.down}</span>
              <span>{sample.latency_ms === null ? "—" : `${sample.latency_ms} ms`}</span>
            </li>)}
          </ul>}
        </section>}
        <section className="panel inventory-panel">
          <h2>{t.alerts}</h2>
          {alerts.length ? <ul>{alerts.map((asset) => <li key={asset.id}>{asset.name} · {t.down}</li>)}</ul> : <p>{t.noAlerts}</p>}
        </section>
        {canEdit && <>
          <section className="panel inventory-panel"><h2>{t.add}</h2><AssetForm locale={locale} /></section>
          <section className="panel inventory-panel">
            <h2>{t.discovery}</h2>
            <form className="inventory-form" action={simulateDiscovery.bind(null, locale)}>
              <label>{t.cidr}<input name="cidr" defaultValue="192.0.2.0/24" required maxLength={43} /></label>
              <button className="button" name="mode" value="preview">{t.dry}</button>
              <button className="button" name="mode" value="commit">{t.run}</button>
            </form>
            <h3>{t.audit}</h3>
            {!audits.length ? <p>{t.empty}</p> : <ul className="device-list" role="list">
              {audits.map((entry) => <li key={entry.id}>
                <time dateTime={entry.occurred_at}>{labels.format(new Date(entry.occurred_at))} UTC</time>
                <code>{entry.scope}</code><span>{t.outcomes[entry.outcome]}</span><span>{t.result}: {entry.matched}</span>
              </li>)}
            </ul>}
          </section>
          <section className="panel inventory-panel">
            <h2>{t.changes}</h2>
            {!changes.length ? <p>{t.empty}</p> : <ul className="device-list" role="list">
              {changes.map((entry) => <li key={entry.id}>
                <time dateTime={entry.occurred_at}>{labels.format(new Date(entry.occurred_at))} UTC</time>
                <span><b>{t.changeActions[entry.action]}</b> · {entry.name}</span><code>{entry.address}</code>
                <span>{t.actor}: {entry.actor ?? "—"}</span>
              </li>)}
            </ul>}
          </section>
        </>}
      </>}
    </InventoryShell>
  );
}
