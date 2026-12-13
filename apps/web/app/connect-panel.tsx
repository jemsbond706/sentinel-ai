import Link from "next/link";
import { isOk, loadAssets } from "./api";
import { loadSyslog, loadSystems } from "./directions";
import type { Locale } from "./messages";
import { inventoryRequest } from "./session";
import { zonesCopy } from "./zones-copy";

type State = "done" | "missing" | "unknown";
type Key = keyof (typeof zonesCopy)["en"]["connect"]["items"];

async function json<T>(path: string): Promise<T | null> {
  const response = await inventoryRequest(path);
  return response?.ok ? ((await response.json()) as T) : null;
}

const has = (value: boolean | null | undefined): State => (value === null || value === undefined ? "unknown" : value ? "done" : "missing");

export type ConnectRow = { key: Key; state: State; href: string };

/** Real state of every source that feeds Nazar, in the order a new team should connect them. */
export async function loadConnect(): Promise<ConnectRow[]> {
  const [assets, systems, syslog, collectors, metrics, webscans, intel, telegram] = await Promise.all([
    loadAssets(), loadSystems(), loadSyslog(),
    json<{ collectors: unknown[] }>("/collectors"),
    json<{ state: string; servers?: unknown[] }>("/metrics/servers"),
    json<{ systems: unknown[] }>("/webscans"),
    json<{ providers: { configured: boolean; keyless: boolean }[] }>("/intel/status"),
    json<{ linked: boolean }>("/telegram/link"),
  ]);
  return [
    { key: "assets", state: has(isOk(assets) ? assets.data.length > 0 : null), href: "/assets" },
    { key: "systems", state: has(systems.state === "ok" ? systems.data.systems.length > 0 : null), href: "/systems" },
    { key: "collectors", state: has(collectors ? collectors.collectors.length > 0 : null), href: "/collectors" },
    { key: "syslog", state: has(syslog.state === "ok" ? syslog.data.last_24h.some((n) => n > 0) : null), href: "/syslog" },
    { key: "metrics", state: has(metrics ? metrics.state === "ok" && Boolean(metrics.servers?.length) : null), href: "/status#servers-title" },
    { key: "webapps", state: has(webscans ? webscans.systems.length > 0 : null), href: "/webscan" },
    { key: "intel", state: has(intel ? intel.providers.some((p) => p.configured && !p.keyless) : null), href: "/integrations" },
    { key: "telegram", state: has(telegram ? telegram.linked : null), href: "/account/telegram" },
  ];
}

/** What feeds Nazar: each source with its real state, a hint on how to connect it and where. Never a guess. */
export async function ConnectPanel({ locale }: { locale: Locale }) {
  const t = zonesCopy[locale].connect;
  const rows = await loadConnect();
  const done = rows.filter((r) => r.state === "done").length;
  return (
    <section className="panel connect-panel" aria-labelledby="connect-title">
      <h2 id="connect-title">{t.title} <span className="count">{done}/{rows.length}</span></h2>
      <p className="muted">{t.intro}</p>
      <div className="connect-meter" aria-hidden="true"><i style={{ width: `${(done / rows.length) * 100}%` }} /></div>
      <ol className="connect-list" role="list">
        {rows.map((row) => (
          <li key={row.key} className={`connect-item is-${row.state}`}>
            <span className="connect-mark" aria-hidden="true">{row.state === "done" ? "✓" : row.state === "missing" ? "!" : "?"}</span>
            <span className="connect-body">
              <Link href={`/${locale}${row.href}`} className="connect-name">{t.items[row.key].name}</Link>
              <span className="connect-hint">{t.items[row.key].hint}</span>
            </span>
            <span className={`chip connect-state is-${row.state}`}>{t[row.state === "done" ? "done" : row.state === "missing" ? "missing" : "unknown"]}</span>
          </li>
        ))}
      </ol>
    </section>
  );
}
