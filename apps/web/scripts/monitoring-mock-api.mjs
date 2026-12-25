// Synthetic stand-in for the Nazar API, used only by scripts/monitoring-center.mjs. It listens on 127.0.0.1,
// holds invented organizations ("a", "b", "e") and invented tokens, and never talks to anything else.
// It imitates the contracts the Monitoring page reads; it is NOT proof of the real backend's tenant isolation
// (scripts/monitoring-smoke.mjs and scripts/security-smoke.mjs test that against the real API).
import { text } from "node:stream/consumers";
import { createServer } from "node:http";
import { setTimeout as sleep } from "node:timers/promises";

export const TOKENS = {
  aAdmin: "mock-token-a-admin", aViewer: "mock-token-a-viewer", bAdmin: "mock-token-b-admin", bViewer: "mock-token-b-viewer",
  eAdmin: "mock-token-e-admin",
};
const ACCOUNTS = {
  [TOKENS.aAdmin]: { org: "a", role: "admin", username: "mock-a-admin" },
  [TOKENS.aViewer]: { org: "a", role: "viewer", username: "mock-a-viewer" },
  [TOKENS.bAdmin]: { org: "b", role: "admin", username: "mock-b-admin" },
  [TOKENS.bViewer]: { org: "b", role: "viewer", username: "mock-b-viewer" },
  [TOKENS.eAdmin]: { org: "e", role: "admin", username: "mock-e-admin" },
};

export const IDS = {
  aOpen: "aaaaaaaa-0000-4000-8000-000000000001", aAcked: "aaaaaaaa-0000-4000-8000-000000000002", aClosed: "aaaaaaaa-0000-4000-8000-000000000003",
  aBuildVm: "aaaaaaaa-1111-4000-8000-000000000001", aCore: "aaaaaaaa-1111-4000-8000-000000000002", aApp: "aaaaaaaa-1111-4000-8000-000000000003",
  bOpen: "bbbbbbbb-0000-4000-8000-000000000001", bDevice: "bbbbbbbb-1111-4000-8000-000000000001",
  // An alert of organization A that has an audit trail but is outside the loaded alert list.
  aOld: "aaaaaaaa-0000-4000-8000-000000000050",
  missing: "cccccccc-0000-4000-8000-000000000009",
};
export const B_MARKERS = ["B-SECRET-DEVICE", "B-SECRET-SIGNAL", "203.0.113.77"];
/** Text that only organization A's fixture contains (the mirror of B_MARKERS). */
export const A_MARKERS = ["Build VM", "Core switch", "Application server", "SQL injection attempt", "192.0.2.9", "edge-fw-1"];
export const HTML_NAME = "<img src=x onerror=\"window.__monitoringXss=1\">Injected name";
export const LONG_NAME = "Very long synthetic signal name " + "ExtremelyLongUnbrokenToken".repeat(12);

const HOUR_MS = 3_600_000;
const ago = (minutes) => new Date(Date.now() - minutes * 60_000).toISOString().replace("Z", "+00:00");
const hourOf = (stamp) => new Date(Math.floor(Date.parse(stamp) / HOUR_MS) * HOUR_MS).toISOString().replace("Z", "+00:00");

// The real API computes the severity breakdown and the hourly timeline of `/siem/summary` from the very rows
// `/siem/events` returns. The mock does the same, so the three answers can never disagree by construction:
// every figure of the summary is derived from the organization's `events` (and its `problems` stamps).
function countsOf(events) {
  const counts = {};
  for (const row of events) if (row.severity) counts[row.severity] = (counts[row.severity] ?? 0) + 1;
  return counts;
}
function timelineOf(events, problems) {
  const rows = new Map();
  const at = (stamp) => {
    const key = hourOf(stamp);
    if (!rows.has(key)) rows.set(key, { hour: key, attacks: 0, severe: 0, problems: 0 });
    return rows.get(key);
  };
  for (const row of events) {
    const bucket = at(row.occurred_at);
    bucket.attacks += 1;
    if (row.severity === "critical" || row.severity === "high") bucket.severe += 1;
  }
  for (const stamp of problems) at(stamp).problems += 1;
  return [...rows.values()].sort((a, b) => (a.hour < b.hour ? -1 : 1));
}

function event(id, severity, name, minutes, over = {}) {
  return {
    id, occurred_at: ago(minutes), family: "attack", vendor: "fortinet", category: "ips", state: null, severity, name, subject: null,
    device: "edge-fw-1", src_ip: "198.51.100.7", dst_ip: "192.0.2.10", src_port: 51000 + id, dst_port: 443, src_country: null,
    action: "blocked", repeats: 3, message: "MOCK-RAW-LOG-LINE must never be rendered", source: "edge-syslog", ...over,
  };
}

function fixtures() {
  const a = {
    schedule: { enabled: true, interval_seconds: 60, last_run: ago(1), next_run: ago(0) },
    assets: [
      { id: IDS.aBuildVm, name: "Build VM", address: "192.0.2.9", reachable: false, latency_ms: null, observed_at: ago(1) },
      { id: IDS.aCore, name: "Core switch", address: "192.0.2.3", reachable: true, latency_ms: 4, observed_at: ago(1) },
      { id: IDS.aApp, name: "Application server", address: "192.0.2.4", reachable: null, latency_ms: null, observed_at: null },
    ],
    alerts: [
      { id: IDS.aOpen, asset_id: IDS.aBuildVm, device_name: "Build VM", opened_at: ago(20), acknowledged_at: null, resolved_at: null },
      { id: IDS.aAcked, asset_id: IDS.aCore, device_name: "Core switch", opened_at: ago(90), acknowledged_at: ago(80), resolved_at: null },
      { id: IDS.aClosed, asset_id: IDS.aApp, device_name: "Application server", opened_at: ago(300), acknowledged_at: ago(290), resolved_at: ago(200) },
    ],
    audits: {
      [IDS.aOpen]: [{ kind: "opened", occurred_at: ago(20), actor_id: null }],
      [IDS.aAcked]: [{ kind: "opened", occurred_at: ago(90), actor_id: null }, { kind: "acknowledged", occurred_at: ago(80), actor_id: "mock-actor" }],
      [IDS.aClosed]: [{ kind: "opened", occurred_at: ago(300), actor_id: null }, { kind: "acknowledged", occurred_at: ago(290), actor_id: "mock-actor" }, { kind: "recovered", occurred_at: ago(200), actor_id: null }],
      [IDS.aOld]: [{ kind: "opened", occurred_at: ago(3000), actor_id: null }, { kind: "recovered", occurred_at: ago(2900), actor_id: null }],
    },
    events: [
      event(112, "critical", "SQL injection attempt", 5),
      event(111, "critical", HTML_NAME, 8),
      event(110, "critical", LONG_NAME, 12),
      event(109, "critical", "Remote code execution probe", 30),
      event(108, "high", "Brute force login", 35),
      event(107, "high", "Port sweep", 40),
      event(106, "high", "Suspicious DNS tunnel", 45),
      // The rest is spread over the 24 hours, down to the partial hour the rolling window starts in, so the
      // chart has several separate hours to get right (and a wrong hour cannot hide inside a correct sum).
      event(105, "high", "Malware callback", 185),
      event(104, "high", "Bare signal", 190, { vendor: null, category: "", device: null, source: null, src_ip: null, dst_ip: null, src_port: null, dst_port: null, action: null, repeats: null }),
      event(103, "medium", "Policy violation", 600),
      event(102, "medium", "Odd user agent", 605),
      event(101, "low", "Informational probe", 1430),
    ],
    // System problems (family "system", state "problem") of the same 24 hours: only their times matter here.
    problems: [ago(10), ago(1430), ago(1435)],
    system: {
      devices: [
        { id: IDS.aBuildVm, name: "Build VM", kind: "vm", ip: "192.0.2.9", simulated: true, vendor: null, sys_name: null, state: "down", latency_ms: null, observed_at: ago(1), via: null },
        { id: IDS.aCore, name: "Core switch", kind: "switch", ip: "192.0.2.3", simulated: true, vendor: null, sys_name: null, state: "up", latency_ms: 4, observed_at: ago(1), via: null },
        { id: IDS.aApp, name: "Application server", kind: "server", ip: "192.0.2.4", simulated: true, vendor: null, sys_name: null, state: "unknown", latency_ms: null, observed_at: null, via: null },
      ],
      truncated: false,
      totals: { devices: 3, up: 1, down: 1, stale: 0, unknown: 1, channels_alive: 1, channels: 2 },
    },
    // No `counts` and no `timeline` here: both are derived from `events` and `problems` when `/siem/summary`
    // is asked (12 attack signals, 9 of them critical or high, 3 system problems). A test that needs a broken
    // or absent half sets `counts` or `timeline` on the organization explicitly.
  };
  const b = {
    schedule: null,
    assets: [{ id: IDS.bDevice, name: B_MARKERS[0], address: B_MARKERS[2], reachable: false, latency_ms: null, observed_at: ago(1) }],
    alerts: [{ id: IDS.bOpen, asset_id: IDS.bDevice, device_name: B_MARKERS[0], opened_at: ago(10), acknowledged_at: null, resolved_at: null }],
    audits: { [IDS.bOpen]: [{ kind: "opened", occurred_at: ago(10), actor_id: null }] },
    events: [event(900, "critical", B_MARKERS[1], 3, { device: B_MARKERS[0], src_ip: B_MARKERS[2] })],
    problems: [],
    system: {
      devices: [{ id: IDS.bDevice, name: B_MARKERS[0], kind: "server", ip: B_MARKERS[2], simulated: true, vendor: null, sys_name: null, state: "down", latency_ms: null, observed_at: ago(1), via: null }],
      truncated: false, totals: { devices: 1, up: 0, down: 1, stale: 0, unknown: 0, channels_alive: 0, channels: 0 },
    },
  };
  const e = {
    schedule: null, assets: [], alerts: [], audits: {}, events: [], problems: [],
    system: { devices: [], truncated: false, totals: { devices: 0, up: 0, down: 0, stale: 0, unknown: 0, channels_alive: 0, channels: 0 } },
  };
  return { a, b, e };
}

/** Starts the mock. `behaviour` injects failures per path (`{ status }`, `{ delayMs }`, `{ raw }`, optionally
 * for one `{ token }` only); `hits` records every request. */
export async function startMockApi(port = 0) {
  let orgs = fixtures();
  /** @type {Map<string, { status?: number, delayMs?: number, raw?: string, token?: string }>} */
  const behaviour = new Map();
  /** @type {{ method: string, path: string, token: string | null }[]} */
  const hits = [];

  const send = (response, status, body, raw = false) => {
    response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    response.end(raw ? body : JSON.stringify(body));
  };

  const server = createServer(async (request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    const path = url.pathname;
    const header = request.headers.authorization ?? "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : null;
    hits.push({ method: request.method ?? "GET", path, query: url.search, token });
    try {
      if (path === "/health/ready") return send(response, 200, { status: "ok", checks: { postgres: "up" } });

      const account = token ? ACCOUNTS[token] : undefined;
      if (!account) return send(response, 401, { detail: "Not authenticated" });

      // A rule matches one exact path, or every path under a key that ends with "*". A rule with a `token`
      // applies to requests of that session only (so one session can be slow while another is not).
      const matched = behaviour.get(path)
        ?? [...behaviour.entries()].find(([key]) => key.endsWith("*") && path.startsWith(key.slice(0, -1)))?.[1];
      const rule = matched && (!matched.token || matched.token === token) ? matched : undefined;
      if (rule?.delayMs) await sleep(rule.delayMs);
      if (rule?.raw !== undefined) return send(response, rule.status ?? 200, rule.raw, true);
      if (rule?.status) return send(response, rule.status, { detail: "mock failure" });

      const org = orgs[account.org];
      const method = request.method ?? "GET";
      if (path === "/auth/me") return send(response, 200, { username: account.username, mode: "professional", platform_operator: false });
      if (path === "/iam/me") return send(response, 200, {
        username: account.username, role_key: account.role === "admin" ? "org_admin" : "viewer",
        workspaces: ["system", "blue", "red", "ai"], scope: "organization", simulated: false,
        permissions: { monitoring: ["view"], assets: ["view"], siem: ["view"], dashboards: ["view"], incidents: ["view"] },
      });
      if (path === "/inventory/access") return send(response, 200, { role: account.role });
      if (path === "/incidents" && method === "GET") {
        return send(response, 200, { incidents: [], role: account.role, stats: { active: 0, critical: 0, high: 0, open: 0, resolved_30d: 0, mttr_seconds: null } });
      }
      if (path.startsWith("/assets/") && method === "GET") {
        const asset = org.assets.find((row) => row.id === path.split("/")[2]);
        if (!asset) return send(response, 404, {});
        return send(response, 200, path.endsWith("/history") ? [] : { ...asset, kind: "server" });
      }
      if (path === "/assets" && method === "GET") {
        const q = (url.searchParams.get("q") ?? "").toLowerCase();
        return send(response, 200, org.assets.filter((row) => row.name.toLowerCase().includes(q) || row.address.includes(q)));
      }
      if (path === "/discover/universal") return send(response, 200, { groups: [] });
      if (path === "/monitoring" && method === "GET") {
        return send(response, 200, { synthetic: true, role: account.role, schedule: org.schedule, assets: org.assets });
      }
      if (path === "/monitoring/schedule" && method === "PUT") {
        if (account.role !== "admin") return send(response, 403, { detail: "Admin only" });
        org.schedule = JSON.parse(await text(request));
        return send(response, 200, org.schedule);
      }
      if (path === "/monitoring/alerts" && method === "GET") {
        const limit = Math.min(100, Number(url.searchParams.get("limit") ?? 50));
        return send(response, 200, org.alerts.slice(0, limit));
      }
      const match = /^\/monitoring\/alerts\/([0-9a-f-]{36})\/(events|acknowledge)$/i.exec(path);
      if (match) {
        const id = match[1].toLowerCase();
        const alert = org.alerts.find((row) => row.id === id);
        if (match[2] === "events" && method === "GET") {
          // Another organization's alert is indistinguishable from one that does not exist.
          return org.audits[id] ? send(response, 200, org.audits[id]) : send(response, 404, { detail: "Alert not found" });
        }
        if (match[2] === "acknowledge" && method === "POST") {
          if (account.role !== "admin") return send(response, 403, { detail: "Admin only" });
          if (!alert) return send(response, 404, { detail: "Alert not found" });
          if (!alert.acknowledged_at) {
            alert.acknowledged_at = ago(0);
            org.audits[id] = [...(org.audits[id] ?? []), { kind: "acknowledged", occurred_at: alert.acknowledged_at, actor_id: "mock-actor" }];
          }
          return send(response, 200, { acknowledged_at: alert.acknowledged_at });
        }
      }
      if (path === "/collector" && method === "GET") {
        return send(response, 200, {
          mode: "mock", role: account.role, enabled: org.collector?.enabled ?? org.assets.length > 0,
          targets: org.collector?.targets ?? org.assets.slice(0, 1).map((asset) => ({ address: asset.address, protocol: "snmpv3" })),
          devices: org.assets.map((asset) => ({ name: asset.name, address: asset.address, protocol: null, observed_at: asset.observed_at, reachable: asset.reachable, error: null })),
        });
      }
      if (path === "/collector" && method === "PUT") {
        if (account.role !== "admin") return send(response, 403, { detail: "Admin only" });
        org.collector = JSON.parse(await text(request));
        return send(response, 200, org.collector);
      }
      if (path === "/live/system") return send(response, 200, { observed_at: ago(0), collectors: [], sources: [], server_per_minute: 0, edge: { per_minute: 0, attacks_per_minute: 0 }, ...org.system });
      if ((path === "/siem/summary" || path === "/siem/events") && url.searchParams.get("hours") !== "24") {
        return send(response, 400, { detail: "Expected a 24-hour query" });
      }
      if (path === "/siem/summary") {
        // Derived from the same rows `/siem/events` returns, unless a test overrides one half on purpose.
        const counts = "counts" in org ? org.counts : countsOf(org.events);
        const timeline = "timeline" in org ? org.timeline : timelineOf(org.events, org.problems ?? []);
        return send(response, 200, { hours: 24, counts: { attack: counts, system: {} }, timeline, attackers: [], attacks: [], open_problems: [], analyzer: { online: true } });
      }
      if (path === "/siem/events") {
        const limit = Math.min(200, Number(url.searchParams.get("limit") ?? 100));
        const rows = org.events.slice(0, limit);
        return send(response, 200, { events: rows, next: rows.length === limit ? rows[rows.length - 1].id : null });
      }
      if (path === "/preferences") return send(response, 200, {});
      return send(response, 404, { detail: "Not found" });
    } catch (error) {
      return send(response, 500, { detail: String(error) });
    }
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  const address = server.address();
  const listening = typeof address === "object" && address ? address.port : port;

  return {
    url: `http://127.0.0.1:${listening}`,
    port: listening,
    behaviour,
    hits,
    org: (name) => orgs[name],
    event,
    ago,
    /** Fresh fixtures, no injected failures, empty request log. */
    reset() { orgs = fixtures(); behaviour.clear(); hits.length = 0; },
    /** Requests to one exact path, or under a prefix when it ends with "*". */
    count: (key, method = "GET") => hits.filter((hit) => hit.method === method
      && (key.endsWith("*") ? hit.path.startsWith(key.slice(0, -1)) : hit.path === key)).length,
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(() => resolve()); }),
  };
}
