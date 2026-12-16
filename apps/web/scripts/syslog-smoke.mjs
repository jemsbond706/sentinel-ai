// Syslog end to end against a running stack: real UDP and TCP messages to the receiver container.
// SYSLOG_SENDER is the address the receiver sees for this test process (for a port published on 127.0.0.1 it
// is the gateway of the compose `ingest` network). Accounts as in secops-smoke.mjs.
import assert from "node:assert/strict";
import dgram from "node:dgram";
import net from "node:net";
import test from "node:test";

const api = process.env.API_URL ?? "http://127.0.0.1:8000";
const password = process.env.SMOKE_PASSWORD;
const host = process.env.SYSLOG_HOST ?? "127.0.0.1";
const port = Number(process.env.SYSLOG_PORT ?? 5514);
const sender = process.env.SYSLOG_SENDER;
const run = Date.now().toString(36);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function call(path, token, { method = "GET", body } = {}) {
  const response = await fetch(api + path, {
    method, signal: AbortSignal.timeout(15000),
    headers: { ...(token && { Authorization: "Bearer " + token }), ...(body !== undefined && { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, json: text ? JSON.parse(text) : null };
}
const tokens = new Map();
async function login(username) {
  if (tokens.has(username)) return tokens.get(username);
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const response = await fetch(api + "/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }),
      signal: AbortSignal.timeout(15000),
    });
    if (response.status === 429 && attempt === 0) {
      await sleep(Math.min(Number(response.headers.get("retry-after")) || 61, 120) * 1000);
      continue;
    }
    assert.equal(response.status, 200, username);
    const token = (await response.json()).access_token;
    tokens.set(username, token);
    return token;
  }
}

async function udp(messages) {
  const socket = dgram.createSocket(net.isIPv6(host) ? "udp6" : "udp4");
  for (const message of messages) {
    await new Promise((resolve, reject) => socket.send(Buffer.from(message), port, host, (error) => (error ? reject(error) : resolve())));
  }
  socket.close();
}
async function tcp(payload) {
  await new Promise((resolve, reject) => {
    const socket = net.connect(port, host, () => socket.end(payload, resolve));
    socket.on("error", reject);
    socket.setTimeout(5000, () => socket.destroy(new Error("tcp timeout")));
  });
}
const search = async (token, q, extra = "") => (await call(`/syslog/messages?q=${encodeURIComponent(q)}${extra}`, token)).json.messages;
async function until(probe, label, seconds = 25) {
  for (let i = 0; i < seconds * 2; i += 1) {
    const value = await probe();
    if (value) return value;
    await sleep(500);
  }
  assert.fail(`timed out waiting for ${label}`);
}

test("syslog: allowlisted ingestion over UDP and TCP, parsing, search, rate limit, tenant isolation", { skip: !password || !sender }, async () => {
  const admin = await login("smoke-user"), viewer = await login("smoke-viewer"), outsider = await login("smoke-user-other");
  const network = `${sender}/32`;
  // A previous run may have left this network registered; networks cannot overlap, so clear it first.
  for (const token of [admin, outsider]) {
    for (const s of (await call("/syslog/sources", token)).json.sources) {
      if (s.network === network) assert.equal((await call(`/syslog/sources/${s.id}`, token, { method: "DELETE" })).status, 204);
    }
  }
  const receiver = (await call("/syslog/sources", admin)).json.receiver;
  assert.equal(receiver.online, true, "receiver heartbeat");
  await sleep(6000); // let the receiver drop any source removed above

  // Unregistered sender: dropped, never stored.
  await udp([`<11>1 - smoke - - - - unregistered-${run}`]);
  await sleep(2500);
  assert.equal((await search(admin, `unregistered-${run}`)).length, 0);

  // Only admins register; invalid and oversized networks are refused.
  const body = { name: `smoke-${run}`, network };
  assert.equal((await call("/syslog/sources", viewer, { method: "POST", body })).status, 403);
  const tooBig = await call("/syslog/sources", admin, { method: "POST", body: { ...body, network: "10.0.0.0/8" } });
  assert.deepEqual([tooBig.status, tooBig.json.detail.code], [422, "network_too_large"]);
  const created = await call("/syslog/sources", admin, { method: "POST", body });
  assert.equal(created.status, 201);
  const sourceId = created.json.id;
  try {
    // Another organization cannot claim the same or an overlapping network.
    const clash = await call("/syslog/sources", outsider, { method: "POST", body: { name: `clash-${run}`, network } });
    assert.deepEqual([clash.status, clash.json.detail.code], [409, "network_overlaps"]);
    const wider = sender.includes(":") ? `${sender}/120` : `${sender.split(".").slice(0, 3).join(".")}.0/24`;
    const clashWide = await call("/syslog/sources", outsider, { method: "POST", body: { name: `clash-${run}`, network: wider } });
    assert.equal(clashWide.status === 409 || clashWide.status === 422, true);

    // UDP, RFC 5424 with structured data. The receiver refreshes its source list every 5 s.
    const marker = `udp-${run}`;
    const found = await until(async () => {
      await udp([`<165>1 2026-12-06T10:14:15Z fw01.lab sshd 8710 ID47 [ex@32473 iut="3"] Failed password ${marker}`]);
      return (await search(admin, marker))[0];
    }, "first UDP message");
    assert.equal(found.format, "rfc5424");
    assert.deepEqual([found.facility, found.severity, found.hostname, found.app, found.procid, found.msgid], [20, 5, "fw01.lab", "sshd", "8710", "ID47"]);
    assert.equal(found.transport, "udp");
    assert.equal(found.sender, sender);
    assert.equal(found.source_id, sourceId);
    assert.match(found.message, /^\[ex@32473 iut="3"\] Failed password /);

    // TCP: octet counting and newline framing in one stream, RFC 3164 and markup/control characters.
    const one = `<34>Oct 11 22:14:15 core-sw su[123]: 'su root' failed tcp1-${run}`;
    const two = `<11>evil\u001b[31m<script>alert(1)</script> tcp2-${run}`;
    await tcp(`${Buffer.byteLength(one)} ${one}${two}\n`);
    const [first] = await until(async () => {
      const rows = await search(admin, `tcp1-${run}`);
      return rows.length ? rows : null;
    }, "TCP octet-counted message");
    assert.deepEqual([first.format, first.hostname, first.app, first.procid, first.severity, first.transport], ["rfc3164", "core-sw", "su", "123", 2, "tcp"]);
    const [second] = await until(async () => {
      const rows = await search(admin, `tcp2-${run}`);
      return rows.length ? rows : null;
    }, "TCP newline-framed message");
    assert.ok(second.message.includes("<script>alert(1)</script>"), "stored as data");
    assert.ok(!/[\u0000-\u0008\u000a-\u001f]/.test(second.message), "control characters removed");
    assert.equal(second.severity, 3);

    // Arrival order is kept: a batch of messages reads newest first, exactly reversed.
    await tcp(Array.from({ length: 5 }, (_, i) => `<13>order-${run}-${i}\n`).join(""));
    const ordered = await until(async () => {
      const rows = await search(admin, `order-${run}-`);
      return rows.length === 5 ? rows : null;
    }, "ordered batch");
    assert.deepEqual(ordered.map((m) => m.message.slice(-1)), ["4", "3", "2", "1", "0"]);

    // Filters: severity is a ceiling; LIKE wildcards in the query are literal.
    assert.equal((await search(admin, marker, "&severity=3")).length, 0);
    assert.ok((await search(admin, marker, "&severity=5")).length >= 1);
    assert.ok((await search(admin, `tcp2-${run}`, `&source_id=${sourceId}`)).length === 1);
    assert.equal((await search(admin, "%_%")).length, 0);
    const page = (await call("/syslog/messages?limit=1", admin)).json;
    assert.equal(page.messages.length, 1);
    assert.ok(page.next_before);
    assert.ok(page.last_24h.reduce((a, b) => a + b, 0) >= 3);

    // Viewers read; another organization sees nothing and cannot touch the source.
    assert.ok((await search(viewer, marker)).length >= 1);
    assert.equal((await search(outsider, marker)).length, 0);
    assert.equal((await call(`/syslog/sources/${sourceId}`, outsider, { method: "PATCH", body: { enabled: false } })).status, 404);
    assert.equal((await call(`/syslog/sources/${sourceId}`, outsider, { method: "DELETE" })).status, 404);
    assert.equal((await call(`/syslog/sources/${sourceId}`, viewer, { method: "DELETE" })).status, 403);

    // Attack map: a FortiGate IPS line from a public address is counted by the analyzer. CI has no GeoIP database,
    // so the event is counted under the country the firewall wrote and is not drawn as a point.
    await udp([`<185>devname="fgt-${run}" logid="0419016384" type="utm" subtype="ips" level="alert" severity="critical" srcip=185.220.1.9 srccountry="Germany" dstip=10.0.0.5 dstport=22 attack="SSH.Brute.Force" msg="geo-${run}"`]);
    const geo = await until(async () => {
      const feed = (await call("/siem/geo?hours=24", admin)).json;
      return feed.countries.some((c) => c.country === "Germany" && c.critical >= 1) ? feed : null;
    }, "attack on the map");
    assert.equal(geo.geoip, null);
    assert.equal(geo.home.name, "Tashkent");
    assert.ok(geo.totals.critical >= 1 && geo.totals.unlocated >= 1);
    assert.ok(!(await call("/siem/geo?hours=24", outsider)).json.countries.some((c) => c.country === "Germany"));
    assert.equal((await call("/siem/geo?hours=0", admin)).status, 422);

    // Rate limit: a burst well above the bucket is cut, and the cut is counted rather than hidden.
    // Paced in chunks of 100: a single burst of UDP can overflow the kernel socket buffer before the receiver
    // reads it, and then too few datagrams arrive to exceed the bucket. ~1 s for 1 200 messages stays far
    // above the limit (burst 500 + 50/s) while every datagram is actually delivered.
    for (let chunk = 0; chunk < 12; chunk += 1) {
      await udp(Array.from({ length: 100 }, (_, i) => `<14>flood-${run}-${chunk * 100 + i}`));
      await sleep(80);
    }
    const flooded = await until(async () => {
      const s = (await call("/syslog/sources", admin)).json.sources.find((x) => x.id === sourceId);
      return s && s.dropped > 0 ? s : null;
    }, "dropped counter", 15);
    assert.ok(flooded.received >= 3);
    assert.equal(flooded.last_sender, sender);
    const stored = (await call(`/syslog/messages?q=${encodeURIComponent(`flood-${run}-`)}&limit=500`, admin)).json.messages.length;
    assert.ok(stored < 1200, `stored ${stored} of 1200`);

    // Disabled: nothing more is stored.
    assert.equal((await call(`/syslog/sources/${sourceId}`, admin, { method: "PATCH", body: { enabled: false } })).status, 200);
    await sleep(7000);
    await udp([`<11>after-disable-${run}`]);
    await sleep(2500);
    assert.equal((await search(admin, `after-disable-${run}`)).length, 0);

    // Audit trail.
    const log = (await call(`/activity?limit=200&category=syslog`, admin)).json.events;
    assert.ok(log.some((e) => e.action === "source.created" && e.message.includes(`smoke-${run}`)));
    assert.ok(log.some((e) => e.action === "source.disabled"));
  } finally {
    assert.equal((await call(`/syslog/sources/${sourceId}`, admin, { method: "DELETE" })).status, 204);
  }
  assert.equal((await call(`/syslog/sources/${sourceId}`, admin, { method: "DELETE" })).status, 404);
  // Messages already received stay until retention removes them.
  assert.ok((await search(admin, `tcp1-${run}`)).length === 1);
});
