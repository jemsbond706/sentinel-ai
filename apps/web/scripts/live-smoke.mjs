import assert from "node:assert/strict";
import { createSocket } from "node:dgram";
import test from "node:test";

const api = process.env.API_URL ?? "http://127.0.0.1:8000";
const password = process.env.SMOKE_PASSWORD;
const syslogPort = Number(process.env.SYSLOG_PORT ?? 514);

async function request(path, code, options = {}) {
  const response = await fetch(api + path, { signal: AbortSignal.timeout(8000), ...options });
  const body = response.status === 204 ? null : await response.json();
  assert.equal(response.status, code, `${options.method ?? "GET"} ${path} ${JSON.stringify(body)}`);
  return body;
}

function send(method, token, body) {
  return {
    method,
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  };
}

async function login(username) {
  return (await request("/auth/login", 200, send("POST", "", { username, password }))).access_token;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test("live networks, SNMP secrets, discovery queue, syslog and tenant isolation", { skip: !password }, async () => {
  const admin = await login("smoke-user");
  const other = await login("smoke-user-other");
  const viewer = await login("smoke-viewer");

  for (const [cidr, code] of [["8.8.8.0/24", "public"], ["127.0.0.0/24", "reserved"], ["10.0.0.0/8", "too_large"]]) {
    const body = await request("/networks", 422, send("POST", admin, { name: "x", cidr }));
    assert.equal(body.detail.code, code);
  }
  await request("/networks", 403, send("POST", viewer, { name: "v", cidr: "10.250.1.0/24" }));
  const network = await request("/networks", 201, send("POST", admin, { name: "CI lab", cidr: "10.250.0.0/24" }));
  await request("/networks", 409, send("POST", admin, { name: "dup", cidr: "10.250.0.0/24" }));
  assert.ok((await request("/networks", 200, send("GET", viewer))).some((row) => row.id === network.id));
  assert.ok(!(await request("/networks", 200, send("GET", other))).some((row) => row.id === network.id));

  const profile = await request("/snmp-profiles", 201, send("POST", admin, {
    name: "ci-v3", version: "v3", username: "ci", auth_protocol: "SHA-256",
    auth_key: "ci-auth-secret", priv_protocol: "AES-128", priv_key: "ci-priv-secret",
  }));
  const profiles = await request("/snmp-profiles", 200, send("GET", admin));
  assert.equal(profiles.secrets_ready, true);
  assert.ok(!JSON.stringify(profiles).includes("ci-auth-secret"));

  const asset = await request("/assets", 201, send("POST", admin, { name: "ci-syslog-device", address: "10.250.0.5", kind: "router" }));
  const outside = await request("/assets", 201, send("POST", admin, { name: "outside", address: "10.249.0.5", kind: "server" }));
  assert.equal((await request(`/assets/${outside.id}/monitoring`, 422, send("PUT", admin, { live: true }))).detail.code, "outside");
  await request(`/assets/${asset.id}/monitoring`, 403, send("PUT", viewer, { live: true }));
  await request(`/assets/${asset.id}/monitoring`, 404, send("GET", other));
  const configured = await request(`/assets/${asset.id}/monitoring`, 200, send("PUT", admin, {
    live: true, check_icmp: true, tcp_ports: [443, 22, 443], snmp_profile_id: profile.id, syslog_enabled: true,
  }));
  assert.deepEqual(configured.tcp_ports, [22, 443]);
  assert.equal(configured.in_scope, true);

  await request("/discovery/jobs", 422, send("POST", admin, { cidr: "10.249.0.0/24" }));
  const job = await request("/discovery/jobs", 202, send("POST", admin, { cidr: "10.250.0.0/30", tcp_ports: [22] }));
  let finished;
  for (let attempt = 0; attempt < 40 && !finished; attempt += 1) {
    const state = await request(`/discovery/jobs/${job.job_id}`, 200, send("GET", admin));
    if (state.status === "done" || state.status === "failed") finished = state;
    else await sleep(500);
  }
  assert.equal(finished?.status, "done");
  assert.equal(finished.scanned, 2);
  await request(`/discovery/jobs/${job.job_id}`, 404, send("GET", other));

  // Syslog arrives through Docker NAT, so the receiver matches the unique hostname.
  const socket = createSocket("udp4");
  const marker = `ci-${Date.now()}`;
  const message = `<187>Dec 15 10:00:00 ci-syslog-device app: ${marker}`;
  let stored;
  for (let attempt = 0; attempt < 40 && !stored; attempt += 1) {
    await new Promise((resolve) => socket.send(message, syslogPort, "127.0.0.1", resolve));
    await sleep(1000);
    stored = (await request(`/logs?q=${marker}`, 200, send("GET", viewer))).find((log) => log.asset_id === asset.id);
  }
  socket.close();
  assert.equal(stored?.severity, 3);
  assert.equal((await request(`/logs?q=${marker}`, 200, send("GET", other))).length, 0);
  const overview = await request("/overview", 200, send("GET", admin));
  assert.equal(overview.services.syslog.online, true);
  assert.equal(overview.services.collector.online, true);

  await request(`/networks/${network.id}`, 204, send("DELETE", admin));
  assert.equal((await request(`/assets/${asset.id}/monitoring`, 200, send("GET", admin))).live, false);
  await request(`/assets/${asset.id}`, 204, send("DELETE", admin));
  await request(`/assets/${outside.id}`, 204, send("DELETE", admin));
  await request(`/snmp-profiles/${profile.id}`, 204, send("DELETE", admin));
});
