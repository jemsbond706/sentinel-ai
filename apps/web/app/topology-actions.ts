"use server";

import { inventoryRequest, requestOrigin } from "./session";

/** Map edits made in the browser. Each returns whether the API accepted it; the API checks the admin role. */
async function send(path: string, method: string, body?: unknown): Promise<boolean> {
  if (!(await requestOrigin())) return false;
  const response = await inventoryRequest(path, {
    method,
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return Boolean(response?.ok);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const finite = (n: number) => Number.isFinite(n) && Math.abs(n) <= 100000;

export async function saveLayout(positions: { asset_id: string; x: number; y: number }[]) {
  const clean = positions.filter((p) => UUID.test(p.asset_id) && finite(p.x) && finite(p.y)).slice(0, 500)
    .map((p) => ({ asset_id: p.asset_id, x: Math.round(p.x), y: Math.round(p.y) }));
  return clean.length ? send("/topology/layout", "PUT", { positions: clean }) : true;
}

export async function resetLayout() {
  return send("/topology/layout", "DELETE");
}

export async function addLink(source: string, target: string) {
  if (!UUID.test(source) || !UUID.test(target) || source === target) return false;
  return send("/topology/links", "POST", { source, target });
}

export async function removeLink(source: string, target: string) {
  if (!UUID.test(source) || !UUID.test(target)) return false;
  return send("/topology/links/remove", "POST", { source, target });
}

export async function restoreLinks() {
  return send("/topology/links/restore", "POST");
}
