// Shape check of `GET /monitoring/alerts`. Pure (no server imports), so node tests can import it directly.

export type AlertRow = {
  id: string; asset_id: string | null; device_name: string;
  opened_at: string; acknowledged_at: string | null; resolved_at: string | null;
};

// The asset link is set to null when a device is deleted. A missing
// acknowledgement or resolution field is malformed, not an open alert.
const validTime = (value: unknown) => {
  if (typeof value !== "string" || !/^(?!0000)\d{4}-\d\d-\d\d[T ](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d)?$/i.test(value)) return false;
  const day = new Date(value.slice(0, 10) + "T00:00:00Z");
  return Number.isFinite(Date.parse(value)) && Number.isFinite(day.valueOf()) && day.toISOString().startsWith(value.slice(0, 10));
};
const optionalTime = (value: unknown) => value === null || validTime(value);
const uuid = (value: unknown) => typeof value === "string" && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value);

export const isAlertRow = (row: unknown): row is AlertRow => {
  if (typeof row !== "object" || row === null || Array.isArray(row)) return false;
  const item = row as Record<string, unknown>;
  return uuid(item.id) && (item.asset_id === null || uuid(item.asset_id)) && typeof item.device_name === "string"
    && validTime(item.opened_at) && optionalTime(item.acknowledged_at) && optionalTime(item.resolved_at);
};

/**
 * The alert list, or null when the answer is not one. An empty list is a real "no alerts". A list that holds
 * anything that is not an alert (`[null]`, a number, a row without its fields) is unusable as a whole: dropping
 * the bad rows would report fewer alerts than exist, or none at all, as if that were confirmed.
 */
export function alertRows(data: unknown): AlertRow[] | null {
  return Array.isArray(data) && data.every(isAlertRow) ? data : null;
}

/** The record still has an audit trail if the asset was deleted. */
export function alertTarget(row: Pick<AlertRow, "id" | "asset_id">) {
  return row.asset_id ? { target: "assets", id: row.asset_id } as const : { target: "monitoring", id: row.id } as const;
}

/** Keep the original order. The caller that calculates coverage still has the raw page length. */
export function openAlerts(rows: AlertRow[]): AlertRow[] {
  const seen = new Set<string>();
  return rows.filter((row) => {
    const id = row.id.toLowerCase();
    if (seen.has(id)) return false;
    seen.add(id);
    return !row.resolved_at;
  });
}
