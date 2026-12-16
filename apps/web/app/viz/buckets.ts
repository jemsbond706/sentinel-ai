export type Series = { key: string; label: string; tone: "critical" | "high" | "medium" | "info" | "muted" | "accent" };
export type Bucket = { at: string; values: Record<string, number> };

/** Fills the last `hours` whole hours (UTC) from sparse API rows; rows outside the window are dropped. */
export function lastHours(rows: { at: string; values: Record<string, number> }[], hours: number, now = Date.now()): Bucket[] {
  const end = Math.floor(now / 3_600_000) * 3_600_000;
  const byHour = new Map(rows.map((r) => [Math.floor(new Date(r.at).getTime() / 3_600_000) * 3_600_000, r.values]));
  return Array.from({ length: hours }, (_, i) => {
    const at = end - (hours - 1 - i) * 3_600_000;
    return { at: new Date(at).toISOString(), values: byHour.get(at) ?? {} };
  });
}

