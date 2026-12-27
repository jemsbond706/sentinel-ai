import type { Panel } from "./types";

export const GAP = 8;
/** Shortest grid row that keeps a chart and 13 px text readable. Below it the board splits into pages. */
export const MIN_ROW = 22;

export const rowsOf = (panels: Panel[]) => Math.max(0, ...panels.map((p) => p.y + p.h));

/**
 * Splits a dashboard into screens. Rows are cut only where no panel crosses the line, so nothing is ever clipped:
 * a small screen shows the same panels on more pages instead of shrinking them.
 */
export function paginate(panels: Panel[], height: number, scale = 1): Panel[][] {
  const total = rowsOf(panels);
  if (!total) return [panels];
  const capacity = Math.max(Math.floor((height + GAP) / (MIN_ROW * scale + GAP * .4)), 1);
  if (total <= capacity) return [panels];
  const cuts = Array.from({ length: total + 1 }, (_, y) => y).filter((y) => !panels.some((p) => p.y < y && p.y + p.h > y));
  const pages: Panel[][] = [];
  let from = 0;
  while (from < total) {
    const to = cuts.filter((y) => y > from && y - from <= capacity).at(-1) ?? cuts.find((y) => y > from) ?? total;
    const page = panels.filter((p) => p.y >= from && p.y + p.h <= to).map((p) => ({ ...p, y: p.y - from }));
    if (page.length) pages.push(page);
    from = to;
  }
  return pages;
}

const hit = (a: Panel, b: Panel) => a.id !== b.id && a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

/** After a move: the moved panel keeps its place, whatever it covers goes below it, then gaps close upwards. */
export function settle(panels: Panel[], movedId?: string): Panel[] {
  const order = [...panels].sort((a, b) => a.y - b.y || (a.id === movedId ? -1 : b.id === movedId ? 1 : 0) || a.x - b.x);
  const placed: Panel[] = [];
  const moved = panels.find((p) => p.id === movedId);
  if (moved) placed.push(moved);
  for (const panel of order) {
    if (panel.id === movedId) continue;
    let next = panel, clash: Panel | undefined;
    while ((clash = placed.find((p) => hit(p, next)))) next = { ...next, y: clash.y + clash.h };
    placed.push(next);
  }
  const done: Panel[] = [];
  for (const panel of placed.sort((a, b) => a.y - b.y || a.x - b.x)) {
    let y = panel.y;
    while (y > 0 && !done.some((p) => hit(p, { ...panel, y: y - 1 }))) y--;
    done.push(y === panel.y ? panel : { ...panel, y });
  }
  return panels.map((p) => done.find((d) => d.id === p.id)!);
}
