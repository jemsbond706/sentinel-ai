import type { MonitoringCopy } from "../monitoring-copy";
import type { pageWindow } from "./model";
import styles from "./monitoring.module.css";

export function Pager({ label, t, range, onPage }: {
  label: string;
  t: MonitoringCopy;
  range: ReturnType<typeof pageWindow>;
  onPage: (page: number) => void;
}) {
  const { page, pages, start, end, total } = range;
  if (pages <= 1) return null;
  const c = t.center.pager;
  return (
    <nav className={styles.pager} aria-label={label}>
      <button type="button" className="btn small" disabled={page === 1} onClick={() => onPage(page - 1)}>{c.previous}</button>
      <span className="small" role="status">{c.page} {page}/{pages} · {start + 1}–{end} / {total}</span>
      <button type="button" className="btn small" disabled={page === pages} onClick={() => onPage(page + 1)}>{c.next}</button>
    </nav>
  );
}
