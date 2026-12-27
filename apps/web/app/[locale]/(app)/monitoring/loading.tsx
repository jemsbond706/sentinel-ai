import styles from "../../../monitoring/monitoring.module.css";

/** Loading is its own state: a neutral skeleton in the order of the page, never an empty result or an error. */
export default function Loading() {
  return (
    <div className={styles.skeleton} role="status" aria-busy="true" aria-label="…" data-testid="mon-loading">
      <div className={styles.skeletonLine} />
      <div className={styles.skeletonBlock} />
      <div className={styles.skeletonBlock} />
    </div>
  );
}
