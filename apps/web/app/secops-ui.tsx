import type { ReactNode } from "react";
import type { Locale } from "./messages";
import { secopsCopy, type SecopsCode, type Severity } from "./secops-copy";

export function SeverityChip({ locale, severity }: { locale: Locale; severity: Severity }) {
  return <span className={`chip sev sev-${severity}`}>{secopsCopy[locale].severity[severity]}</span>;
}

export function Kpis({ items }: { items: { label: string; value: ReactNode; tone?: Severity | "ok" | "muted" }[] }) {
  return (
    <dl className="sec-kpis">
      {items.map((item) => (
        <div key={item.label} className={`sec-kpi ${item.tone ? `tone-${item.tone}` : ""}`}>
          <dt>{item.label}</dt><dd>{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Result({ locale, code }: { locale: Locale; code: SecopsCode | null }) {
  if (!code) return null;
  const ok = code === "saved" || code === "duplicate";
  return <p className={ok ? "panel" : "error"} role={ok ? "status" : "alert"}>{secopsCopy[locale].results[code]}</p>;
}

export const formatWhen = (locale: Locale) => {
  const format = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
  return (value: string) => `${format.format(new Date(value))} UTC`;
};

/** A create form folded into a panel above the list: one click opens it, and it opens by itself when there
 * is nothing listed yet, when the header button asked for it (?new=1) or when the last attempt failed. */
export function CreatePanel({ title, open, children }: { title: string; open: boolean; children: ReactNode }) {
  return (
    <details className="panel inventory-panel create-panel" id="new" open={open}>
      <summary><span className="plus" aria-hidden="true">+</span><span>{title}</span></summary>
      <div className="create-body">{children}</div>
    </details>
  );
}
