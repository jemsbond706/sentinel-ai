import type { ReactNode } from "react";
import type { Locale } from "../messages";

// Native links also work in a new tab. No private filter parameters in the URL.
export function ScopedLink({ locale, target, reference, children, className, alertId, onSelect }: {
  locale: Locale; target: "siem" | "assets" | "incidents" | "monitoring"; reference?: string;
  children: ReactNode; onSelect?: () => void; className?: string; alertId?: string;
}) {
  const query = reference && /^[a-zA-Z0-9_-]{39,460}$/.test(reference) ? "?ref=" + reference
    : target === "siem" ? "?family=attack" : "";
  const url = "/" + locale + "/" + target + query + (target === "incidents" ? "#new" : "");
  return <a href={url} className={className} data-notification-id={alertId} aria-haspopup={onSelect ? "dialog" : undefined}
    onClick={onSelect ? (event) => {
      if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      onSelect();
    } : undefined}>{children}</a>;
}
