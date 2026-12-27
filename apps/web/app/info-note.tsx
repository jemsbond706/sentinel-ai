import type { ReactNode } from "react";
import type { Locale } from "./messages";

const label: Record<Locale, string> = { uz: "Qoidalar va izoh", ru: "Правила и пояснение", en: "Rules and notes" };

/**
 * Background text a person reads once (rules, how-to, limits): folded by default so pages open on what to do,
 * not on paragraphs. The text stays one click away and in the page for screen readers and search.
 */
export function InfoNote({ locale, children, className = "" }: { locale: Locale; children: ReactNode; className?: string }) {
  return (
    <details className={`info-note ${className}`.trim()}>
      <summary><span aria-hidden="true">ⓘ</span> {label[locale]}</summary>
      <div className="info-note-body">{children}</div>
    </details>
  );
}
