import type { ReactNode } from "react";
import type { Loaded } from "../api";
import type { Locale } from "../messages";
import { copy } from "../ui-copy";

export type DataKind = "live" | "synthetic" | "demo" | "unavailable" | "planned";
export type WidgetState = Loaded<unknown>["state"] | "empty" | "partial" | "stale";

export function formatTime(value: number | string | null | undefined, locale: Locale) {
  if (value === null || value === undefined) return "—";
  const format = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "medium", timeZone: "UTC" });
  return format.format(new Date(value)) + " UTC";
}

export function StateNote({ locale, state }: { locale: Locale; state: WidgetState }) {
  const t = copy[locale].states;
  if (state === "ok") return null;
  const text = t[state];
  return (
    <p className={`state-note ${state}`} role={state === "error" || state === "offline" ? "alert" : "status"}>
      <span aria-hidden="true">{state === "empty" ? "○" : state === "stale" || state === "partial" ? "◐" : "!"}</span>
      {text}
    </p>
  );
}

/** A dashboard panel. Every panel states what its data is (kind), where it came from (source) and when. */
export function Widget({ locale, title, kind, source, at, span = 4, state = "ok", id, note, actions, children }: {
  locale: Locale; title: string; kind: DataKind; source?: string; at?: number | string | null;
  span?: 3 | 4 | 5 | 6 | 8 | 12; state?: WidgetState; id?: string; note?: string; actions?: ReactNode; children?: ReactNode;
}) {
  const t = copy[locale].states;
  const showBody = state === "ok" || state === "partial" || state === "stale";
  return (
    <section className={`widget span-${span} kind-${kind}`} id={id} aria-labelledby={id ? `${id}-title` : undefined}>
      <header>
        <h2 id={id ? `${id}-title` : undefined}>{title}</h2>
        <span className={`chip ${kind}`}>{t.kind[kind]}</span>
        {actions}
      </header>
      {state !== "ok" && <StateNote locale={locale} state={state} />}
      {showBody && children}
      {note && <p className="muted small">{note}</p>}
      {(source || at) && kind !== "unavailable" && kind !== "planned" && (
        <footer>{source && <span>{t.source}: {source}</span>}{at ? <span>{t.updated} {formatTime(at, locale)}</span> : null}</footer>
      )}
    </section>
  );
}

/** Honest placeholder for capabilities that have no backend yet. Never shows numbers. */
export function Unavailable({ locale, title, why, needs, span = 4, kind = "planned" }: {
  locale: Locale; title: string; why: string; needs?: string; span?: 3 | 4 | 5 | 6 | 8 | 12; kind?: "planned" | "unavailable";
}) {
  const t = copy[locale].states;
  return (
    <Widget locale={locale} title={title} kind={kind} span={span}>
      <p className="unavailable-body"><span aria-hidden="true">∅</span>{why}</p>
      {needs && <p className="muted small">{t.requires}: {needs}</p>}
    </Widget>
  );
}

export function Kpi({ label, value, hint, tone = "neutral", kind = "live" }: {
  label: string; value: ReactNode; hint?: string; tone?: "neutral" | "healthy" | "critical" | "high" | "medium" | "muted"; kind?: DataKind;
}) {
  return (
    <div className={`kpi tone-${tone} kind-${kind}`}>
      <dt>{label}</dt>
      {/* Words ("Disabled", "Выключено") get a smaller face than numbers so long translations never overflow the tile. */}
      <dd><span className={typeof value === "string" && /\p{L}{4,}/u.test(value) ? "kpi-value kpi-word" : "kpi-value"}>{value}</span>{hint && <span className="kpi-hint">{hint}</span>}</dd>
    </div>
  );
}
