import { live } from "./live-copy";
import type { Locale } from "./messages";

export function Notice({ locale, query }: {
  locale: Locale; query: Record<string, string | string[] | undefined>;
}) {
  const t = live[locale];
  const code = typeof query.code === "string" ? t.codes[query.code] : undefined;
  if (query.result === "saved") return <p className="notice good" role="status">{t.saved}</p>;
  if (query.result === "limited") return <p className="notice error" role="alert">{t.limited}</p>;
  if (query.result === "error") return <p className="notice error" role="alert">{code ?? t.failed}</p>;
  return null;
}
