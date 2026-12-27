import type { Locale } from "../messages";

const lang: Record<Locale, string> = { uz: "uz-Latn-UZ", ru: "ru-RU", en: "en-GB" };

/** 12 486 → "12.5k" in tight places; the full figure is in the tooltip and the table. */
export function short(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  const size = Math.abs(value);
  if (size >= 1e9) return `${+(value / 1e9).toFixed(digits)}G`;
  if (size >= 1e6) return `${+(value / 1e6).toFixed(digits)}M`;
  if (size >= 1e4) return `${+(value / 1e3).toFixed(digits)}k`;
  return String(Number.isInteger(value) ? value : +value.toFixed(value < 10 ? 2 : 1));
}
export const full = (value: number | null | undefined) =>
  value === null || value === undefined ? "—" : value.toLocaleString("en-US", { maximumFractionDigits: 2 }).replaceAll(",", " ");

/** Network rates and sizes in the units operators use. */
export function withUnit(value: number | null | undefined, unit: string | undefined): string {
  if (value === null || value === undefined) return "—";
  if (unit === "bps") return `${short(value)}bit/s`.replace("kbit", " kbit").replace("Mbit", " Mbit").replace("Gbit", " Gbit").replace(/(\d)bit/, "$1 bit");
  if (unit === "bytes") { let v = value, i = 0; while (v >= 1024 && i < 4) { v /= 1024; i++; } return `${v.toFixed(v < 10 && i ? 1 : 0)} ${["B", "KB", "MB", "GB", "TB"][i]}`; }
  return short(value) + (unit === "%" ? "%" : unit ? ` ${unit}` : "");
}

const pad = (n: number) => String(n).padStart(2, "0");
/** Written out by hand: browsers disagree on Uzbek date formats, and operators need one form everywhere. */
export function when(value: string | number | Date, seconds = false): string {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return `${pad(d.getDate())}.${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}${seconds ? `:${pad(d.getSeconds())}` : ""}`;
}
/** Stored report timestamps are absolute: keep the year and UTC explicit on every workstation. */
export function utcStamp(value: string | null | undefined): string {
  if (!value || !/(?:Z|[+-]\d{2}:\d{2})$/i.test(value)) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "—" : d.toISOString().slice(0, 19).replace("T", " ") + " UTC";
}
export function axisTime(value: number, bucket: number): string {
  const d = new Date(value);
  const clock = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return bucket >= 86400 ? `${pad(d.getDate())}.${pad(d.getMonth() + 1)}` : d.getHours() === 0 && d.getMinutes() === 0 ? `${pad(d.getDate())}.${pad(d.getMonth() + 1)}` : clock;
}
const unit: Record<Locale, [string, string, string, string]> = { uz: ["soniya", "daq", "soat", "kun"], ru: ["с", "мин", "ч", "дн"], en: ["s", "min", "h", "d"] };
export function span(ms: number, locale: Locale): string {
  const u = unit[locale], s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} ${u[0]}`;
  if (s < 3600) return `${Math.round(s / 60)} ${u[1]}`;
  if (s < 172800) return `${Math.round(s / 3600)} ${u[2]}`;
  return `${Math.round(s / 86400)} ${u[3]}`;
}
export const localeTag = (locale: Locale) => lang[locale];
