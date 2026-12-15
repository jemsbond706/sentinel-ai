import Link from "next/link";
import { locales, messages, type Locale } from "./messages";

/** Nazar mark: an open eye ("nazar" is gaze, watchful attention) inside a shield-like ring. */
export function NazarMark() {
  return (
    <svg className="nazar-mark" viewBox="0 0 32 32" aria-hidden="true" focusable="false">
      <circle cx="16" cy="16" r="14.5" fill="none" stroke="currentColor" strokeWidth="1.5" opacity=".55" />
      <path d="M4.5 16C8 10.2 11.8 7.8 16 7.8S24 10.2 27.5 16C24 21.8 20.2 24.2 16 24.2S8 21.8 4.5 16Z" fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
      <circle cx="16" cy="16" r="4.6" fill="currentColor" />
      <circle cx="17.6" cy="14.4" r="1.3" fill="var(--bg, #000)" />
    </svg>
  );
}

export function Brand() {
  return (
    <span className="brand">
      <span className="mark" aria-hidden="true"><NazarMark /></span>
      Nazar
    </span>
  );
}

const languageNames: Record<Locale, string> = { uz: "O‘zbekcha", ru: "Русский", en: "English" };

export function LanguageSwitch({ locale, path = "" }: { locale: Locale; path?: string }) {
  return (
    <nav className="languages" aria-label={messages[locale].language}>
      {locales.map((language) => (
        <Link
          key={language}
          href={`/${language}${path}`}
          hrefLang={language}
          lang={language}
          aria-current={locale === language ? "page" : undefined}
        >
          {languageNames[language]}
        </Link>
      ))}
    </nav>
  );
}
