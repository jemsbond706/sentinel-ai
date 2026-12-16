import type { Metadata } from "next";
import { cookies } from "next/headers";
import { notFound } from "next/navigation";
import type { ReactNode } from "react";
import { isLocale, locales } from "../messages";
import { colorScheme, modeCookie, parseMode, parseTheme, themeCookie } from "../preferences";
import "../theme.css";
import "../globals.css";
import "../zones-env.css";

export const metadata: Metadata = { title: "Nazar" };

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export default async function Layout({
  children,
  params,
}: {
  children: ReactNode;
  params: Promise<{ locale: string }>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const store = await cookies();
  const theme = parseTheme(store.get(themeCookie)?.value);
  const mode = parseMode(store.get(modeCookie)?.value);

  return (
    <html lang={locale} data-theme={theme} data-mode={mode} style={{ colorScheme: colorScheme(theme) }} suppressHydrationWarning>
      <body>{children}</body>
    </html>
  );
}
