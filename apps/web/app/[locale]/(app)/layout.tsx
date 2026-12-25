import { notFound } from "next/navigation";
import type { ReactNode } from "react";
import { isLocale } from "../../messages";
import { AppShell } from "../../shell/AppShell";

/**
 * One shell for every page of the application. It lives in the layout, not in the pages, so the sidebar, the
 * header, the account menu and the notifications stay mounted while a person moves between modules: only the
 * content area changes. Pages must not draw their own shell.
 */
export default async function AppLayout({ children, params }: { children: ReactNode; params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  return <AppShell locale={locale}>{children}</AppShell>;
}
