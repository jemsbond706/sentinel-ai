import type { ReactNode } from "react";
import { AppShell } from "./app-shell";
import { inventoryCopy } from "./inventory";
import { monitoringCopy } from "./monitoring-copy";
import type { Locale } from "./messages";

export function InventoryShell({ locale, area, children, actions }: {
  locale: Locale; area: "assets" | "topology" | "monitoring"; children: ReactNode; actions?: ReactNode;
}) {
  const t = inventoryCopy[locale];
  const title = area === "assets" ? t.title : area === "topology" ? t.topology : monitoringCopy[locale].title;
  const intro = area === "assets" ? t.intro : area === "topology" ? t.topologyIntro : monitoringCopy[locale].intro;
  return <AppShell locale={locale} area={area} title={title} intro={intro} actions={actions}>{children}</AppShell>;
}
