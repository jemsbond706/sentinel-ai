import type { ReactNode } from "react";
import { inventoryCopy } from "./inventory";
import { monitoringCopy } from "./monitoring-copy";
import type { Locale } from "./messages";
import { AppShell } from "./shell/AppShell";

/** Page frame for the operational workspaces (inventory, topology, monitoring). The shell owns navigation. */
export function InventoryShell({ locale, area, children }: {
  locale: Locale; area: "assets" | "topology" | "monitoring"; children: ReactNode;
}) {
  const t = inventoryCopy[locale];
  const monitoring = monitoringCopy[locale];
  return (
    <AppShell locale={locale}>
      <div className="inventory">
        <header className="page-head">
          <div>
            <h1>{area === "assets" ? t.title : area === "topology" ? t.topology : monitoring.title}</h1>
            <p className="muted">{area === "monitoring" ? {
              uz: "Simulyatsiya ma’lumotlari alohida belgilangan.",
              ru: "Смоделированные данные помечены отдельно.",
              en: "Simulated data is marked separately.",
            }[locale] : t.demo}</p>
          </div>
        </header>
        {children}
      </div>
    </AppShell>
  );
}
