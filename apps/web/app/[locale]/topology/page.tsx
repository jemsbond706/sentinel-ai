import { references } from "../../monitoring/navigation";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../messages";
import { inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { topologyCopy } from "../../topology-copy";
import { TopologyMap, type MapData } from "../../topology-map";

/** Network map: real devices drawn from their addresses, problems on the map, details on both sides. */
export default async function Topology({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = topologyCopy[locale];
  const response = await inventoryRequest("/topology");
  if (!response || response.status === 401) redirect(`/${locale}/sign-in`);
  const data: MapData | null = response.ok ? await response.json() : null;
  const alerts = data?.nodes.flatMap((node) => node.problems.filter((p) => p.kind === "alert").map((p) => p.id ?? null));
  const alertRefs = await references("monitoring", alerts ?? []);
  return (
    <AppShell locale={locale}>
      <header className="page-head topo-head">
        <div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div>
      </header>
      {data ? <TopologyMap alertRefs={alertRefs} locale={locale} data={data} /> : <p className="panel error" role="alert">{t.tools.failed}</p>}
    </AppShell>
  );
}
