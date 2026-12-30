import { homeCopy } from "../home-copy";
import { inventoryCopy } from "../inventory";
import type { Locale } from "../messages";
import { monitoringCopy } from "../monitoring-copy";
import type { Mode } from "../preferences";
import { copy } from "../ui-copy";
import { mainLabel } from "./main-nav";
import type { NavId } from "./nav";

/** Navigation labels for one locale and mode; shared by the shell and by pages that link to other modules. */
export function navLabels(locale: Locale, mode: Mode): Record<NavId, string> {
  const t = copy[locale];
  const h = homeCopy[locale];
  return {
    discover: mainLabel(locale, "discover")!, connections: mainLabel(locale, "connections")!, access: mainLabel(locale, "access")!,
    overview: h.home, alerts: h.sections.alerts.title, status: h.sections.status.title, security: h.sections.security.title,
    operations: h.sections.operations.title, blue: h.sections.blue.title, red: h.sections.red.title, ai: h.sections.ai.title,
    monitoring: monitoringCopy[locale].title,
    assets: mode === "easy" ? t.nav.devices : inventoryCopy[locale].title,
    topology: inventoryCopy[locale].topology,
    siem: t.nav.siem, features: t.nav.features, socConsole: t.nav.socConsole, defense: t.nav.defense, incidents: t.nav.incidents, hunting: t.nav.hunting, mitre: t.nav.mitre, logs: t.nav.logs,
    vulns: t.nav.vulns, playbooks: t.nav.playbooks, dashboards: mainLabel(locale, "dashboards")!, syslog: t.nav.syslog, configs: t.nav.configs,
    kb: t.nav.kb, knowledge: t.nav.knowledge, aiModels: t.nav.aiModels, pentest: t.nav.pentest, aiShield: t.nav.aiShield,
    learning: t.nav.learning, lab: t.nav.lab, agents: t.nav.agents, scope: t.nav.scope, webscan: t.nav.webscan, integrations: t.nav.integrations,
    systems: t.nav.systems, platform: t.nav.platform, collectors: t.nav.collectors,
    threatMap: t.nav.threatMap, aiDefense: t.nav.aiDefense, aiEvents: t.nav.aiEvents, aiAssets: t.nav.aiAssets, soar: t.nav.soar, malware: t.nav.malware, assessment: t.nav.assessment, controlAudit: t.nav.controlAudit, redteamAi: t.nav.redteamAi, aiRedteam: t.nav.aiRedteam,
  };
}
