import type { Locale } from "./messages";
import type { IconName } from "./shell/Icon";
import type { NavId } from "./shell/nav";
import { zoneOfPath, type ZoneId } from "./zones";

/**
 * The four independent workspaces and the menu of each. A menu entry opens a page of its own, a ready dashboard,
 * a prepared Discover question, or an honest "not connected yet" topic page. Pages that several workspaces use
 * carry `?ws=`, so the address says which workspace a person is in and a link opens the same one for a colleague.
 */
export type WorkspaceId = ZoneId;
export const workspaceIds: WorkspaceId[] = ["system", "blue", "red", "ai"];
export const isWorkspace = (value: unknown): value is WorkspaceId => workspaceIds.includes(value as WorkspaceId);
export const workspaceCookie = "nazar_ws";

export type Words3 = [uz: string, ru: string, en: string];
const at: Record<Locale, 0 | 1 | 2> = { uz: 0, ru: 1, en: 2 };
export const say = (words: Words3, locale: Locale) => words[at[locale]];

/** `nav` ties the entry to feature switches and role rights; `module` names the right when there is no `nav`. */
export type MenuItem = { id: string; icon: IconName; label: Words3; href: string; nav?: NavId; module?: string; operator?: boolean };
export type MenuGroup = { id: string; label: Words3; items: MenuItem[] };

const m = (id: string, icon: IconName, label: Words3 | string, href: string, extra: Partial<MenuItem> = {}): MenuItem =>
  ({ id, icon, label: typeof label === "string" ? [label, label, label] : label, href, ...extra });
const tpl = (key: string) => `/dashboards/tpl:${key}`;
const ask = (ds: string, q = "") => `/discover?ds=${ds}${q ? `&q=${encodeURIComponent(q)}` : ""}`;
const G: Record<string, Words3> = {
  infra: ["Infratuzilma", "Инфраструктура", "Infrastructure"], platform: ["Platforma", "Платформа", "Platform"], room: ["Data Center", "ЦОД", "Data center"],
  collect: ["Yig‘ish", "Сбор данных", "Collection"], logs: ["Loglar va o‘zgarishlar", "Журналы и изменения", "Logs and changes"], act: ["Boshqaruv", "Управление", "Management"],
  watch: ["Kuzatuv", "Наблюдение", "Monitoring"], analyse: ["Tahlil", "Анализ", "Analysis"], detect: ["Aniqlash", "Обнаружение", "Detection"], respond: ["Javob choralari", "Реагирование", "Response"], learn: ["Bilim", "Знания", "Knowledge"],
  scope: ["Reja va ruxsat", "План и допуск", "Plan and authorization"], findings: ["Topilmalar", "Находки", "Findings"], checks: ["Tekshiruv hisobotlari", "Отчёты проверок", "Check reports"], fix: ["Tuzatish", "Устранение", "Remediation"],
  models: ["Modellar", "Модели", "Models"], use: ["Foydalanish", "Использование", "Usage"], guard: ["Himoya va audit", "Защита и аудит", "Protection and audit"],
};
const reports = m("reports", "bars", ["Hisobotlar", "Отчёты", "Reports"], "/reports", { module: "dashboards" });
const integrations = m("integrations", "network", ["Integratsiyalar", "Интеграции", "Integrations"], "/connections", { nav: "connections" });
const settings = m("settings", "gear", ["Sozlamalar", "Настройки", "Settings"], "/settings");

const board = (path: string) => m("dashboards", "bars", "Dashboards", path, { nav: "dashboards" });
const library = m("library", "grid", ["Barcha dashboardlar", "Все дашборды", "All dashboards"], "/dashboards", { nav: "dashboards" });
const discover = m("discover", "search", "Discover", "/discover", { nav: "discover" });

/** `top` is the everyday list; `groups` are folded below it and hold everything else, so no page is ever lost. */
export const menus: Record<WorkspaceId, { top: MenuItem[]; groups: MenuGroup[]; bottom: MenuItem[] }> = {
  system: {
    top: [m("home", "gauge", ["Umumiy holat", "Общее состояние", "Overview"], "/status?view=details", { nav: "status" }), board("/status"),
      m("devices", "laptop", ["Qurilmalar", "Устройства", "Devices"], "/assets", { nav: "assets" }), m("servers", "database", ["Serverlar", "Серверы", "Servers"], tpl("servers"), { module: "monitoring" }), m("network", "mesh", ["Tarmoq", "Сеть", "Network"], tpl("network"), { module: "monitoring" }),
      m("vpn", "lock", "VPN", tpl("vpn"), { module: "monitoring" }), m("topology", "sitemap", ["Topologiya", "Топология", "Topology"], "/topology", { nav: "topology" }), m("alerts", "bell", ["Alertlar", "Оповещения", "Alerts"], "/alerts", { nav: "alerts" })],
    groups: [
      { id: "platform", label: G.platform, items: [
        m("interfaces", "activity", ["Interfeyslar", "Интерфейсы", "Interfaces"], tpl("interfaces"), { module: "monitoring" }), m("virtual", "layers", ["Virtualizatsiya", "Виртуализация", "Virtualization"], ask("assets", "device.kind:vm"), { module: "assets" }), m("storage", "server", "Storage", tpl("storage"), { module: "monitoring" }),
        m("database", "database", "Database", "/topics/database", { module: "monitoring" }), m("applications", "grid", "Applications", "/systems", { nav: "systems" }),
        m("services", "terminal", "Services", tpl("services"), { module: "monitoring" }), m("containers", "layers", "Containers", tpl("containers"), { module: "monitoring" })] },
      { id: "room", label: G.room, items: [
        m("hardware", "cpu", "Hardware Health", tpl("hardware"), { module: "monitoring" }), m("ups", "bolt", "UPS", "/topics/ups", { module: "monitoring" }), m("datacenter", "server", "Data Center", "/topics/datacenter", { module: "monitoring" })] },
      { id: "collect", label: G.collect, items: [
        m("collectors", "network", "Collectors", "/collectors", { nav: "collectors" }), m("hostagents", "bot", ["Agentlar", "Агенты", "Agents"], "/topics/host-agents", { module: "monitoring" }), m("checks", "activity", ["Tekshiruvlar", "Проверки", "Checks"], "/monitoring", { nav: "monitoring" }), integrations] },
      { id: "logs", label: G.logs, items: [
        library, discover, m("logs", "file", ["Faollik jurnali", "Журнал активности", "Activity log"], "/logs", { nav: "logs" }), m("syslog", "terminal", "Syslog", "/syslog", { nav: "syslog" }), m("configs", "file", ["Konfiguratsiyalar", "Конфигурации", "Configurations"], "/configs", { nav: "configs" }),
        m("operations", "terminal", ["Operatsiyalar", "Операции", "Operations"], "/operations", { nav: "operations" })] },
    ],
    bottom: [reports, settings],
  },
  blue: {
    top: [m("home", "monitor", "SOC", "/blue?view=details", { nav: "blue" }), board("/blue"), m("siem", "database", "SIEM", "/siem", { nav: "siem" }),
      m("alerts", "bell", ["Alertlar", "Оповещения", "Alerts"], ask("soc_alerts"), { module: "siem" }), m("incidents", "alert", ["Incidentlar", "Инциденты", "Incidents"], "/incidents", { nav: "incidents" }),
      m("logs", "file", ["Loglar", "Журналы", "Logs"], ask("logs"), { module: "logs" }), m("analytics", "mesh", ["Tahlil", "Аналитика", "Analytics"], tpl("soc-overview"), { module: "siem" })],
    groups: [
      { id: "analyse", label: G.analyse, items: [
        library, discover, m("hunting", "search", "Investigation", "/hunting", { nav: "hunting" }), m("intel", "globe", "Threat Intelligence", "/integrations", { nav: "integrations" }),
        m("console", "activity", ["SOC konsoli", "Консоль SOC", "SOC console"], "/soc", { nav: "socConsole" }), m("map", "globe", ["Hujumlar xaritasi", "Карта атак", "Attack map"], "/threat-map", { nav: "threatMap" })] },
      { id: "detect", label: G.detect, items: [
        m("detection", "target", "Detection Rules", "/defense", { nav: "defense" }), m("correlation", "layers", "Correlation Rules", "/topics/correlation", { module: "siem" }), m("firewall", "shield", "Firewall Analytics", tpl("attack-analytics"), { module: "siem" }),
        m("netsec", "network", "Network Security", tpl("threat-geography"), { module: "siem" }), m("endpoint", "bug", "Endpoint Security", "/malware", { nav: "malware" }), m("ids", "alert", "IDS/IPS", ask("events", "event.category:(ips OR ids OR exploit)"), { module: "siem" }),
        m("vpn", "lock", "VPN Analytics", tpl("vpn"), { module: "siem" }), m("signins", "user", ["Kirish urinishlari", "Попытки входа", "Sign-in attempts"], tpl("authentication"), { module: "siem" }), m("mitre", "target", "MITRE ATT&CK", "/mitre", { nav: "mitre" })] },
      { id: "respond", label: G.respond, items: [
        m("forensics", "search", "Digital Forensics", "/topics/forensics", { module: "incidents" }), m("cases", "clipboard", "Case Management", tpl("incidents"), { module: "incidents" }), m("soar", "terminal", "SOAR", "/automation", { nav: "soar" }),
        m("shifts", "clock", "Shift Management", "/topics/shifts", { module: "incidents" }), m("playbooks", "book", "Playbooks", "/playbooks", { nav: "playbooks" })] },
      { id: "learn", label: G.learn, items: [
        m("kb", "book", ["Xavfsizlik bilimlari", "База знаний", "Security knowledge"], "/kb", { nav: "kb" }), m("learning", "layers", ["O‘rganish", "Обучение", "Learning"], "/learning", { nav: "learning" }), integrations] },
    ],
    bottom: [reports, settings],
  },
  red: {
    top: [m("home", "clipboard", ["Auditlar", "Аудиты", "Audits"], "/red?view=details", { nav: "red" }), board("/red"), m("scope", "layers", ["Ruxsat doirasi", "Область допуска", "Authorized scope"], "/scope", { nav: "scope" }), m("assets", "monitor", ["Aktivlar", "Активы", "Assets"], "/assets", { nav: "assets" }),
      m("findings", "alert", ["Topilmalar", "Находки", "Findings"], "/vulnerabilities", { nav: "vulns" }), m("evidence", "file", ["Dalillar", "Доказательства", "Evidence"], "/topics/evidence", { module: "redteam" }), m("retest", "mesh", ["Qayta tekshiruv", "Повторная проверка", "Retest"], ask("vulnerabilities", "status:fixed"), { module: "vulnerabilities" })],
    groups: [
      { id: "scope", label: G.scope, items: [
        m("assessments", "activity", "Security Assessments", "/assessment", { nav: "assessment" }), m("engagements", "target", ["Pentest markazi", "Центр пентестов", "Pentest center"], "/pentest", { nav: "pentest" }),
        m("planner", "bot", ["AI sinov rejasi", "План проверок AI", "AI test planner"], "/redteam-ai", { nav: "redteamAi" }), m("lab", "grid", ["Laboratoriya", "Лаборатория", "Lab"], "/lab", { nav: "lab" })] },
      { id: "checks", label: G.checks, items: [
        m("configaudit", "shield", "Configuration Audit", "/control-audit", { nav: "controlAudit" }), m("web", "globe", "Web Security Reports", "/webscan", { nav: "webscan" }), m("netreports", "network", "Network Security Reports", tpl("audits"), { module: "redteam" })] },
      { id: "fix", label: G.fix, items: [
        m("vulns", "bug", "Vulnerability Management", ask("vulnerabilities"), { module: "vulnerabilities" }), m("risk", "alert", "Risk Management", tpl("risk-findings"), { module: "vulnerabilities" }), m("remediation", "check", "Remediation", tpl("remediation"), { module: "vulnerabilities" }), m("owners", "user", ["Mas’ullar", "Ответственные", "Owners"], tpl("ownership"), { module: "vulnerabilities" }),
        library, discover, integrations] },
    ],
    bottom: [reports, settings],
  },
  ai: {
    top: [m("home", "bars", ["Umumiy holat", "Общее состояние", "Overview"], "/ai?view=details", { nav: "ai" }), board("/ai"), m("models", "layers", ["Modellar", "Модели", "Models"], "/ai-models", { nav: "aiModels" }), m("agents", "bot", ["Agentlar", "Агенты", "Agents"], "/agents", { nav: "agents" }),
      m("knowledge", "database", ["Bilimlar bazasi", "База знаний", "Knowledge base"], "/knowledge", { nav: "knowledge" }), m("requests", "chat", ["So‘rovlar", "Запросы", "Requests"], ask("ai_requests"), { module: "ai" }), m("resources", "cpu", ["Resurslar", "Ресурсы", "Resources"], tpl("ai-resources"), { module: "ai" }), m("audit", "file", ["Audit", "Аудит", "Audit"], "/topics/ai-audit", { module: "ai" })],
    groups: [
      { id: "use", label: G.use, items: [
        m("copilot", "bot", "AI Copilot", "/ai?view=details#ask", { nav: "ai" }), m("prompts", "file", "Prompt Management", "/topics/prompts", { module: "ai" }), m("analytics", "activity", "AI Analytics", tpl("ai-requests"), { module: "ai" }), m("performance", "activity", "Model Performance", tpl("ai-performance"), { module: "ai" }),
        m("gpu", "cpu", "GPU Monitoring", "/topics/gpu", { module: "ai" }), library, discover] },
      { id: "guard", label: G.guard, items: [
        m("defense", "shield", "AI Defense", "/ai-defense", { nav: "aiDefense" }), m("threats", "alert", ["AI tahdidlari", "Угрозы AI", "AI threats"], "/ai-defense/events", { nav: "aiEvents" }), m("threatboard", "bars", ["Tahdidlar tahlili", "Аналитика угроз", "Threat analytics"], tpl("ai-threats"), { module: "ai_defense" }),
        m("firewall", "shield", "AI Firewall", "/ai-shield", { nav: "aiShield" }), m("inventory", "layers", ["AI aktivlari", "Активы AI", "AI assets"], "/ai-defense/assets", { nav: "aiAssets" }), m("aiintegrations", "network", "AI Integrations", "/connections", { nav: "connections" })] },
    ],
    bottom: [reports, settings],
  },
};

export const workspaces: Record<WorkspaceId, { path: string; icon: IconName; board: string; sub: Words3; name: Words3; text: Words3 }> = {
  system: { path: "/status", icon: "monitor", sub: ["Dashboard", "Дашборд", "Dashboard"], board: "tpl:system-main", name: ["System Monitoring", "System Monitoring", "System Monitoring"], text: ["Serverlar, tarmoq va xizmatlar", "Серверы, сеть и сервисы", "Servers, network and services"] },
  blue: { path: "/blue", icon: "shieldalert", sub: ["SOC monitoring", "SOC-мониторинг", "SOC monitoring"], board: "tpl:blue-main", name: ["Blue Team", "Blue Team", "Blue Team"], text: ["Himoya, SOC va incidentlar", "Защита, SOC и инциденты", "Defence, SOC and incidents"] },
  red: { path: "/red", icon: "shieldalert", sub: ["Dashboard", "Дашборд", "Dashboard"], board: "tpl:red-main", name: ["Red Team", "Red Team", "Red Team"], text: ["Xavfsizlik auditi va topilmalar", "Аудит безопасности и находки", "Security audits and findings"] },
  ai: { path: "/ai", icon: "cpu", sub: ["Dashboard", "Дашборд", "Dashboard"], board: "tpl:ai-main", name: ["AI Center", "AI Center", "AI Center"], text: ["AI modellari, agentlar va bilimlar bazasi", "Модели, агенты и база знаний AI", "AI models, agents and knowledge base"] },
};

export const menuItems = (id: WorkspaceId) => [...menus[id].top, ...menus[id].groups.flatMap((g) => g.items), ...menus[id].bottom];
const pathOf = (href: string) => href.split(/[?#]/)[0];
const homes = new Map<string, Set<WorkspaceId>>();
for (const id of workspaceIds) for (const item of menuItems(id)) homes.set(pathOf(item.href), (homes.get(pathOf(item.href)) ?? new Set()).add(id));

/** Pages every workspace has: they need `?ws=`. */
export const isShared = (path: string) => {
  const own = homes.get(path);
  return /^\/(dashboards|discover|reports|settings|connections)(\/|$)/.test(path) || (own?.size ?? 0) > 1;
};
/** The menu's link: shared pages say which workspace they were opened from. */
export function wsHref(locale: Locale, id: WorkspaceId, href: string): string {
  const path = pathOf(href);
  if (!isShared(path) && zoneOfPath(`/x${path}`) === id) return `/${locale}${href}`;
  const [front, hash] = href.split("#");
  return `/${locale}${front}${front.includes("?") ? "&" : "?"}ws=${id}${hash ? `#${hash}` : ""}`;
}
/** Which workspace a page belongs to: the link's word, then a page of one workspace only, then where the person was. */
export function workspaceOf(pathname: string, asked: string | null, before: WorkspaceId | null): WorkspaceId | null {
  const path = "/" + pathname.split("/").slice(2).join("/");
  if (path === "/" || path.startsWith("/account") || path.startsWith("/platform") || path.startsWith("/features")) return before;
  if (isWorkspace(asked)) return asked;
  const own = homes.get(path);
  if (own?.size === 1) return [...own][0];
  if (own && before && own.has(before)) return before;
  const zone = zoneOfPath(pathname);
  return own || !zone ? before ?? (own ? [...own][0] : null) : zone;
}
