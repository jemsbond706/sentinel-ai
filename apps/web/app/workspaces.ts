import type { Locale } from "./messages";
import type { IconName } from "./shell/Icon";
import type { NavId } from "./shell/nav";
import { zoneOfPath, type ZoneId } from "./zones.ts";

/**
 * The four independent workspaces and the menu of each. A menu entry opens a page of its own, a ready dashboard,
 * a prepared Discover question, or an honest "not connected yet" topic page. Pages that several workspaces use
 * carry `?ws=`, so the address says which workspace a person is in and a link opens the same one for a colleague.
 */
export type WorkspaceId = ZoneId;
export const workspaceIds: WorkspaceId[] = ["system", "blue", "red", "ai"];
export const isWorkspace = (value: unknown): value is WorkspaceId => workspaceIds.includes(value as WorkspaceId);
export const workspaceCookie = "nazar_ws";
/**
 * The fifth direction, AI Agent Command Center, is a place with a menu of its own but not a dashboard workspace:
 * it has no boards, and its id is never sent to the dashboard, Discover or search APIs. Those keep `WorkspaceId`.
 */
export type PlaceId = WorkspaceId | "command";
export const placeIds: PlaceId[] = [...workspaceIds, "command"];
export const isPlace = (value: unknown): value is PlaceId => placeIds.includes(value as PlaceId);
/** The dashboard workspace of a place, or null for the command center. */
export const boardWorkspace = (id: PlaceId | null): WorkspaceId | null => (isWorkspace(id) ? id : null);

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
  intel: ["Aqlli tahlil", "Интеллект", "Intelligence"],
  scope: ["Reja va ruxsat", "План и допуск", "Plan and authorization"], findings: ["Topilmalar", "Находки", "Findings"], checks: ["Tekshiruv hisobotlari", "Отчёты проверок", "Check reports"], fix: ["Tuzatish", "Устранение", "Remediation"],
  models: ["Modellar", "Модели", "Models"], use: ["Foydalanish", "Использование", "Usage"], guard: ["Himoya va audit", "Защита и аудит", "Protection and audit"],
};
const reports = m("reports", "bars", ["Hisobotlar", "Отчёты", "Reports"], "/reports", { module: "dashboards" });
const integrations = m("integrations", "network", ["Integratsiyalar", "Интеграции", "Integrations"], "/connections", { nav: "connections" });
const engine = m("engine", "network", ["Integratsiyalar markazi", "Центр интеграций", "Integration engine"], "/engine", { module: "datasources" });
const passports = m("passports", "clipboard", ["Xavfsizlik pasportlari", "Паспорта безопасности", "Security passports"], "/passport", { module: "assets" });
const graph = m("graph", "mesh", ["Bilimlar grafi", "Граф знаний", "Knowledge graph"], "/graph", { module: "assets" });
const insight = m("insight", "spark", ["Proaktiv tahlil", "Проактивный анализ", "Proactive intelligence"], "/insight", { module: "overview" });
const calendar = m("calendar", "calendar", ["Xavfsizlik kalendari", "Календарь безопасности", "Security calendar"], "/calendar", { module: "overview" });
const briefings = m("briefings", "file", ["Rasmiy hisobotlar", "Официальные отчёты", "Official reports"], "/briefings", { module: "reports" });
const alertGroups = m("alertgroups", "bell", ["Alert guruhlari", "Группы оповещений", "Alert groups"], "/alert-groups", { module: "alerts" });
const settings = m("settings", "gear", ["Sozlamalar", "Настройки", "Settings"], "/settings");

const board = (path: string) => m("dashboards", "bars", "Dashboards", path, { nav: "dashboards" });
const library = m("library", "grid", ["Barcha dashboardlar", "Все дашборды", "All dashboards"], "/dashboards", { nav: "dashboards" });
const discover = m("discover", "search", "Discover", "/discover", { nav: "discover" });

/** `top` is the everyday list; `groups` are folded below it and hold everything else, so no page is ever lost. */
const cc = (id: string, icon: IconName, label: Words3, href: string, module = "agents") => m(id, icon, label, href, { module });
export const menus: Record<PlaceId, { top: MenuItem[]; groups: MenuGroup[]; bottom: MenuItem[] }> = {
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
        m("hardware", "cpu", "Hardware Health", tpl("hardware"), { module: "monitoring" }), m("datacenter", "server", "Data Center 3D", "/datacenter", { module: "datacenter" }), m("ups", "bolt", ["Elektr va UPS", "Питание и ИБП", "Power and UPS"], "/datacenter?tab=power", { module: "datacenter" }), m("cooling", "activity", ["Sovutish", "Охлаждение", "Cooling"], "/datacenter?tab=cooling", { module: "datacenter" }), m("forecast", "activity", ["Prognoz", "Прогноз", "Forecast"], "/datacenter?tab=forecast", { module: "datacenter" })] },
      { id: "collect", label: G.collect, items: [
        m("collectors", "network", "Collectors", "/collectors", { nav: "collectors" }), m("hostagents", "bot", ["Agentlar", "Агенты", "Agents"], "/topics/host-agents", { module: "monitoring" }), m("checks", "activity", ["Tekshiruvlar", "Проверки", "Checks"], "/monitoring", { nav: "monitoring" }), integrations, engine] },
      { id: "intel", label: G.intel, items: [
        alertGroups, m("timetable", "clock", ["Vazifalar jadvali", "Расписание задач", "Timetable"], "/schedule", { module: "settings" }), m("coverage", "target", ["Qamrov va ko‘r nuqtalar", "Покрытие и слепые зоны", "Coverage and blind spots"], "/coverage", { module: "monitoring" }), m("scores", "gauge", ["Xavfsizlik ballari", "Оценки безопасности", "Security scores"], "/scores", { module: "monitoring" }), passports,
        m("twin", "sitemap", "Digital Twin", "/twin", { module: "topology" }), graph, insight, m("healing", "activity", "Self-Healing", "/healing", { module: "monitoring" }), calendar] },
      { id: "logs", label: G.logs, items: [
        library, discover, m("logs", "file", ["Faollik jurnali", "Журнал активности", "Activity log"], "/logs", { nav: "logs" }), m("syslog", "terminal", "Syslog", "/syslog", { nav: "syslog" }), m("configs", "file", ["Konfiguratsiyalar", "Конфигурации", "Configurations"], "/configs", { nav: "configs" }),
        m("operations", "terminal", ["Operatsiyalar", "Операции", "Operations"], "/operations", { nav: "operations" })] },
    ],
    bottom: [reports, briefings, settings],
  },
  blue: {
    top: [m("home", "monitor", "SOC", "/blue?view=details", { nav: "blue" }), board("/blue"), m("siem", "database", "SIEM", "/siem", { nav: "siem" }),
      m("alerts", "bell", ["Alertlar", "Оповещения", "Alerts"], ask("soc_alerts"), { module: "siem" }), m("incidents", "alert", ["Incidentlar", "Инциденты", "Incidents"], "/incidents", { nav: "incidents" }),
      m("logs", "file", ["Loglar", "Журналы", "Logs"], ask("logs"), { module: "logs" }), m("analytics", "mesh", ["Tahlil", "Аналитика", "Analytics"], tpl("soc-overview"), { module: "siem" })],
    groups: [
      { id: "analyse", label: G.analyse, items: [
        alertGroups, library, discover, m("investigate", "search", ["Tergov", "Расследование", "Investigation"], "/investigate", { module: "incidents" }), m("hunting", "search", ["Log qidiruvi", "Поиск по журналам", "Log hunting"], "/hunting", { nav: "hunting" }), m("replay", "clock", "Incident Replay", "/replay", { module: "siem" }), graph, insight, m("intel", "globe", "Threat Intelligence", "/integrations", { nav: "integrations" }),
        m("console", "activity", ["SOC konsoli", "Консоль SOC", "SOC console"], "/soc", { nav: "socConsole" }), m("attacks3d", "bars", ["Hujumlar 3D", "Атаки в 3D", "Attacks in 3D"], tpl("attack-bars"), { module: "siem" }), m("map", "globe", ["Hujumlar xaritasi", "Карта атак", "Attack map"], "/threat-map", { nav: "threatMap" })] },
      { id: "detect", label: G.detect, items: [
        m("detection", "target", "Detection Rules", "/detections", { module: "siem" }), m("exercises", "check", ["Himoya sinovlari", "Проверки защиты", "Defence checks"], "/exercises", { module: "siem" }), m("purple", "shield", "Purple Intelligence", "/purple", { module: "siem" }), m("purplelab", "grid", ["Purple Team laboratoriyasi", "Лаборатория Purple Team", "Purple Team Labs"], "/purple-lab", { module: "siem" }), m("rulecenter", "target", ["Detection Engineering markazi", "Центр Detection Engineering", "Detection Engineering Center"], "/rule-center", { module: "siem" }), m("ioccatalog", "database", ["IOC katalogi", "Каталог IOC", "IOC catalogue"], "/ioc-catalog", { module: "siem" }), m("defence", "shield", ["Himoya qamrovi", "Покрытие защиты", "Defence coverage"], "/defense", { nav: "defense" }), m("correlation", "layers", "Correlation Rules", "/topics/correlation", { module: "siem" }), m("firewall", "shield", "Firewall Analytics", tpl("attack-analytics"), { module: "siem" }),
        m("netsec", "network", "Network Security", tpl("threat-geography"), { module: "siem" }), m("endpoint", "bug", "Endpoint Security", "/malware", { nav: "malware" }), m("ids", "alert", "IDS/IPS", ask("events", "event.category:(ips OR ids OR exploit)"), { module: "siem" }),
        m("vpn", "lock", "VPN Analytics", tpl("vpn"), { module: "siem" }), m("signins", "user", ["Kirish urinishlari", "Попытки входа", "Sign-in attempts"], tpl("authentication"), { module: "siem" }), m("mitre", "target", "MITRE ATT&CK", "/mitre", { nav: "mitre" })] },
      { id: "respond", label: G.respond, items: [
        m("forensics", "search", "Digital Forensics", "/topics/forensics", { module: "incidents" }), m("cases", "clipboard", "Case Management", tpl("incidents"), { module: "incidents" }), m("soar", "terminal", "SOAR", "/automation", { nav: "soar" }),
        m("evidence", "lock", ["Dalillar markazi", "Центр доказательств", "Evidence center"], "/evidence", { module: "incidents" }), m("shifts", "clock", ["Smena topshirish", "Передача смены", "Shift handover"], "/handover", { module: "incidents" }), m("playbooks", "book", "Playbooks", "/playbooks", { nav: "playbooks" })] },
      { id: "learn", label: G.learn, items: [
        m("kb", "book", ["Xavfsizlik bilimlari", "База знаний", "Security knowledge"], "/kb", { nav: "kb" }), m("learning", "layers", ["O‘rganish", "Обучение", "Learning"], "/learning", { nav: "learning" }), m("lessons", "book", ["O‘rganilgan saboqlar", "Извлечённые уроки", "Lessons learned"], "/lessons", { module: "incidents" }), integrations, engine] },
    ],
    bottom: [reports, briefings, settings],
  },
  red: {
    top: [m("home", "clipboard", ["Auditlar", "Аудиты", "Audits"], "/red?view=details", { nav: "red" }), board("/red"), m("scope", "layers", ["Ruxsat doirasi", "Область допуска", "Authorized scope"], "/scope", { nav: "scope" }), m("assets", "monitor", ["Aktivlar", "Активы", "Assets"], "/assets", { nav: "assets" }),
      m("findings", "alert", ["Topilmalar", "Находки", "Findings"], "/vulnerabilities", { nav: "vulns" }), m("evidence", "file", ["Dalillar", "Доказательства", "Evidence"], "/topics/evidence", { module: "redteam" }), m("retest", "mesh", ["Qayta tekshiruv", "Повторная проверка", "Retest"], ask("vulnerabilities", "status:fixed"), { module: "vulnerabilities" })],
    groups: [
      { id: "scope", label: G.scope, items: [
        m("assessments", "activity", "Security Assessments", "/assessment", { nav: "assessment" }), m("engagements", "target", ["Pentest markazi", "Центр пентестов", "Pentest center"], "/pentest", { nav: "pentest" }),
        m("planner", "bot", ["AI sinov rejasi", "План проверок AI", "AI test planner"], "/redteam-ai", { nav: "redteamAi" }), m("lab", "grid", ["Laboratoriya", "Лаборатория", "Lab"], "/lab", { nav: "lab" }), m("purplelab", "mesh", ["Purple Team laboratoriyasi", "Лаборатория Purple Team", "Purple Team Labs"], "/purple-lab", { module: "redteam" })] },
      { id: "checks", label: G.checks, items: [
        m("assurance", "clipboard", ["Talablar va dalillar", "Требования и доказательства", "Requirements and evidence"], "/assurance", { module: "redteam" }), m("configaudit", "shield", "Configuration Audit", "/control-audit", { nav: "controlAudit" }), m("web", "globe", "Web Security Reports", "/webscan", { nav: "webscan" }), m("netreports", "network", "Network Security Reports", tpl("audits"), { module: "redteam" })] },
      { id: "fix", label: G.fix, items: [
        m("vulns", "bug", "Vulnerability Management", ask("vulnerabilities"), { module: "vulnerabilities" }), m("risk", "alert", "Risk Management", tpl("risk-findings"), { module: "vulnerabilities" }), m("remediation", "check", "Remediation", tpl("remediation"), { module: "vulnerabilities" }), m("owners", "user", ["Mas’ullar", "Ответственные", "Owners"], tpl("ownership"), { module: "vulnerabilities" }), m("purple", "shield", "Purple Intelligence", "/purple", { module: "vulnerabilities" }), passports, calendar,
        library, discover, integrations, engine] },
    ],
    bottom: [reports, briefings, settings],
  },
  ai: {
    top: [m("home", "bars", ["Umumiy holat", "Общее состояние", "Overview"], "/ai?view=details", { nav: "ai" }), board("/ai"), m("models", "layers", ["Modellar", "Модели", "Models"], "/ai-models", { nav: "aiModels" }), m("agents", "bot", ["Agentlar", "Агенты", "Agents"], "/agents", { nav: "agents" }),
      m("knowledge", "database", ["Bilimlar bazasi", "База знаний", "Knowledge base"], "/knowledge", { nav: "knowledge" }), m("requests", "chat", ["So‘rovlar", "Запросы", "Requests"], ask("ai_requests"), { module: "ai" }), m("resources", "cpu", ["Resurslar", "Ресурсы", "Resources"], tpl("ai-resources"), { module: "ai" }), m("audit", "file", ["Audit", "Аудит", "Audit"], "/topics/ai-audit", { module: "ai" })],
    groups: [
      { id: "use", label: G.use, items: [
        m("copilot", "bot", "AI Copilot", "/ai?view=details#ask", { nav: "ai" }), m("asknazar", "chat", ["Savol berish", "Задать вопрос", "Ask Nazar"], "/insight?tab=ask", { module: "ai" }), m("prompts", "file", "Prompt Management", "/topics/prompts", { module: "ai" }), m("analytics", "activity", "AI Analytics", tpl("ai-requests"), { module: "ai" }), m("performance", "activity", "Model Performance", tpl("ai-performance"), { module: "ai" }),
        m("gpu", "cpu", "GPU Monitoring", "/topics/gpu", { module: "ai" }), library, discover] },
      { id: "guard", label: G.guard, items: [
        m("defense", "shield", "AI Defense", "/ai-defense", { nav: "aiDefense" }), m("threats", "alert", ["AI tahdidlari", "Угрозы AI", "AI threats"], "/ai-defense/events", { nav: "aiEvents" }), m("threatboard", "bars", ["Tahdidlar tahlili", "Аналитика угроз", "Threat analytics"], tpl("ai-threats"), { module: "ai_defense" }),
        m("firewall", "shield", "AI Firewall", "/ai-shield", { nav: "aiShield" }), m("inventory", "layers", ["AI aktivlari", "Активы AI", "AI assets"], "/ai-defense/assets", { nav: "aiAssets" }), m("aiintegrations", "network", "AI Integrations", "/connections", { nav: "connections" })] },
    ],
    bottom: [reports, briefings, settings],
  },
  command: {
    top: [cc("home", "gauge", ["Umumiy holat", "Общее состояние", "Overview"], "/command"), cc("director", "chat", ["Rahbar agent", "Агент-руководитель", "Director agent"], "/command/director"),
      cc("agents", "bot", ["AI agentlar", "AI-агенты", "AI agents"], "/command/agents"), cc("tasks", "clipboard", ["Topshiriqlar", "Задачи", "Tasks"], "/command/tasks"),
      cc("incidents", "alert", ["Kiberhodisalar", "Киберинциденты", "Cyber incidents"], "/incidents", "incidents"), cc("briefings", "file", ["Hisobotlar", "Отчёты", "Reports"], "/briefings", "reports"),
      cc("connectors", "network", ["Connectorlar", "Коннекторы", "Connectors"], "/command/connectors"), cc("approvals", "check", ["Tasdiqlar", "Согласования", "Approvals"], "/command/approvals")],
    groups: [
      { id: "learn", label: ["Bilimlar va dalillar", "Знания и доказательства", "Knowledge and evidence"], items: [
        cc("evidence", "lock", ["Dalillar markazi", "Центр доказательств", "Evidence center"], "/evidence", "incidents"), cc("knowledge", "database", ["Bilimlar bazasi", "База знаний", "Knowledge base"], "/knowledge", "knowledge")] },
      // Control assessment: the registry of attached SOCs, what is required of them, where it stands and what is done about it.
      { id: "grc", label: ["Nazorat va muvofiqlik", "Контроль и соответствие", "Control and compliance"], items: [
        cc("socunits", "sitemap", ["Biriktirilgan SOC va obyektlar", "Подключённые SOC и объекты", "Attached SOCs and sites"], "/command/soc-units"),
        cc("compliance", "shield", ["Axborot xavfsizligi talablarining bajarilishi", "Выполнение требований информационной безопасности", "Compliance with security requirements"], "/command/compliance"),
        cc("policies", "book", ["Siyosatlar va nazorat talablari", "Политики и требования контроля", "Policies and control requirements"], "/command/policies"),
        cc("auditcontinuous", "activity", ["Uzluksiz audit", "Непрерывный аудит", "Continuous audit"], "/command/audit-continuous"),
        cc("remediation", "bug", ["Risklar va kamchiliklarni bartaraf etish", "Риски и устранение недостатков", "Risks and remediation"], "/command/remediation"),
        cc("soceffectiveness", "target", ["SOC samaradorligi", "Эффективность SOC", "SOC effectiveness"], "/command/soc-effectiveness"),
        cc("headreport", "file", ["Markaziy rahbar xulosasi", "Заключение для руководителя", "Head’s summary"], "/command/head-report")] },
    ],
    bottom: [cc("audit", "shield", ["AI sifat va audit", "Качество AI и аудит", "AI quality and audit"], "/command/audit"), cc("settings", "gear", ["Sozlamalar", "Настройки", "Settings"], "/command/settings")],
  },
};

export const workspaces: Record<WorkspaceId, { path: string; icon: IconName; board: string; sub: Words3; name: Words3; text: Words3 }> = {
  system: { path: "/status", icon: "monitor", sub: ["Dashboard", "Дашборд", "Dashboard"], board: "tpl:system-main", name: ["System Monitoring", "System Monitoring", "System Monitoring"], text: ["Serverlar, tarmoq va xizmatlar", "Серверы, сеть и сервисы", "Servers, network and services"] },
  blue: { path: "/blue", icon: "shieldalert", sub: ["SOC monitoring", "SOC-мониторинг", "SOC monitoring"], board: "tpl:blue-main", name: ["Blue Team", "Blue Team", "Blue Team"], text: ["Himoya, SOC va incidentlar", "Защита, SOC и инциденты", "Defence, SOC and incidents"] },
  red: { path: "/red", icon: "shieldalert", sub: ["Dashboard", "Дашборд", "Dashboard"], board: "tpl:red-main", name: ["Red Team", "Red Team", "Red Team"], text: ["Xavfsizlik auditi va topilmalar", "Аудит безопасности и находки", "Security audits and findings"] },
  ai: { path: "/ai", icon: "cpu", sub: ["Dashboard", "Дашборд", "Dashboard"], board: "tpl:ai-main", name: ["AI Center", "AI Center", "AI Center"], text: ["AI modellari, agentlar va bilimlar bazasi", "Модели, агенты и база знаний AI", "AI models, agents and knowledge base"] },
};

/** Name, home and icon of every place a person can enter; the four workspaces first. */
export const places: Record<PlaceId, { path: string; icon: IconName; name: Words3; text: Words3 }> = {
  ...workspaces,
  command: { path: "/command", icon: "cmd", name: ["AI Agent Command Center", "AI Agent Command Center", "AI Agent Command Center"],
    text: ["Virtual SOC, AI xodimlar, Rahbar agent, topshiriqlar va hisobotlar", "Виртуальный SOC, AI-сотрудники, агент-руководитель, задачи и отчёты", "Virtual SOC, AI staff, Director agent, tasks and reports"] },
};
const isCommandPath = (path: string) => /^\/command(\/|$)/.test(path);

export const menuItems = (id: PlaceId) => [...menus[id].top, ...menus[id].groups.flatMap((g) => g.items), ...menus[id].bottom];
const pathOf = (href: string) => href.split(/[?#]/)[0];
const homes = new Map<string, Set<WorkspaceId>>();
for (const id of workspaceIds) for (const item of menuItems(id)) homes.set(pathOf(item.href), (homes.get(pathOf(item.href)) ?? new Set()).add(id));

/** Pages every workspace has: they need `?ws=`. */
export const isShared = (path: string) => {
  const own = homes.get(path);
  return /^\/(dashboards|discover|reports|settings|connections|passport|graph|insight|calendar|engine|briefings|purple)(\/|$)/.test(path) || (own?.size ?? 0) > 1;
};
/** The one workspace a page lives in, or the asked one when several share it. */
export function homeOf(href: string, asked: WorkspaceId): WorkspaceId;
export function homeOf(href: string, asked: PlaceId): PlaceId;
export function homeOf(href: string, asked: PlaceId): PlaceId { if (asked === "command") return "command"; const own = homes.get(pathOf(href)); return own?.size === 1 ? [...own][0] : asked; };
/** The menu's link: shared pages say which workspace they were opened from. */
export function wsHref(locale: Locale, id: PlaceId, href: string): string {
  const path = pathOf(href);
  // The command center's own pages need no word; a page it borrows from a workspace says where it was opened from.
  if (isCommandPath(path)) return `/${locale}${href}`;
  if (id !== "command" && !isShared(path) && zoneOfPath(`/x${path}`) === id) return `/${locale}${href}`;
  const [front, hash] = href.split("#");
  return `/${locale}${front}${front.includes("?") ? "&" : "?"}ws=${id}${hash ? `#${hash}` : ""}`;
}
/** Which workspace a page belongs to: the link's word, then a page of one workspace only, then where the person was. */
export function workspaceOf(pathname: string, asked: string | null, before: PlaceId | null): PlaceId | null {
  const path = "/" + pathname.split("/").slice(2).join("/");
  if (isCommandPath(path)) return "command";
  if (path === "/" || path.startsWith("/account") || path.startsWith("/platform") || path.startsWith("/features")) return before;
  // A dashboard page is never the command center's, whatever the address says.
  if (isPlace(asked) && !(asked === "command" && /^\/(dashboards|discover|reports|assets)(\/|$)/.test(path))) return asked;
  // A page shared by the four workspaces opened from the command center without a word: back to a workspace, never "command".
  const prior = boardWorkspace(before), own = homes.get(path);
  if (own?.size === 1) return [...own][0];
  if (own && prior && own.has(prior)) return prior;
  const zone = zoneOfPath(pathname);
  return own || !zone ? prior ?? (own ? [...own][0] : null) : zone;
}
