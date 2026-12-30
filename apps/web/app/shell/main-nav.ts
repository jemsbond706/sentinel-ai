import type { Locale } from "../messages";
import type { IconName } from "./Icon";
import type { NavId } from "./nav";

/** The primary menu, in the owner's order. `zone` entries unfold their own sections below them. */
export const mainNav: { id: NavId; zone?: "system" | "blue" | "red" | "ai"; icon?: IconName }[] = [
  { id: "overview" }, { id: "status", zone: "system" }, { id: "blue", zone: "blue" }, { id: "red", zone: "red" }, { id: "socConsole" },
  { id: "dashboards" }, { id: "discover" }, { id: "ai", zone: "ai" }, { id: "assets" }, { id: "topology" }, { id: "alerts" },
  { id: "connections" }, { id: "access" },
];

const words = {
  uz: { overview: "Bosh sahifa", status: "System Monitoring", blue: "Blue Team", red: "Red Team", socConsole: "SOC", dashboards: "Dashboardlar", discover: "Discover", ai: "AI markazi", assets: "Qurilmalar", topology: "Topologiya", alerts: "Ogohlantirishlar", connections: "Ulanishlar", access: "Foydalanuvchilar" },
  ru: { overview: "Главная", status: "Мониторинг систем", blue: "Blue Team", red: "Red Team", socConsole: "SOC", dashboards: "Дашборды", discover: "Discover", ai: "Центр AI", assets: "Устройства", topology: "Топология", alerts: "Оповещения", connections: "Подключения", access: "Пользователи и права" },
  en: { overview: "Overview", status: "System Monitoring", blue: "Blue Team", red: "Red Team", socConsole: "SOC", dashboards: "Dashboards", discover: "Discover", ai: "AI Center", assets: "Assets", topology: "Topology", alerts: "Alerts", connections: "Connections", access: "Users and access" },
} satisfies Record<Locale, Partial<Record<NavId, string>>>;
export const mainLabel = (locale: Locale, id: NavId) => (words[locale] as Partial<Record<NavId, string>>)[id];

/** Permission module behind a section; sections without one are open to every member. The API enforces the same. */
export const navModule: Partial<Record<NavId, string>> = {
  status: "monitoring", alerts: "monitoring", monitoring: "monitoring", topology: "topology", assets: "assets", systems: "assets", collectors: "collectors",
  configs: "logs", syslog: "logs", logs: "logs", blue: "siem", socConsole: "siem", defense: "siem", siem: "siem", threatMap: "siem", malware: "siem", hunting: "logs", integrations: "siem",
  soar: "automation", agents: "automation", incidents: "incidents", playbooks: "incidents", mitre: "incidents", kb: "knowledge", knowledge: "knowledge",
  red: "redteam", lab: "redteam", scope: "redteam", assessment: "redteam", controlAudit: "redteam", redteamAi: "redteam", aiRedteam: "redteam", webscan: "redteam", pentest: "redteam", vulns: "vulnerabilities",
  ai: "ai", aiModels: "ai", aiShield: "ai_defense", aiDefense: "ai_defense", aiEvents: "ai_defense", aiAssets: "ai_defense",
  dashboards: "dashboards", discover: "discover", connections: "datasources", access: "iam", features: "settings",
};

const roleNames: Record<Locale, Record<string, string>> = {
  uz: { org_admin: "Tashkilot administratori", director: "Direktor", deputy_director: "Direktor o‘rinbosari", ciso: "CISO", soc_manager: "SOC menejeri", shift_supervisor: "Smena boshlig‘i", monitoring_operator: "Monitoring operatori", soc_l1: "SOC tahlilchi L1", soc_l2: "SOC tahlilchi L2", soc_l3: "SOC tahlilchi L3", blue_team: "Blue Team mutaxassisi", red_team: "Red Team mutaxassisi", datacenter_engineer: "Data center muhandisi", network_admin: "Tarmoq administratori", system_admin: "Tizim administratori", database_admin: "Ma’lumotlar bazasi administratori", incident_responder: "Insidentlarga javob beruvchi", forensics: "Raqamli ekspert", threat_intel: "Tahdid razvedkasi tahlilchisi", vuln_manager: "Zaifliklar menejeri", auditor: "Xavfsizlik auditori", ai_admin: "AI administratori", report_manager: "Hisobot menejeri", viewer: "Kuzatuvchi", guest: "Mehmon" },
  ru: { org_admin: "Администратор организации", director: "Директор", deputy_director: "Заместитель директора", ciso: "CISO", soc_manager: "Руководитель SOC", shift_supervisor: "Начальник смены", monitoring_operator: "Оператор мониторинга", soc_l1: "Аналитик SOC L1", soc_l2: "Аналитик SOC L2", soc_l3: "Аналитик SOC L3", blue_team: "Специалист Blue Team", red_team: "Специалист Red Team", datacenter_engineer: "Инженер ЦОД", network_admin: "Сетевой администратор", system_admin: "Системный администратор", database_admin: "Администратор БД", incident_responder: "Реагирование на инциденты", forensics: "Цифровой криминалист", threat_intel: "Аналитик угроз", vuln_manager: "Менеджер уязвимостей", auditor: "Аудитор безопасности", ai_admin: "Администратор AI", report_manager: "Менеджер отчётов", viewer: "Наблюдатель", guest: "Гость" },
  en: { org_admin: "Organization administrator", director: "Director", deputy_director: "Deputy director", ciso: "CISO", soc_manager: "SOC manager", shift_supervisor: "Shift supervisor", monitoring_operator: "Monitoring operator", soc_l1: "SOC analyst L1", soc_l2: "SOC analyst L2", soc_l3: "SOC analyst L3", blue_team: "Blue Team specialist", red_team: "Red Team specialist", datacenter_engineer: "Data centre engineer", network_admin: "Network administrator", system_admin: "System administrator", database_admin: "Database administrator", incident_responder: "Incident responder", forensics: "Digital forensics analyst", threat_intel: "Threat intelligence analyst", vuln_manager: "Vulnerability manager", auditor: "Security auditor", ai_admin: "AI administrator", report_manager: "Report manager", viewer: "Viewer", guest: "Guest" },
};
export const roleName = (locale: Locale, key: string) => roleNames[locale][key] ?? key;
