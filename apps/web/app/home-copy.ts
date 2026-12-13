import type { Locale } from "./messages";
import type { IconName } from "./shell/Icon";

/** The six directions of Nazar: two columns of three cards on the home page. */
export const sectionIds = ["alerts", "status", "security", "operations", "blue", "red"] as const;
export type SectionId = (typeof sectionIds)[number];
export type Column = "monitoring" | "practice";

export const sections: Record<SectionId, { column: Column; path: string; icon: IconName }> = {
  alerts: { column: "monitoring", path: "/alerts", icon: "bell" },
  status: { column: "monitoring", path: "/status", icon: "server" },
  security: { column: "monitoring", path: "/security", icon: "shield" },
  operations: { column: "practice", path: "/operations", icon: "terminal" },
  blue: { column: "practice", path: "/blue", icon: "shield" },
  red: { column: "practice", path: "/red", icon: "target" },
};

/** Which direction an existing module page belongs to, so every inner page can show where it is. */
export const moduleSection: Record<string, SectionId> = {
  monitoring: "status", assets: "status", topology: "status", systems: "status",
  syslog: "security", vulnerabilities: "security", mitre: "security", siem: "security", hunting: "security", agents: "security", integrations: "security", "ai-shield": "security",
  incidents: "blue", playbooks: "blue",
  scope: "red", webscan: "red", pentest: "red", lab: "red",
  logs: "operations", configs: "operations", dashboards: "operations",
};

/** Links from a direction page to the working modules it gathers. `kind` is shown as a label, never implied. */
export type ModuleLink = { href: string; kind: "live" | "simulated" | "planned" };
export const sectionModules: Record<SectionId, Record<string, ModuleLink>> = {
  alerts: { monitoring: { href: "/monitoring", kind: "simulated" }, syslog: { href: "/syslog", kind: "live" }, logs: { href: "/logs", kind: "live" } },
  status: { assets: { href: "/assets", kind: "live" }, topology: { href: "/topology", kind: "simulated" }, monitoring: { href: "/monitoring", kind: "simulated" }, systems: { href: "/systems", kind: "live" } },
  security: { incidents: { href: "/incidents", kind: "live" }, vulns: { href: "/vulnerabilities", kind: "live" }, syslog: { href: "/syslog", kind: "live" }, mitre: { href: "/mitre", kind: "live" }, siem: { href: "/siem", kind: "live" }, hunting: { href: "/hunting", kind: "live" }, agents: { href: "/agents", kind: "live" }, integrations: { href: "/integrations", kind: "live" } },
  operations: { assets: { href: "/assets", kind: "live" }, systems: { href: "/systems", kind: "live" }, monitoring: { href: "/monitoring", kind: "simulated" }, logs: { href: "/logs", kind: "live" }, configs: { href: "/configs", kind: "live" } },
  blue: { incidents: { href: "/incidents", kind: "live" }, playbooks: { href: "/playbooks", kind: "live" }, mitre: { href: "/mitre", kind: "live" }, logs: { href: "/logs", kind: "live" } },
  red: { scope: { href: "/scope", kind: "live" }, webscan: { href: "/webscan", kind: "live" }, systems: { href: "/systems", kind: "live" }, vulns: { href: "/vulnerabilities", kind: "live" }, pentest: { href: "/pentest", kind: "planned" }, lab: { href: "/lab", kind: "planned" } },
};

type Section = { title: string; card: string; intro: string; planned: string[] };

const en = {
  title: "Nazar",
  tagline: "Monitoring of networks, servers, information systems and cybersecurity, and the practical work of the IT team.",
  columns: { monitoring: "Monitoring", practice: "Practical work" },
  open: "Open",
  home: "Home",
  modules: "Working modules", planned: "Planned in this direction", kinds: { live: "Live", simulated: "Demo", planned: "Planned" },
  noData: "Not enough data", unavailable: "This data could not be loaded.", forbidden: "Your account has no access to this data.",
  moduleNames: {
    monitoring: "Monitoring checks", syslog: "Syslog", logs: "Activity log", assets: "Asset inventory", topology: "Network topology",
    systems: "Systems and projects", incidents: "Incidents", vulns: "Vulnerabilities", mitre: "MITRE ATT&CK", siem: "SIEM (attacks and device events)", hunting: "Threat hunting (log search)", agents: "AI agent: incidents and proposals",
    integrations: "Threat intelligence and integrations", playbooks: "Response playbooks", scope: "Scope Manager", webscan: "Web checks (ZAP, passive)", pentest: "Pentest Center", lab: "Security Lab", configs: "Configuration history",
  } as Record<string, string>,
  badges: { open: "{n} open", down: "{n} not responding", active: "{n} active", authorized: "{n} authorizations in force" },
  sections: {
    alerts: { title: "Alerts", card: "Signals from every system", intro: "Every open signal from connected monitoring and security sources in one list, critical and unreviewed first.",
      planned: ["Severity, branch, owner and source on every row, with filters", "Repeated signals merged with first/last time and count", "Link a technical signal to a Systems management task, a security signal to a Blue Team investigation"] },
    status: { title: "Systems status", card: "Network, servers and services", intro: "Branches, network devices, servers, virtual machines, applications and backups: inventory, topology and current state.",
      planned: ["CPU, RAM, disk, packet loss and last successful backup where a connected source provides them", "Service dependencies and maintenance state", "Branches and owners on every asset"] },
    security: { title: "Cybersecurity", card: "Attack signals, SIEM and incidents", intro: "Security posture of every connected system: incidents, vulnerabilities and log signals in one view.",
      planned: ["SIEM, endpoint, firewall and identity connectors", "Separate states for likely attack, confirmed incident, false positive and missing telemetry", "Open or link a Blue Team investigation from a signal, without duplicates"] },
    operations: { title: "Systems management", card: "Server configuration and maintenance", intro: "Configuration changes, updates, maintenance, backup checks and restores, with approval and a rollback plan.",
      planned: ["Change tasks: asset, reason, owner, deadline, impact, approval, plan and rollback plan", "States: new, awaiting approval, in progress, verifying, done, cancelled", "Before/after service checks written to the audit"] },
    blue: { title: "Blue Team", card: "Investigation and response", intro: "Security incident queue, investigations, response playbooks and the evidence behind every decision.",
      planned: ["Triage → investigation → approved response → recovery check → final report", "Linked alerts, evidence and team notes on every incident card", "Open a linked Systems management task when a technical fix is needed"] },
    red: { title: "Red Team", card: "Authorized pentest and retest", intro: "Authorized security testing: written permission, approved assets and scope, findings and retests.",
      planned: ["Engagement cards with written permission, assets, window and owners", "Findings with safe evidence, business impact, fix recommendation and owner", "Import of reports from approved tools; no exploit creation or autonomous attacks"] },
  } satisfies Record<SectionId, Section>,
  alertsTable: { level: "Level", time: "Opened", branch: "Branch", asset: "Asset", source: "Source", status: "Status", owner: "Owner",
    monitoring: "Monitoring", availability: "Availability", open: "Open", acknowledged: "Reviewed", none: "No open alerts.",
    note: "Branch and owner are not recorded yet, so they show —. Alerts come from the simulated monitoring collector." },
  securityKpi: { incidents: "Active incidents", critical: "Critical", vulns: "Open vulnerabilities", overdue: "Past due", syslog: "Syslog errors · 24 h",
    siemAttacks: "Attacks (24 h)", siemAttackers: "Attacking addresses", siemProblems: "Open device problems", siemLink: "Open SIEM", telemetry: "Security telemetry", siemMissing: "No SIEM, endpoint, firewall or identity source is connected: not enough data to judge attacks." },
  blueKpi: { queue: "Incident queue", untriaged: "Not yet triaged", resolved: "Resolved (30 days)", ask: "Ask the blue team knowledge base (detection, response, hardening)" },
  redKpi: { active: "Authorizations in force", drafts: "Awaiting approval", vulns: "Open findings", rule: "Testing starts only inside an approved, four-eyes authorization. Nazar does not create exploits or run attacks on its own.", ask: "Ask the red team knowledge base (techniques and how to detect them)" },
  opsKpi: { assets: "Assets", systems: "Systems", schedule: "Check schedule", on: "On", off: "Off" },
};

type Copy = typeof en;

const uz: Copy = {
  title: "Nazar",
  tagline: "Tarmoq, serverlar, axborot tizimlari va kiberxavfsizlikni kuzatish hamda IT jamoasining amaliy ishlari.",
  columns: { monitoring: "Monitoring", practice: "Amaliy ishlar" },
  open: "Ochish",
  home: "Bosh sahifa",
  modules: "Ishlayotgan modullar", planned: "Bu yo‘nalishda rejalashtirilgan", kinds: { live: "Jonli", simulated: "Demo", planned: "Rejada" },
  noData: "Ma’lumot yetarli emas", unavailable: "Ma’lumotni yuklab bo‘lmadi.", forbidden: "Hisobingizda bu ma’lumotga ruxsat yo‘q.",
  moduleNames: {
    monitoring: "Monitoring tekshiruvlari", syslog: "Syslog", logs: "Faoliyat logi", assets: "Aktivlar inventari", topology: "Tarmoq topologiyasi",
    systems: "Tizimlar va loyihalar", incidents: "Hodisalar", vulns: "Zaifliklar", mitre: "MITRE ATT&CK", siem: "SIEM (hujumlar va qurilma hodisalari)", hunting: "Tahdid qidiruvi (loglar)", agents: "AI agent: insidentlar va takliflar",
    integrations: "Tahdid razvedkasi va integratsiyalar", playbooks: "Javob ssenariylari", scope: "Ruxsat doirasi", webscan: "Veb tekshiruv (ZAP, passiv)", pentest: "Pentest markazi", lab: "Xavfsizlik laboratoriyasi", configs: "Konfiguratsiya tarixi",
  },
  badges: { open: "{n} ta ochiq", down: "{n} ta javob bermayapti", active: "{n} ta faol", authorized: "{n} ta amaldagi ruxsat" },
  sections: {
    alerts: { title: "Ogohlantirishlar", card: "Barcha tizimlardan kelgan signallar", intro: "Ulangan monitoring va xavfsizlik manbalaridan kelgan barcha ochiq signallar bitta ro‘yxatda: kritik va ko‘rib chiqilmaganlari yuqorida.",
      planned: ["Har bir qatorda daraja, filial, mas’ul va manba, filtrlar bilan", "Takroriy signallar birlashtiriladi: birinchi va oxirgi vaqt, takrorlanish soni", "Texnik signal Tizimlarni boshqarish vazifasiga, xavfsizlik signali Blue Team tekshiruviga bog‘lanadi"] },
    status: { title: "Tizimlar holati", card: "Tarmoq, serverlar va xizmatlar", intro: "Filiallar, tarmoq qurilmalari, serverlar, virtual mashinalar, ilovalar va zaxira nusxalari: inventar, topologiya va joriy holat.",
      planned: ["Ulangan manba bersa: CPU, RAM, disk, paket yo‘qotilishi va oxirgi muvaffaqiyatli zaxira vaqti", "Xizmatlar bog‘liqligi va texnik xizmat holati", "Har bir aktivda filial va egasi"] },
    security: { title: "Kiberxavfsizlik", card: "Hujum signallari, SIEM va hodisalar", intro: "Barcha ulangan tizimlarning xavfsizlik holati: hodisalar, zaifliklar va log signallari bitta ko‘rinishda.",
      planned: ["SIEM, endpoint, firewall va identifikatsiya manbalari ulanishi", "Ehtimoliy hujum, tasdiqlangan hodisa, yolg‘on signal va telemetriya yetishmasligi alohida", "Signaldan Blue Team tekshiruvini ochish yoki takrorlanmasdan bog‘lash"] },
    operations: { title: "Tizimlarni boshqarish", card: "Serverlarni sozlash va xizmat ishlari", intro: "Konfiguratsiya o‘zgarishlari, yangilash, texnik xizmat, zaxirani tekshirish va tiklash: tasdiq va orqaga qaytish rejasi bilan.",
      planned: ["Vazifa: aktiv, sabab, bajaruvchi, muddat, ta’sir doirasi, tasdiq, reja va orqaga qaytish rejasi", "Holatlar: yangi, tasdiq kutilmoqda, bajarilmoqda, tekshirilmoqda, yakunlangan, bekor qilingan", "O‘zgarishdan oldin va keyin xizmat holati tekshiruvi auditga yoziladi"] },
    blue: { title: "Blue Team", card: "Hodisalarni tekshirish va javob choralari", intro: "Xavfsizlik hodisalari navbati, tekshiruvlar, javob ssenariylari va har bir qaror ortidagi dalillar.",
      planned: ["Baholash → tekshiruv → tasdiqlangan choralar → tiklanishni tekshirish → yakuniy hisobot", "Har bir hodisa kartasida bog‘langan signallar, dalillar va jamoa izohlari", "Texnik tuzatish kerak bo‘lsa, Tizimlarni boshqarishda bog‘langan vazifa ochiladi"] },
    red: { title: "Red Team", card: "Ruxsatli pentest va qayta tekshiruv", intro: "Ruxsatli xavfsizlik sinovlari: yozma ruxsat, tasdiqlangan aktivlar va doira, topilmalar va qayta tekshiruv.",
      planned: ["Sinov kartasi: yozma ruxsat, aktivlar, vaqt oralig‘i va mas’ullar", "Topilma: xavfsiz dalil, biznes ta’siri, tuzatish tavsiyasi va mas’ul", "Tasdiqlangan vositalar hisobotini import qilish; exploit yaratish va avtonom hujum yo‘q"] },
  },
  alertsTable: { level: "Daraja", time: "Ochilgan", branch: "Filial", asset: "Aktiv", source: "Manba", status: "Holat", owner: "Mas’ul",
    monitoring: "Monitoring", availability: "Mavjudlik", open: "Ochiq", acknowledged: "Ko‘rib chiqilgan", none: "Ochiq ogohlantirish yo‘q.",
    note: "Filial va mas’ul hali qayd etilmaydi, shuning uchun — ko‘rsatiladi. Ogohlantirishlar simulyatsiya qilingan monitoring kollektoridan keladi." },
  securityKpi: { incidents: "Faol hodisalar", critical: "Kritik", vulns: "Ochiq zaifliklar", overdue: "Muddati o‘tgan", syslog: "Syslog xatolari · 24 soat",
    siemAttacks: "Hujumlar (24 soat)", siemAttackers: "Hujumchi manzillar", siemProblems: "Ochiq qurilma muammolari", siemLink: "SIEM’ni ochish", telemetry: "Xavfsizlik telemetriyasi", siemMissing: "SIEM, endpoint, firewall yoki identifikatsiya manbasi ulanmagan: hujumlarni baholash uchun ma’lumot yetarli emas." },
  blueKpi: { queue: "Hodisalar navbati", untriaged: "Hali baholanmagan", resolved: "Hal qilingan (30 kun)", ask: "Blue team bilim bazasiga savol (aniqlash, javob choralari, mustahkamlash)" },
  redKpi: { active: "Amaldagi ruxsatlar", drafts: "Tasdiq kutmoqda", vulns: "Ochiq topilmalar", rule: "Sinov faqat tasdiqlangan, to‘rt ko‘z qoidasidan o‘tgan ruxsat doirasida boshlanadi. Nazar exploit yaratmaydi va o‘zi hujum qilmaydi.", ask: "Red team bilim bazasiga savol (usullar va ularni aniqlash)" },
  opsKpi: { assets: "Aktivlar", systems: "Tizimlar", schedule: "Tekshiruv jadvali", on: "Yoqilgan", off: "O‘chiq" },
};

const ru: Copy = {
  title: "Nazar",
  tagline: "Мониторинг сетей, серверов, информационных систем и кибербезопасности и практическая работа IT-команды.",
  columns: { monitoring: "Мониторинг", practice: "Практическая работа" },
  open: "Открыть",
  home: "Главная",
  modules: "Работающие модули", planned: "Запланировано в этом направлении", kinds: { live: "Живые", simulated: "Демо", planned: "Запланировано" },
  noData: "Недостаточно данных", unavailable: "Не удалось загрузить данные.", forbidden: "У вашей учётной записи нет доступа к этим данным.",
  moduleNames: {
    monitoring: "Проверки мониторинга", syslog: "Syslog", logs: "Журнал действий", assets: "Реестр активов", topology: "Топология сети",
    systems: "Системы и проекты", incidents: "Инциденты", vulns: "Уязвимости", mitre: "MITRE ATT&CK", siem: "SIEM (атаки и события устройств)", hunting: "Поиск угроз (журналы)", agents: "AI-агент: инциденты и предложения",
    integrations: "Разведка угроз и интеграции", playbooks: "Сценарии реагирования", scope: "Область разрешений", webscan: "Веб-проверки (ZAP, пассивно)", pentest: "Центр пентеста", lab: "Лаборатория безопасности", configs: "История конфигураций",
  },
  badges: { open: "открыто: {n}", down: "не отвечают: {n}", active: "активно: {n}", authorized: "действующих разрешений: {n}" },
  sections: {
    alerts: { title: "Оповещения", card: "Сигналы от всех систем", intro: "Все открытые сигналы от подключённых источников мониторинга и безопасности в одном списке: критичные и непросмотренные сверху.",
      planned: ["Уровень, филиал, ответственный и источник в каждой строке, с фильтрами", "Повторные сигналы объединяются: первое и последнее время, число повторов", "Технический сигнал связывается с задачей управления системами, сигнал безопасности — с расследованием Blue Team"] },
    status: { title: "Состояние систем", card: "Сеть, серверы и сервисы", intro: "Филиалы, сетевые устройства, серверы, виртуальные машины, приложения и резервные копии: реестр, топология и текущее состояние.",
      planned: ["CPU, RAM, диск, потери пакетов и время последней успешной копии, если их даёт подключённый источник", "Зависимости сервисов и режим обслуживания", "Филиал и владелец у каждого актива"] },
    security: { title: "Кибербезопасность", card: "Сигналы атак, SIEM и инциденты", intro: "Состояние безопасности всех подключённых систем: инциденты, уязвимости и сигналы журналов в одном виде.",
      planned: ["Подключение SIEM, endpoint, межсетевых экранов и систем идентификации", "Отдельные состояния: вероятная атака, подтверждённый инцидент, ложный сигнал, нехватка телеметрии", "Открытие или привязка расследования Blue Team из сигнала без дублей"] },
    operations: { title: "Управление системами", card: "Настройка серверов и обслуживание", intro: "Изменения конфигурации, обновления, обслуживание, проверка и восстановление резервных копий — с утверждением и планом отката.",
      planned: ["Задача: актив, причина, исполнитель, срок, область влияния, утверждение, план и план отката", "Состояния: новая, ждёт утверждения, выполняется, проверяется, завершена, отменена", "Проверка сервиса до и после изменения записывается в аудит"] },
    blue: { title: "Blue Team", card: "Расследование и реагирование", intro: "Очередь инцидентов безопасности, расследования, сценарии реагирования и доказательства каждого решения.",
      planned: ["Оценка → расследование → утверждённые меры → проверка восстановления → итоговый отчёт", "Связанные сигналы, доказательства и заметки команды в карточке инцидента", "Открытие связанной задачи управления системами, если нужно техническое исправление"] },
    red: { title: "Red Team", card: "Разрешённый пентест и перепроверка", intro: "Разрешённое тестирование безопасности: письменное разрешение, утверждённые активы и область, находки и перепроверка.",
      planned: ["Карточка проверки: письменное разрешение, активы, окно и ответственные", "Находка: безопасные доказательства, влияние на бизнес, рекомендация и ответственный", "Импорт отчётов одобренных инструментов; без создания эксплойтов и автономных атак"] },
  },
  alertsTable: { level: "Уровень", time: "Открыто", branch: "Филиал", asset: "Актив", source: "Источник", status: "Состояние", owner: "Ответственный",
    monitoring: "Мониторинг", availability: "Доступность", open: "Открыто", acknowledged: "Просмотрено", none: "Открытых оповещений нет.",
    note: "Филиал и ответственный пока не записываются, поэтому показан —. Оповещения приходят от смоделированного коллектора мониторинга." },
  securityKpi: { incidents: "Активные инциденты", critical: "Критические", vulns: "Открытые уязвимости", overdue: "Просрочены", syslog: "Ошибки syslog · 24 ч",
    siemAttacks: "Атаки (24 ч)", siemAttackers: "Атакующие адреса", siemProblems: "Открытые проблемы устройств", siemLink: "Открыть SIEM", telemetry: "Телеметрия безопасности", siemMissing: "Не подключён ни один источник SIEM, endpoint, межсетевого экрана или идентификации: недостаточно данных для оценки атак." },
  blueKpi: { queue: "Очередь инцидентов", untriaged: "Ещё не оценены", resolved: "Решены (30 дней)", ask: "Вопрос к базе знаний blue team (обнаружение, реагирование, усиление защиты)" },
  redKpi: { active: "Действующие разрешения", drafts: "Ждут утверждения", vulns: "Открытые находки", rule: "Тестирование начинается только в рамках утверждённого разрешения по правилу четырёх глаз. Nazar не создаёт эксплойты и не атакует самостоятельно.", ask: "Вопрос к базе знаний red team (техники и их обнаружение)" },
  opsKpi: { assets: "Активы", systems: "Системы", schedule: "Расписание проверок", on: "Включено", off: "Выключено" },
};

export const homeCopy: Record<Locale, Copy> = { uz, ru, en };
