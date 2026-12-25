import type { Locale } from "./messages";

export type Viz = "bars" | "line" | "gauge" | "stat" | "donut" | "table";
export type Size = "sm" | "md" | "lg";

export type WidgetSpec = { key: string; viz: Viz[]; default: Viz };
export type Placed = { id: string; widget: string; viz: Viz; size: Size };
export type Dashboard = { id: string; name: string; layout: Placed[]; created_at?: string; updated_at?: string };

export type Metrics = {
  events_timeline: { by_hour: { hour: string; events: number }[]; total: number };
  posture: { score: number; band: "healthy" | "attention" | "critical" | "unknown" };
  open_incidents: { open: number; critical: number; high: number };
  attackers: { count: number };
  log_sources: { active: number };
  attacks_severity: Record<"critical" | "high" | "medium" | "low", number>;
  vulns_severity: Record<"critical" | "high" | "medium" | "low", number>;
  automation_rules: { enabled: number };
  active_playbooks: { running: number };
  risk_assets: { name: string; critical: number; high: number; kev: boolean }[];
};

// The widget keys mirror the API catalog (custom_dashboards.WIDGETS).
export const WIDGET_KEYS = [
  "events_timeline", "posture", "open_incidents", "attackers",
  "log_sources", "attacks_severity", "vulns_severity",
  "automation_rules", "active_playbooks", "risk_assets",
] as const;

type Copy = {
  title: string;
  subtitle: string;
  readOnly: string;
  unavailable: string;
  mine: string;
  create: string;
  nameLabel: string;
  namePlaceholder: string;
  newDashboard: string;
  emptyList: string;
  emptyBoard: string;
  add: string;
  addHint: string;
  save: string;
  saving: string;
  edit: string;
  done: string;
  remove: string;
  moveUp: string;
  moveDown: string;
  del: string;
  confirmDel: string;
  open: string;
  back: string;
  vizLabel: string;
  sizeLabel: string;
  widgets: Record<(typeof WIDGET_KEYS)[number], string>;
  rules: string;
  playbooks: string;
  vizNames: Record<Viz, string>;
  sizes: Record<Size, string>;
  sev: Record<"critical" | "high" | "medium" | "low", string>;
  score: string;
  incidents: string;
  critical: string;
  attackers: string;
  sources: string;
  asset: string;
  empty: string;
};

export const studioCopy: Record<Locale, Copy> = {
  uz: {
    title: "Dashboard studiyasi",
    readOnly: "Dashboardlarni faqat ko‘rish mumkin.",
    unavailable: "Dashboard ma’lumotlarini yuklab bo‘lmadi. Qayta urinib ko‘ring.",
    subtitle: "O‘zingizning dashboardingizni yarating — widgetlarni tanlang, joylashtiring, saqlang",
    mine: "Mening dashboardlarim",
    create: "Dashboard yaratish",
    nameLabel: "Nomi",
    namePlaceholder: "Mas: Rahbar uchun ko‘rinish",
    newDashboard: "Yangi dashboard",
    emptyList: "Hali dashboard yo‘q. Yuqorida nom kiritib, birinchisini yarating.",
    emptyBoard: "Bo‘sh. Pastdagi katalogdan widget qo‘shing.",
    add: "Widget qo‘shish",
    addHint: "Katalogdan tanlang — jonli ma’lumot bilan chiziladi",
    save: "Saqlash",
    saving: "Saqlanmoqda…",
    edit: "Tahrirlash",
    done: "Tayyor",
    remove: "O‘chirish",
    moveUp: "Yuqoriga",
    moveDown: "Pastga",
    del: "Dashboardni o‘chirish",
    confirmDel: "Ushbu dashboard o‘chirilsinmi?",
    open: "Ochish",
    back: "← Ro‘yxatga",
    vizLabel: "Ko‘rinish",
    sizeLabel: "O‘lcham",
    widgets: {
      events_timeline: "Hodisalar (24 soat)",
      posture: "Xavfsizlik ko‘rsatkichi",
      open_incidents: "Ochiq insidentlar",
      attackers: "Hujum manbalari (24s)",
      log_sources: "Faol jurnal manbalari",
      attacks_severity: "Hujumlar darajasi bo‘yicha",
      vulns_severity: "Zaifliklar darajasi bo‘yicha",
      automation_rules: "Avtomatlashtirish qoidalari",
      active_playbooks: "Faol javob ssenariylari",
      risk_assets: "Eng xavfli aktivlar",
    },
    vizNames: { bars: "Ustunlar", line: "Chiziq", gauge: "Shkala", stat: "Raqam", donut: "Doira", table: "Jadval" },
    sizes: { sm: "Kichik", md: "O‘rta", lg: "Katta" },
    sev: { critical: "Kritik", high: "Yuqori", medium: "O‘rta", low: "Past" },
    score: "ball",
    incidents: "insident",
    critical: "kritik",
    attackers: "manba",
    sources: "manba",
    asset: "Aktiv",
    rules: "qoida",
    playbooks: "ssenariy",
    empty: "Ma’lumot yo‘q",
  },
  en: {
    title: "Dashboard studio",
    readOnly: "Dashboards are read-only.",
    unavailable: "Dashboard data could not be loaded. Please try again.",
    subtitle: "Build your own dashboard — pick widgets, arrange them, save",
    mine: "My dashboards",
    create: "Create dashboard",
    nameLabel: "Name",
    namePlaceholder: "e.g. Executive view",
    newDashboard: "New dashboard",
    emptyList: "No dashboards yet. Enter a name above to create your first.",
    emptyBoard: "Empty. Add a widget from the catalog below.",
    add: "Add widget",
    addHint: "Pick from the catalog — drawn with live data",
    save: "Save",
    saving: "Saving…",
    edit: "Edit",
    done: "Done",
    remove: "Remove",
    moveUp: "Move up",
    moveDown: "Move down",
    del: "Delete dashboard",
    confirmDel: "Delete this dashboard?",
    open: "Open",
    back: "← Back to list",
    vizLabel: "View",
    sizeLabel: "Size",
    widgets: {
      events_timeline: "Events (24h)",
      posture: "Security posture",
      open_incidents: "Open incidents",
      attackers: "Attack sources (24h)",
      log_sources: "Active log sources",
      attacks_severity: "Attacks by severity",
      vulns_severity: "Vulnerabilities by severity",
      automation_rules: "Automation rules",
      active_playbooks: "Active playbooks",
      risk_assets: "Top risky assets",
    },
    vizNames: { bars: "Bars", line: "Line", gauge: "Gauge", stat: "Number", donut: "Donut", table: "Table" },
    sizes: { sm: "Small", md: "Medium", lg: "Large" },
    sev: { critical: "Critical", high: "High", medium: "Medium", low: "Low" },
    score: "score",
    incidents: "incidents",
    critical: "critical",
    attackers: "sources",
    sources: "sources",
    asset: "Asset",
    rules: "rules",
    playbooks: "playbooks",
    empty: "No data",
  },
  ru: {
    title: "Студия дашбордов",
    readOnly: "Дашборды доступны только для просмотра.",
    unavailable: "Не удалось загрузить данные дашборда. Повторите попытку.",
    subtitle: "Соберите свой дашборд — выберите виджеты, расставьте, сохраните",
    mine: "Мои дашборды",
    create: "Создать дашборд",
    nameLabel: "Название",
    namePlaceholder: "напр. Для руководителя",
    newDashboard: "Новый дашборд",
    emptyList: "Дашбордов пока нет. Введите название выше, чтобы создать первый.",
    emptyBoard: "Пусто. Добавьте виджет из каталога ниже.",
    add: "Добавить виджет",
    addHint: "Выберите из каталога — рисуется с живыми данными",
    save: "Сохранить",
    saving: "Сохранение…",
    edit: "Редактировать",
    done: "Готово",
    remove: "Убрать",
    moveUp: "Вверх",
    moveDown: "Вниз",
    del: "Удалить дашборд",
    confirmDel: "Удалить этот дашборд?",
    open: "Открыть",
    back: "← К списку",
    vizLabel: "Вид",
    sizeLabel: "Размер",
    widgets: {
      events_timeline: "События (24ч)",
      posture: "Показатель безопасности",
      open_incidents: "Открытые инциденты",
      attackers: "Источники атак (24ч)",
      log_sources: "Активные источники",
      attacks_severity: "Атаки по уровню",
      vulns_severity: "Уязвимости по уровню",
      automation_rules: "Правила автоматизации",
      active_playbooks: "Активные плейбуки",
      risk_assets: "Самые рисковые активы",
    },
    vizNames: { bars: "Столбцы", line: "Линия", gauge: "Шкала", stat: "Число", donut: "Кольцо", table: "Таблица" },
    sizes: { sm: "Маленький", md: "Средний", lg: "Большой" },
    sev: { critical: "Критич.", high: "Высокий", medium: "Средний", low: "Низкий" },
    score: "балл",
    incidents: "инцидентов",
    critical: "критич.",
    attackers: "источн.",
    sources: "источн.",
    asset: "Актив",
    rules: "правил",
    playbooks: "плейбуков",
    empty: "Нет данных",
  },
};
