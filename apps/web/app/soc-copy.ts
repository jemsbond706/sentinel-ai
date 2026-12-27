import type { Locale } from "./messages";

export const SOC_HOURS = [1, 6, 24, 72] as const;
export type SocHours = (typeof SOC_HOURS)[number];
export const socHoursOf = (raw: string | undefined): SocHours => {
  const n = Number(raw);
  return (SOC_HOURS as readonly number[]).includes(n) ? (n as SocHours) : 24;
};

type Copy = {
  title: string;
  intro: string;
  live: string;
  paused: string;
  goLive: string;
  pause: string;
  updated: string;
  every: string;
  window: string;
  hours: Record<SocHours, string>;
  level: string;
  levels: Record<1 | 2 | 3 | 4 | 5, string>;
  kpi: { attacks: string; critical: string; attackers: string; problems: string; automations: string; runs24h: string };
  stream: string;
  streamHint: string;
  noStream: string;
  openSiem: string;
  correlation: string;
  attackers: string;
  attacks: string;
  noAttackers: string;
  timeline: string;
  automation: string;
  rules: string;
  rulesHint: string;
  noRules: string;
  on: string;
  off: string;
  fired: string;
  runs: string;
  noRuns: string;
  queues: string;
  queueNames: Record<string, string>;
  openSoar: string;
  posture: string;
};

export const socCopy: Record<Locale, Copy> = {
  uz: {
    title: "SOC konsoli",
    intro: "Jonli xavfsizlik markazi — SIEM hodisalari va avtomatik javob (SOAR) bir ekranda, haqiqiy vaqt rejimida.",
    live: "JONLI",
    paused: "TO‘XTATILGAN",
    goLive: "Jonli rejim",
    pause: "To‘xtatish",
    updated: "Yangilandi",
    every: "har {n}s",
    window: "Oyna",
    hours: { 1: "1 soat", 6: "6 soat", 24: "24 soat", 72: "3 kun" },
    level: "Tahdid darajasi",
    levels: { 1: "Kritik", 2: "Yuqori", 3: "Ochiq ishlar", 4: "Hujum kuzatilmoqda", 5: "Tinch" },
    kpi: { attacks: "Hujumlar", critical: "Kritik", attackers: "Manbalar", problems: "Ochiq muammolar", automations: "Faol qoidalar", runs24h: "Javoblar 24s" },
    stream: "Jonli hodisa oqimi",
    streamHint: "Eng so‘nggi SIEM hodisalari",
    noStream: "Hodisa yo‘q",
    openSiem: "To‘liq SIEM →",
    correlation: "Korrelyatsiya",
    attackers: "Asosiy hujum manbalari",
    attacks: "Eng ko‘p hujum turlari",
    noAttackers: "Hujum manbasi yo‘q",
    timeline: "Vaqt bo‘yicha",
    automation: "Avtomatik javob (SOAR)",
    rules: "Faol qoidalar",
    rulesHint: "Hodisa shartga mos kelsa, avtomat ishga tushadi",
    noRules: "Qoida yo‘q",
    on: "Yoqilgan",
    off: "O‘chiq",
    fired: "ishladi",
    runs: "So‘nggi javoblar",
    noRuns: "Hali javob yo‘q",
    queues: "Kutayotgan navbatlar",
    queueNames: {
      block_proposals: "Bloklash takliflari", scope_drafts: "Qamrov qoralamalari", incidents_untriaged: "Saralanmagan insidentlar",
      alerts_unacknowledged: "Tasdiqlanmagan ogohlantirishlar", ai_threats: "AI tahdidlari", findings_to_confirm: "Tasdiq kутayotgan topilmalar",
    },
    openSoar: "SOAR boshqaruvi →",
    posture: "Xavfsizlik ko‘rsatkichi",
  },
  en: {
    title: "SOC console",
    intro: "A live security operations centre — SIEM events and automated response (SOAR) on one screen, in real time.",
    live: "LIVE",
    paused: "PAUSED",
    goLive: "Go live",
    pause: "Pause",
    updated: "Updated",
    every: "every {n}s",
    window: "Window",
    hours: { 1: "1 hour", 6: "6 hours", 24: "24 hours", 72: "3 days" },
    level: "Threat level",
    levels: { 1: "Critical", 2: "High", 3: "Open work", 4: "Attack observed", 5: "Calm" },
    kpi: { attacks: "Attacks", critical: "Critical", attackers: "Sources", problems: "Open problems", automations: "Active rules", runs24h: "Responses 24h" },
    stream: "Live event stream",
    streamHint: "Most recent SIEM events",
    noStream: "No events",
    openSiem: "Full SIEM →",
    correlation: "Correlation",
    attackers: "Top attack sources",
    attacks: "Top attack types",
    noAttackers: "No attack sources",
    timeline: "Over time",
    automation: "Automated response (SOAR)",
    rules: "Active rules",
    rulesHint: "When an event matches, the automation runs",
    noRules: "No rules",
    on: "Enabled",
    off: "Off",
    fired: "fired",
    runs: "Recent responses",
    noRuns: "No responses yet",
    queues: "Waiting queues",
    queueNames: {
      block_proposals: "Block proposals", scope_drafts: "Scope drafts", incidents_untriaged: "Untriaged incidents",
      alerts_unacknowledged: "Unacknowledged alerts", ai_threats: "AI threats", findings_to_confirm: "Findings to confirm",
    },
    openSoar: "SOAR control →",
    posture: "Security posture",
  },
  ru: {
    title: "SOC-консоль",
    intro: "Живой центр безопасности — события SIEM и автоматический ответ (SOAR) на одном экране, в реальном времени.",
    live: "ЖИВОЙ",
    paused: "ПАУЗА",
    goLive: "Живой режим",
    pause: "Пауза",
    updated: "Обновлено",
    every: "каждые {n}с",
    window: "Окно",
    hours: { 1: "1 час", 6: "6 часов", 24: "24 часа", 72: "3 дня" },
    level: "Уровень угрозы",
    levels: { 1: "Критический", 2: "Высокий", 3: "Открытые дела", 4: "Наблюдается атака", 5: "Спокойно" },
    kpi: { attacks: "Атаки", critical: "Критич.", attackers: "Источники", problems: "Открытые проблемы", automations: "Активные правила", runs24h: "Ответы 24ч" },
    stream: "Живой поток событий",
    streamHint: "Самые свежие события SIEM",
    noStream: "Нет событий",
    openSiem: "Полный SIEM →",
    correlation: "Корреляция",
    attackers: "Главные источники атак",
    attacks: "Частые типы атак",
    noAttackers: "Нет источников атак",
    timeline: "По времени",
    automation: "Автоматический ответ (SOAR)",
    rules: "Активные правила",
    rulesHint: "При совпадении события автоматизация срабатывает",
    noRules: "Нет правил",
    on: "Включено",
    off: "Выкл",
    fired: "сраб.",
    runs: "Недавние ответы",
    noRuns: "Ответов пока нет",
    queues: "Очереди ожидания",
    queueNames: {
      block_proposals: "Предложения блокировки", scope_drafts: "Черновики охвата", incidents_untriaged: "Несортированные инциденты",
      alerts_unacknowledged: "Неподтверждённые оповещения", ai_threats: "ИИ-угрозы", findings_to_confirm: "Находки на подтверждение",
    },
    openSoar: "Управление SOAR →",
    posture: "Показатель безопасности",
  },
};
