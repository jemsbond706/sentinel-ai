import type { Locale } from "./messages";

export const logLevels = ["debug", "info", "warning", "error", "security"] as const;
export const logCategories = ["auth", "inventory", "discovery", "monitoring", "collector", "ai", "knowledge", "scope", "incidents", "vulns", "syslog", "lab", "pentest", "automation", "security", "system"] as const;
export type LogLevel = (typeof logLevels)[number];

export const logsCopy = {
  uz: {
    title: "Faoliyat logi",
    intro: "Tashkilotingizdagi har bir muhim hodisa shu yerda jonli ko‘rinadi: kirishlar, qurilmalar, monitoring, AI va bilimlar bazasi.",
    privacy: "Parollar, tokenlar, hujjat matni va AI savollari logga hech qachon yozilmaydi.",
    live: "Jonli", paused: "To‘xtatilgan", pause: "To‘xtatish", resume: "Davom ettirish",
    search: "Qidirish", searchPlaceholder: "Hodisa, qurilma yoki foydalanuvchi…",
    level: "Daraja", category: "Bo‘lim", all: "Hammasi", showDebug: "Debug yozuvlarini ko‘rsatish",
    time: "Vaqt", actor: "Kim", action: "Amal", message: "Xabar",
    empty: "Log bo‘sh. Yangi hodisalar paydo bo‘lishi bilan shu yerda ko‘rinadi.",
    missing: "Log fayli yo‘q: u arxivga olingan yoki hali birorta hodisa yozilmagan. Keyingi hodisa yangi fayl yaratadi.",
    file: "Fayl", size: "Hajmi", rotated: "Eski nusxa bor", limit: "Chegara", count: "Ko‘rsatilmoqda",
    unavailable: "Logni yuklab bo‘lmadi. Birozdan keyin qayta urinib ko‘ring.",
    clear: {
      title: "Logni tozalash",
      body: "Yozuvlar bu sahifadan olinadi, lekin o‘chmaydi: ular serverda arxivda qoladi. Kim, qachon tozalagani alohida saqlanadi.",
      confirm: "Tushundim, logni arxivga olish", submit: "Logni tozalash", pending: "Arxivga olinmoqda…",
      viewer: "Logni faqat administrator tozalay oladi.",
      history: "Tozalashlar tarixi", none: "Log hali tozalanmagan.", bytes: "bayt",
    },
    results: { cleared: "Log arxivga olindi.", error: "Amal bajarilmadi." },
    levels: { debug: "Debug", info: "Ma’lumot", warning: "Ogohlantirish", error: "Xato", security: "Xavfsizlik" },
    categories: { auth: "Kirish", inventory: "Inventar", discovery: "Discovery", monitoring: "Monitoring", collector: "Collector",
      ai: "AI", knowledge: "Bilimlar", scope: "Ruxsat doirasi", incidents: "Incidentlar", vulns: "Zaifliklar", syslog: "Syslog", lab: "Laboratoriya", pentest: "Pentest", automation: "Avtomatlashtirish", security: "Xavfsizlik", system: "Tizim" },
  },
  ru: {
    title: "Журнал действий",
    intro: "Все важные события вашей организации появляются здесь в реальном времени: входы, устройства, мониторинг, AI и база знаний.",
    privacy: "Пароли, токены, текст документов и вопросы к AI никогда не записываются в журнал.",
    live: "В реальном времени", paused: "Пауза", pause: "Приостановить", resume: "Продолжить",
    search: "Поиск", searchPlaceholder: "Событие, устройство или пользователь…",
    level: "Уровень", category: "Область", all: "Все", showDebug: "Показывать отладочные записи",
    time: "Время", actor: "Кто", action: "Действие", message: "Сообщение",
    empty: "Журнал пуст. Новые события появятся здесь по мере возникновения.",
    missing: "Файла журнала нет: он перенесён в архив или ещё ничего не записано. Следующее событие создаст новый файл.",
    file: "Файл", size: "Размер", rotated: "Сохранена старая копия", limit: "Лимит", count: "Показано",
    unavailable: "Не удалось загрузить журнал. Повторите чуть позже.",
    clear: {
      title: "Очистить журнал",
      body: "Записи исчезнут с этой страницы, но не удалятся: они останутся в архиве на сервере. Кто и когда очистил журнал, хранится отдельно.",
      confirm: "Я понимаю, перенести журнал в архив", submit: "Очистить журнал", pending: "Перенос в архив…",
      viewer: "Очищать журнал могут только администраторы.",
      history: "История очисток", none: "Журнал ещё не очищался.", bytes: "байт",
    },
    results: { cleared: "Журнал перенесён в архив.", error: "Действие не выполнено." },
    levels: { debug: "Отладка", info: "Инфо", warning: "Предупреждение", error: "Ошибка", security: "Безопасность" },
    categories: { auth: "Вход", inventory: "Реестр", discovery: "Обнаружение", monitoring: "Мониторинг", collector: "Коллектор",
      ai: "AI", knowledge: "Знания", scope: "Область", incidents: "Инциденты", vulns: "Уязвимости", syslog: "Syslog", lab: "Лаборатория", pentest: "Пентест", automation: "Автоматизация", security: "Безопасность", system: "Система" },
  },
  en: {
    title: "Activity log",
    intro: "Every important event in your organization appears here live: sign-ins, devices, monitoring, AI and the knowledge base.",
    privacy: "Passwords, tokens, document text and AI questions are never written to the log.",
    live: "Live", paused: "Paused", pause: "Pause", resume: "Resume",
    search: "Search", searchPlaceholder: "Event, device or user…",
    level: "Level", category: "Area", all: "All", showDebug: "Show debug entries",
    time: "Time", actor: "Who", action: "Action", message: "Message",
    empty: "The log is empty. New events will appear here as they happen.",
    missing: "There is no log file: it was archived or nothing has been logged yet. The next event creates a new file.",
    file: "File", size: "Size", rotated: "Older copy kept", limit: "Limit", count: "Showing",
    unavailable: "The log could not be loaded. Try again shortly.",
    clear: {
      title: "Clear log",
      body: "The entries leave this page but are not deleted: they stay in an archive on the server. Who cleared the log and when is kept separately.",
      confirm: "I understand, move the log to the archive", submit: "Clear log", pending: "Archiving…",
      viewer: "Only administrators can clear the log.",
      history: "Clearing history", none: "The log has not been cleared yet.", bytes: "bytes",
    },
    results: { cleared: "Log archived.", error: "The action failed." },
    levels: { debug: "Debug", info: "Info", warning: "Warning", error: "Error", security: "Security" },
    categories: { auth: "Sign-in", inventory: "Inventory", discovery: "Discovery", monitoring: "Monitoring", collector: "Collector",
      ai: "AI", knowledge: "Knowledge", scope: "Scope", incidents: "Incidents", vulns: "Vulnerabilities", syslog: "Syslog", lab: "Lab", pentest: "Pentest", automation: "Automation", security: "Security", system: "System" },
  },
} satisfies Record<Locale, unknown>;

export type LogEvent = {
  id: string; ts: string; level: LogLevel; category: string; action: string; actor: string; message: string;
  details: Record<string, string | number | boolean | null>;
};
export type LogStats = { exists: boolean; file: string; bytes: number; rotated: boolean; max_bytes: number };
