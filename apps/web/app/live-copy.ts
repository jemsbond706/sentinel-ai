import type { Locale } from "./messages";

const en = {
  common: { live: "Live", fullscreen: "Full screen", exitFullscreen: "Exit full screen", updated: "Updated", error: "Live data could not be loaded; showing the last picture.", perMinute: "/min" },
  system: {
    title: "Channel map", subtitle: "Every channel Nazar depends on, with what is flowing through it right now",
    note: "Logical layout: positions show how devices connect to Nazar, not where they stand.",
    core: "Nazar", internet: "Internet", server: "Nazar monitor",
    kinds: { server: "Server", router: "Router", switch: "Switch", firewall: "Firewall", vm: "Virtual machine", other: "Storage / other", collector: "Collector agent", source: "Log source" },
    legend: { probe: "Device checks", logs: "Logs", heartbeat: "Collector link", edge: "Edge events", down: "No traffic" },
    state: { up: "Answering", down: "Not answering", stale: "No fresh check", unknown: "Never checked" },
    kpi: { devices: "Devices", up: "Answering", down: "Down", silent: "Silent", channels: "Channels alive", logs: "Logs", edge: "Edge events" },
    collector: "Collector", source: "Log source", lastSeen: "last seen", never: "never", latency: "latency",
    empty: "No devices or channels yet. Add devices and a collector agent, then send syslog to Nazar.",
  },
  red: {
    title: "Red Team radar", subtitle: "Authorized attack surface: what is in scope, when it was tested and what was found",
    rule: "The radar only shows. Tests start only from the Pentest Center, inside an approved scope.",
    operator: "Red Team", rings: ["≤ 7 days", "≤ 30 days", "≤ 90 days", "older / never"], outside: "Outside scope",
    kinds: { firewall: "Firewalls", router: "Routers", switch: "Switches", server: "Servers", vm: "VMs", other: "Other", hostname: "Hostnames" },
    activeTest: "Test in progress", legendDevice: "Device picture: frame colour = worst finding", neverTested: "never tested", daysAgo: "{d} d ago", today: "today",
    kpi: { inScope: "In scope", outside: "Outside scope", tested: "Tested ≤ 90 d", never: "Never tested", active: "Active tests", findings: "Open findings" },
    priority: "Next targets", priorityHint: "In scope, but never or long ago tested, or carrying serious findings",
    none: "Every in-scope asset was tested recently and carries no serious findings.",
    noScope: "No approved scope is valid now, so nothing is in scope. Approve one in the Scope Manager.",
    severity: { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" },
  },
  coverage: {
    title: "Infrastructure coverage", subtitle: "Does every device get watched, analysed and tested? Checked again every 30 seconds.",
    score: "Coverage", full: "Fully covered", of: "{n} of {total}",
    layers: { monitoring: "Monitoring", logs: "Log analysis", testing: "Authorized testing" },
    layerHint: { monitoring: "System status: a fresh check in the last 15 min", logs: "Blue Team: its logs reached the SIEM in 24 h", testing: "Red Team: in scope and tested in 90 days" },
    ai: "AI", aiProtect: "Protection of AI", aiDefend: "AI-assisted defence",
    firewall: { monitor: "AI Firewall watching", alert: "AI Firewall alerting", block: "AI Firewall blocking", redact: "AI Firewall redacting", require_approval: "AI Firewall asks for approval", none: "AI Firewall not configured" },
    aiAssets: "{n} AI services, {u} not approved", aiThreats: "{n} open AI threats", assistantOn: "Nazar AI assistant configured", assistantOff: "Nazar AI assistant not configured", proposals: "{n} proposals waiting",
    gaps: "Gaps to close", noGaps: "Every device is covered by all three layers.", empty: "No devices yet.",
    fix: { monitoring: "Add to a collector", logs: "Send its syslog", testing: "Plan a test", scope: "Add to a scope" },
  },
};
type Copy = typeof en;

const uz: Copy = {
  common: { live: "Jonli", fullscreen: "To‘liq ekran", exitFullscreen: "To‘liq ekrandan chiqish", updated: "Yangilandi", error: "Jonli ma’lumotni yuklab bo‘lmadi; oxirgi holat ko‘rsatilmoqda.", perMinute: "/daq" },
  system: {
    title: "Kanallar xaritasi", subtitle: "Nazar tayangan barcha kanallar va hozir ulardan nima o‘tayotgani",
    note: "Mantiqiy joylashuv: qurilmalar Nazarga qanday ulanganini ko‘rsatadi, joylashgan joyini emas.",
    core: "Nazar", internet: "Internet", server: "Nazar monitori",
    kinds: { server: "Server", router: "Router", switch: "Switch", firewall: "Firewall", vm: "Virtual mashina", other: "Xotira / boshqa", collector: "Kollektor agenti", source: "Log manbai" },
    legend: { probe: "Qurilma tekshiruvi", logs: "Loglar", heartbeat: "Kollektor aloqasi", edge: "Chegara hodisalari", down: "Trafik yo‘q" },
    state: { up: "Javob bermoqda", down: "Javob bermayapti", stale: "Yangi tekshiruv yo‘q", unknown: "Hech tekshirilmagan" },
    kpi: { devices: "Qurilmalar", up: "Javob bermoqda", down: "Ishlamayapti", silent: "Jim", channels: "Faol kanallar", logs: "Loglar", edge: "Chegara hodisalari" },
    collector: "Kollektor", source: "Log manbai", lastSeen: "oxirgi marta", never: "hech qachon", latency: "kechikish",
    empty: "Hali qurilma yoki kanal yo‘q. Qurilmalar va kollektor agentini qo‘shing, so‘ng syslog’ni Nazarga yuboring.",
  },
  red: {
    title: "Red Team radari", subtitle: "Ruxsat etilgan hujum yuzasi: nima doirada, qachon sinalgan va nima topilgan",
    rule: "Radar faqat ko‘rsatadi. Sinovlar faqat Pentest markazidan, tasdiqlangan ruxsat doirasida boshlanadi.",
    operator: "Red Team", rings: ["≤ 7 kun", "≤ 30 kun", "≤ 90 kun", "eski / hech qachon"], outside: "Doiradan tashqarida",
    kinds: { firewall: "Firewall’lar", router: "Routerlar", switch: "Switch’lar", server: "Serverlar", vm: "VM’lar", other: "Boshqa", hostname: "Domen nomlari" },
    activeTest: "Sinov ketmoqda", legendDevice: "Qurilma rasmi: ramka rangi — eng jiddiy topilma", neverTested: "hech sinalmagan", daysAgo: "{d} kun oldin", today: "bugun",
    kpi: { inScope: "Doirada", outside: "Doiradan tashqarida", tested: "≤ 90 kunda sinalgan", never: "Hech sinalmagan", active: "Faol sinovlar", findings: "Ochiq topilmalar" },
    priority: "Navbatdagi nishonlar", priorityHint: "Doirada, lekin sinalmagan yoki ancha oldin sinalgan, yoki jiddiy topilmasi bor",
    none: "Doiradagi barcha aktivlar yaqinda sinalgan va jiddiy topilma yo‘q.",
    noScope: "Hozir amal qiladigan tasdiqlangan ruxsat yo‘q, shuning uchun hech narsa doirada emas. Uni Ruxsat doirasi bo‘limida tasdiqlang.",
    severity: { critical: "Kritik", high: "Yuqori", medium: "O‘rta", low: "Past", info: "Ma’lumot" },
  },
  coverage: {
    title: "Infratuzilma qamrovi", subtitle: "Har bir qurilma kuzatilyaptimi, tahlil qilinyaptimi va sinalyaptimi? Har 30 soniyada qayta tekshiriladi.",
    score: "Qamrov", full: "To‘liq qamralgan", of: "{total} tadan {n} tasi",
    layers: { monitoring: "Monitoring", logs: "Log tahlili", testing: "Ruxsatli sinov" },
    layerHint: { monitoring: "Tizim holati: so‘nggi 15 daqiqada yangi tekshiruv", logs: "Blue Team: loglari 24 soatda SIEM’ga yetgan", testing: "Red Team: doirada va 90 kunda sinalgan" },
    ai: "AI", aiProtect: "AI himoyasi", aiDefend: "AI yordamida himoya",
    firewall: { monitor: "AI Firewall kuzatmoqda", alert: "AI Firewall ogohlantirmoqda", block: "AI Firewall bloklamoqda", redact: "AI Firewall yashirmoqda", require_approval: "AI Firewall tasdiq so‘raydi", none: "AI Firewall sozlanmagan" },
    aiAssets: "{n} ta AI xizmati, {u} tasi tasdiqlanmagan", aiThreats: "{n} ta ochiq AI tahdidi", assistantOn: "Nazar AI yordamchisi sozlangan", assistantOff: "Nazar AI yordamchisi sozlanmagan", proposals: "{n} ta taklif kutmoqda",
    gaps: "Yopilishi kerak bo‘lgan bo‘shliqlar", noGaps: "Har bir qurilma uchala qatlam bilan qamralgan.", empty: "Hali qurilma yo‘q.",
    fix: { monitoring: "Kollektorga qo‘shish", logs: "Syslog’ini yuborish", testing: "Sinovni rejalash", scope: "Ruxsat doirasiga qo‘shish" },
  },
};

const ru: Copy = {
  common: { live: "В реальном времени", fullscreen: "Во весь экран", exitFullscreen: "Выйти из полноэкранного режима", updated: "Обновлено", error: "Не удалось загрузить данные; показано последнее состояние.", perMinute: "/мин" },
  system: {
    title: "Карта каналов", subtitle: "Все каналы, на которых держится Nazar, и что по ним идёт сейчас",
    note: "Логическая схема: показывает, как устройства подключены к Nazar, а не где они находятся.",
    core: "Nazar", internet: "Интернет", server: "Монитор Nazar",
    kinds: { server: "Сервер", router: "Маршрутизатор", switch: "Коммутатор", firewall: "Межсетевой экран", vm: "Виртуальная машина", other: "Хранилище / другое", collector: "Агент-коллектор", source: "Источник журналов" },
    legend: { probe: "Проверки устройств", logs: "Журналы", heartbeat: "Связь с коллектором", edge: "События на периметре", down: "Нет трафика" },
    state: { up: "Отвечает", down: "Не отвечает", stale: "Нет свежей проверки", unknown: "Не проверялось" },
    kpi: { devices: "Устройства", up: "Отвечают", down: "Недоступны", silent: "Молчат", channels: "Живые каналы", logs: "Журналы", edge: "События периметра" },
    collector: "Коллектор", source: "Источник журналов", lastSeen: "последний раз", never: "никогда", latency: "задержка",
    empty: "Пока нет устройств и каналов. Добавьте устройства и агент-коллектор, затем направьте syslog в Nazar.",
  },
  red: {
    title: "Радар Red Team", subtitle: "Разрешённая поверхность атаки: что в рамках, когда проверялось и что найдено",
    rule: "Радар только показывает. Проверки запускаются только из Центра пентеста в рамках утверждённого разрешения.",
    operator: "Red Team", rings: ["≤ 7 дней", "≤ 30 дней", "≤ 90 дней", "давно / никогда"], outside: "Вне рамок",
    kinds: { firewall: "Межсетевые экраны", router: "Маршрутизаторы", switch: "Коммутаторы", server: "Серверы", vm: "ВМ", other: "Другое", hostname: "Имена хостов" },
    activeTest: "Идёт проверка", legendDevice: "Значок устройства: цвет рамки — худшая находка", neverTested: "не проверялось", daysAgo: "{d} дн. назад", today: "сегодня",
    kpi: { inScope: "В рамках", outside: "Вне рамок", tested: "Проверено ≤ 90 дн.", never: "Не проверялось", active: "Активные проверки", findings: "Открытые находки" },
    priority: "Следующие цели", priorityHint: "В рамках, но не проверялись или давно, либо есть серьёзные находки",
    none: "Все активы в рамках недавно проверены и без серьёзных находок.",
    noScope: "Нет действующего утверждённого разрешения, поэтому в рамках ничего нет. Утвердите его в разделе «Рамки».",
    severity: { critical: "Критические", high: "Высокие", medium: "Средние", low: "Низкие", info: "Инфо" },
  },
  coverage: {
    title: "Охват инфраструктуры", subtitle: "Каждое ли устройство наблюдается, анализируется и проверяется? Пересчитывается каждые 30 секунд.",
    score: "Охват", full: "Полностью охвачены", of: "{n} из {total}",
    layers: { monitoring: "Мониторинг", logs: "Анализ журналов", testing: "Разрешённые проверки" },
    layerHint: { monitoring: "Состояние системы: свежая проверка за 15 мин", logs: "Blue Team: журналы дошли до SIEM за 24 ч", testing: "Red Team: в рамках и проверено за 90 дней" },
    ai: "AI", aiProtect: "Защита AI", aiDefend: "Защита с помощью AI",
    firewall: { monitor: "AI Firewall наблюдает", alert: "AI Firewall предупреждает", block: "AI Firewall блокирует", redact: "AI Firewall скрывает данные", require_approval: "AI Firewall запрашивает одобрение", none: "AI Firewall не настроен" },
    aiAssets: "AI-сервисов: {n}, не одобрено: {u}", aiThreats: "Открытых AI-угроз: {n}", assistantOn: "Помощник Nazar AI настроен", assistantOff: "Помощник Nazar AI не настроен", proposals: "Ожидают предложений: {n}",
    gaps: "Пробелы", noGaps: "Каждое устройство охвачено всеми тремя слоями.", empty: "Пока нет устройств.",
    fix: { monitoring: "Добавить в коллектор", logs: "Направить syslog", testing: "Запланировать проверку", scope: "Добавить в рамки" },
  },
};

export const liveCopy: Record<Locale, Copy> = { en, uz, ru };
export type LiveCopy = Copy;
