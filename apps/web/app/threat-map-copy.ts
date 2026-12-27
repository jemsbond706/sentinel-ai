import type { Locale } from "./messages";

const en = {
  title: "Attack map",
  intro: "Where the attacks in your firewall logs come from. Each line is a real event; places come from an offline GeoIP database, so no address leaves your network.",
  map: "Map", globe: "Globe", live: "Live", paused: "Paused", pause: "Pause", resume: "Resume",
  demo: "Demo", demoNote: "Demo: invented attacks to show how the map moves. Nothing here is counted or stored.",
  showDemo: "Show a demo", hideDemo: "Back to real data",
  severity: { critical: "Critical", high: "High", medium: "Medium", low: "Low" },
  total: "Attacks", unlocated: "Not placed", topSources: "Top source countries", feed: "Latest attacks",
  period: "Last {h} h", empty: "No attacks with a public source address in this period.", port: "port",
  noDb: "No GeoIP database is installed, so attacks are counted by the country the firewall wrote and are not drawn. An administrator can add the free DB-IP Lite file (see docs/THREAT_MAP.md).",
  attribution: "IP geolocation by DB-IP (db-ip.com), CC BY 4.0, when that database is used.",
  open: "Open the full map", targets: "Most attacked devices", blocked: "{n} blocked",
  unknown: "Unknown", error: "The attack data could not be loaded.", hours: "Period",
  projection: "View", style: "Style",
  views: { natural: "Flat", globe: "Globe", mercator: "Mercator", equirect: "Equirect" },
  themes: { midnight: "Midnight", slate: "Slate", mono: "Mono", ocean: "Ocean", neon: "Neon" },
};
type Copy = typeof en;

const uz: Copy = {
  title: "Hujumlar xaritasi",
  intro: "Firewall loglaringizdagi hujumlar qayerdan kelayotgani. Har bir chiziq — real hodisa; joylashuv oflayn GeoIP bazasidan olinadi, hech bir manzil tarmog‘ingizdan tashqariga chiqmaydi.",
  map: "Xarita", globe: "Globus", live: "Jonli", paused: "To‘xtatilgan", pause: "To‘xtatish", resume: "Davom ettirish",
  demo: "Namoyish", demoNote: "Namoyish: xarita qanday harakatlanishini ko‘rsatish uchun to‘qilgan hujumlar. Bular hisoblanmaydi va saqlanmaydi.",
  showDemo: "Namoyishni ko‘rsatish", hideDemo: "Real ma’lumotlarga qaytish",
  severity: { critical: "Kritik", high: "Yuqori", medium: "O‘rta", low: "Past" },
  total: "Hujumlar", unlocated: "Joyi aniqlanmagan", topSources: "Eng ko‘p hujum qilgan davlatlar", feed: "So‘nggi hujumlar",
  period: "So‘nggi {h} soat", empty: "Bu davrda ochiq (public) manzildan hujum yo‘q.", port: "port",
  noDb: "GeoIP bazasi o‘rnatilmagan: hujumlar firewall yozgan davlat bo‘yicha sanaladi, xaritada chizilmaydi. Administrator bepul DB-IP Lite faylini qo‘shishi mumkin (docs/THREAT_MAP.md).",
  attribution: "IP geolokatsiya: DB-IP (db-ip.com), CC BY 4.0 — shu baza ishlatilganda.",
  open: "To‘liq xaritani ochish", targets: "Eng ko‘p hujumga uchragan qurilmalar", blocked: "{n} tasi bloklangan",
  unknown: "Noma’lum", error: "Hujumlar ma’lumotini yuklab bo‘lmadi.", hours: "Davr",
  projection: "Proyeksiya", style: "Uslub",
  views: { natural: "Tekis", globe: "Globus", mercator: "Merkator", equirect: "Teng (equirect)" },
  themes: { midnight: "Tun", slate: "Kulrang", mono: "Mono", ocean: "Okean", neon: "Neon" },
};

const ru: Copy = {
  title: "Карта атак",
  intro: "Откуда приходят атаки из журналов ваших межсетевых экранов. Каждая линия — реальное событие; место берётся из офлайн-базы GeoIP, адреса не покидают вашу сеть.",
  map: "Карта", globe: "Глобус", live: "В реальном времени", paused: "Пауза", pause: "Пауза", resume: "Продолжить",
  demo: "Демо", demoNote: "Демо: вымышленные атаки, чтобы показать движение карты. Они не учитываются и не сохраняются.",
  showDemo: "Показать демо", hideDemo: "Вернуться к реальным данным",
  severity: { critical: "Критические", high: "Высокие", medium: "Средние", low: "Низкие" },
  total: "Атаки", unlocated: "Без места", topSources: "Страны-источники", feed: "Последние атаки",
  period: "Последние {h} ч", empty: "За этот период нет атак с публичных адресов.", port: "порт",
  noDb: "База GeoIP не установлена: атаки считаются по стране, которую записал межсетевой экран, и не рисуются. Администратор может добавить бесплатный файл DB-IP Lite (docs/THREAT_MAP.md).",
  attribution: "Геолокация IP: DB-IP (db-ip.com), CC BY 4.0, если используется эта база.",
  open: "Открыть полную карту", targets: "Самые атакуемые устройства", blocked: "заблокировано: {n}",
  unknown: "Неизвестно", error: "Не удалось загрузить данные об атаках.", hours: "Период",
  projection: "Проекция", style: "Стиль",
  views: { natural: "Плоская", globe: "Глобус", mercator: "Меркатор", equirect: "Равноуг." },
  themes: { midnight: "Ночь", slate: "Серый", mono: "Моно", ocean: "Океан", neon: "Неон" },
};

export const threatMapCopy: Record<Locale, Copy> = { en, uz, ru };
export type ThreatMapCopy = Copy;
