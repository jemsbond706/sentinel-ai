import type { Locale } from "../messages";

const uz = {
  title: "Discover", search: "Qidirish", searchHint: "severity:critical AND source.ip:203.0.113.0/24  yoki oddiy so‘z", run: "Qidirish", syntax: "NQL yordami",
  fields: "Maydonlar", findField: "Maydon qidirish", selected: "Tanlangan", available: "Mavjud", top: "Eng ko‘p uchragan qiymatlar", unique: "Noyob", missing: "Bo‘sh", mean: "O‘rtacha", addColumn: "Ustun qo‘shish", removeColumn: "Ustunni olib tashlash",
  results: "{n} natija", took: "{n} ms", save: "Saqlash", saved: "Saqlangan qidiruvlar", saveName: "Qidiruv nomi", share: "Tashkilotga ulashish", none: "Hali saqlangan qidiruv yo‘q", export: "CSV eksport", copyLink: "Havolani nusxalash", copied: "Nusxalandi", toPanel: "Dashboardga panel qilish", panelMade: "Yangi dashboard yaratildi",
  record: "Yozuv", all: "Barcha maydonlar", json: "JSON", related: "Bog‘liq yozuvlar", filterFor: "Shu qiymat bo‘yicha filtr", filterOut: "Shu qiymatni istisno qilish", copyValue: "Qiymatni nusxalash", previous: "Oldingi", next: "Keyingi", page: "{a}–{b} / {n}", close: "Yopish", live: "Jonli", pauseLive: "To‘xtatish", openAsset: "Qurilmani ochish", cut: "Faylga birinchi 10 000 qator kirdi",
  help: ["maydon:qiymat — teng (severity:high)", "maydon:(a OR b) — ro‘yxatdan biri", "maydon:abc* — shu bilan boshlanadi, maydon:* — to‘ldirilgan", "source.ip:10.0.0.0/8 — tarmoq bo‘yicha", "network.latency > 50 — sonlarni solishtirish", "AND, OR, NOT va qavslar; oddiy so‘z barcha matndan qidiradi"],
};
const ru: typeof uz = {
  title: "Discover", search: "Поиск", searchHint: "severity:critical AND source.ip:203.0.113.0/24  или обычное слово", run: "Найти", syntax: "Справка NQL",
  fields: "Поля", findField: "Найти поле", selected: "Выбранные", available: "Доступные", top: "Частые значения", unique: "Уникальных", missing: "Пустых", mean: "Среднее", addColumn: "Добавить столбец", removeColumn: "Убрать столбец",
  results: "Результатов: {n}", took: "{n} мс", save: "Сохранить", saved: "Сохранённые поиски", saveName: "Название поиска", share: "Показать организации", none: "Сохранённых поисков пока нет", export: "Экспорт CSV", copyLink: "Копировать ссылку", copied: "Скопировано", toPanel: "Сделать панелью", panelMade: "Создан новый дашборд",
  record: "Запись", all: "Все поля", json: "JSON", related: "Связанные записи", filterFor: "Фильтр по значению", filterOut: "Исключить значение", copyValue: "Копировать значение", previous: "Назад", next: "Далее", page: "{a}–{b} из {n}", close: "Закрыть", live: "Живой режим", pauseLive: "Остановить", openAsset: "Открыть устройство", cut: "В файл вошли первые 10 000 строк",
  help: ["поле:значение — равно (severity:high)", "поле:(a OR b) — одно из списка", "поле:abc* — начинается с, поле:* — заполнено", "source.ip:10.0.0.0/8 — по сети", "network.latency > 50 — сравнение чисел", "AND, OR, NOT и скобки; обычное слово ищется во всём тексте"],
};
const en: typeof uz = {
  title: "Discover", search: "Search", searchHint: "severity:critical AND source.ip:203.0.113.0/24  or a plain word", run: "Search", syntax: "NQL help",
  fields: "Fields", findField: "Find a field", selected: "Selected", available: "Available", top: "Most frequent values", unique: "Unique", missing: "Empty", mean: "Average", addColumn: "Add column", removeColumn: "Remove column",
  results: "{n} results", took: "{n} ms", save: "Save", saved: "Saved searches", saveName: "Search name", share: "Share with the organization", none: "No saved searches yet", export: "Export CSV", copyLink: "Copy link", copied: "Copied", toPanel: "Turn into a panel", panelMade: "A new dashboard was created",
  record: "Record", all: "All fields", json: "JSON", related: "Related records", filterFor: "Filter for this value", filterOut: "Exclude this value", copyValue: "Copy value", previous: "Previous", next: "Next", page: "{a}–{b} of {n}", close: "Close", live: "Live", pauseLive: "Stop", openAsset: "Open device", cut: "The file holds the first 10,000 rows",
  help: ["field:value — equals (severity:high)", "field:(a OR b) — one of a list", "field:abc* — starts with, field:* — is filled in", "source.ip:10.0.0.0/8 — by network", "network.latency > 50 — compare numbers", "AND, OR, NOT and brackets; a plain word searches all text"],
};
export const discoverCopy: Record<Locale, typeof uz> = { uz, ru, en };
