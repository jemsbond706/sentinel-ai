import type { Locale } from "./messages";

export type SyslogSource = {
  id: string; name: string; network: string; asset_id: string | null; asset_name: string | null; enabled: boolean;
  transport: "any" | "tcp" | "tls"; refused: number; trimmed_at: string | null; received: number; dropped: number; last_seen: string | null; last_sender: string | null; created_at: string; created_by: string | null;
};
export type Receiver = {
  online: boolean; heartbeat_at: string | null; port?: number; retention_days?: number; rate_per_source?: number;
  burst_per_source?: number; max_per_org?: number;
};
export type SyslogMessage = {
  id: number; received_at: string; sender: string; transport: "udp" | "tcp" | "tls"; format: "rfc5424" | "rfc3164" | "raw";
  facility: number; severity: number; event_time: string | null; hostname: string | null; app: string | null;
  procid: string | null; msgid: string | null; message: string; source_id: string | null; source_name: string | null; asset_name: string | null;
};
export type MessagePage = {
  messages: SyslogMessage[]; last_24h: number[]; last_24h_capped: boolean; next_before: number | null;
  facilities: string[]; severities: string[]; role: "admin" | "viewer";
};

const codes = [
  "saved", "deleted", "enabled", "disabled", "invalid_network", "network_too_large", "network_not_allowed", "network_overlaps",
  "duplicate_name", "too_many_sources", "asset_not_found", "error",
] as const;
export type SyslogCode = (typeof codes)[number];
export const isSyslogCode = (value: unknown): value is SyslogCode =>
  typeof value === "string" && (codes as readonly string[]).includes(value);

/** Syslog severity 0–7 mapped onto the chip colours used across the security pages. */
export const tone = (severity: number) =>
  severity <= 2 ? "critical" : severity === 3 ? "high" : severity === 4 ? "medium" : severity <= 6 ? "low" : "muted";

type Copy = {
  title: string; intro: string; receiver: string; online: string; offline: string; offlineHint: string; neverSeen: string;
  heartbeat: string; port: string; retention: string; days: string; rate: string; perSecond: string; burst: string;
  howTo: string; howToText: string; kpi: { errors: string; warnings: string; info: string; debug: string; sources: string; capped: string };
  sources: string; sourcesIntro: string; noSources: string; name: string; network: string; networkHint: string; channel: string; channels: Record<"any" | "tcp" | "tls", string>; channelHint: string; refused: string; trimmed: string; asset: string; noAsset: string;
  received: string; dropped: string; lastSeen: string; lastSender: string; enabled: string; disabledLabel: string;
  enable: string; disable: string; remove: string; removeConfirm: string; removeHint: string; add: string; saving: string; viewer: string;
  messages: string; empty: string; emptyFiltered: string; severityCeiling: string; all: string; source: string; search: string;
  searchHint: string; filter: string; refresh: string; older: string; newest: string; time: string; host: string; message: string;
  details: string; facility: string; format: string; transport: string; sender: string; eventTime: string; procid: string; msgid: string;
  severity: string[]; plainText: string;
  results: Record<SyslogCode, string>;
};

export const syslogCopy: Record<Locale, Copy> = {
  ru: {
    title: "Syslog",
    intro: "Сообщения от маршрутизаторов, межсетевых экранов и серверов. Отправлять могут только сети, зарегистрированные ниже; всё остальное отбрасывается.",
    receiver: "Приёмник", online: "В сети", offline: "Не в сети",
    offlineHint: "Приёмник не отвечает больше минуты. Проверьте контейнер syslog.",
    neverSeen: "Никогда", heartbeat: "Последний сигнал", port: "Порт (UDP и TCP)", retention: "Срок хранения", days: "дней",
    rate: "Лимит на источник", perSecond: "сообщ./с", burst: "пик",
    howTo: "Как отправлять",
    howToText: "Направьте устройство на хост Nazar и этот порт, затем зарегистрируйте адрес или сеть устройства ниже. Пример с Linux: logger -n NAZAR_HOST -P 5514 -d \"test\".",
    kpi: { errors: "Ошибки и выше · 24 ч", warnings: "Предупреждения · 24 ч", info: "Notice и info · 24 ч", debug: "Отладка · 24 ч", sources: "Активные источники", capped: "100 000+ (счёт ограничен)" },
    sources: "Источники", sourcesIntro: "Отправитель принимается только из включённой сети-источника. Сети не могут пересекаться и не могут быть больше /16 (IPv4) или /48 (IPv6).",
    noSources: "Источников пока нет. Пока вы не зарегистрируете источник, ничего не принимается.",
    channel: "Канал", channels: { any: "UDP, TCP или TLS", tcp: "TCP или TLS", tls: "Только TLS" }, channelHint: "По UDP любой в сети может писать от чужого имени. TLS проверяет сертификат устройства.", refused: "Отклонено (слабый канал)", trimmed: "Достигнут лимит сообщений: старые удалены раньше срока. Увеличьте SYSLOG_MAX_MESSAGES_PER_ORG.",
    name: "Название", network: "Сеть или адрес", networkHint: "например, 192.0.2.10/32 для одного устройства, 192.0.2.0/24 для сегмента",
    asset: "Устройство", noAsset: "Без устройства",
    received: "Получено", dropped: "Отброшено (лимит)", lastSeen: "Последнее сообщение", lastSender: "Последний отправитель",
    enabled: "Включён", disabledLabel: "Выключен", enable: "Включить", disable: "Выключить", remove: "Удалить",
    removeConfirm: "Удалить источник", removeHint: "Уже полученные сообщения хранятся, пока их не удалит срок хранения.",
    add: "Добавить источник", saving: "Сохранение…", viewer: "Наблюдатели читают сообщения; источниками управляют только администраторы.",
    messages: "Сообщения", empty: "Сообщений пока нет.", emptyFiltered: "Нет сообщений под эти фильтры.",
    severityCeiling: "Важность", all: "Все", source: "Источник", search: "Поиск", searchHint: "Текст сообщения, хост или приложение",
    filter: "Фильтр", refresh: "Обновить", older: "Старее →", newest: "← Новейшие", time: "Получено", host: "Хост / приложение", message: "Сообщение",
    details: "Подробности", facility: "Facility", format: "Формат", transport: "Транспорт", sender: "Отправитель", eventTime: "Время устройства",
    procid: "Процесс", msgid: "ID сообщения",
    severity: ["Авария", "Тревога", "Критично", "Ошибка", "Предупреждение", "Уведомление", "Инфо", "Отладка"],
    plainText: "Показывается как обычный текст; сообщения устройств никогда не интерпретируются.",
    results: {
      saved: "Источник добавлен.", deleted: "Источник удалён.", enabled: "Источник включён.", disabled: "Источник выключен.",
      invalid_network: "Введите корректную сеть, например 192.0.2.0/24, с нулевыми битами хоста.",
      network_too_large: "Сеть слишком большая: не больше /16 для IPv4 или /48 для IPv6.",
      network_not_allowed: "Этот диапазон не может быть источником syslog (неуказанный, multicast или broadcast).",
      network_overlaps: "Сеть пересекается с уже зарегистрированным источником (возможно, в другой организации).",
      duplicate_name: "Источник с таким названием уже есть.", too_many_sources: "Достигнут лимит в 100 источников.",
      asset_not_found: "Устройство не найдено.", error: "Запрос не выполнен. Повторите попытку.",
    },
  },
  en: {
    title: "Syslog",
    intro: "Messages from routers, firewalls and servers. Only networks registered below can send; everything else is dropped.",
    receiver: "Receiver", online: "Online", offline: "Offline",
    offlineHint: "The receiver has not reported for over a minute. Check the syslog container.",
    neverSeen: "Never", heartbeat: "Last heartbeat", port: "Port (UDP and TCP)", retention: "Retention", days: "days",
    rate: "Rate limit per source", perSecond: "msg/s", burst: "burst",
    howTo: "How to send",
    howToText: "Point the device at the Nazar host on this port, then register the device's address or network below. Example from a Linux host: logger -n NAZAR_HOST -P 5514 -d \"test\".",
    kpi: { errors: "Errors and worse · 24 h", warnings: "Warnings · 24 h", info: "Notice and info · 24 h", debug: "Debug · 24 h", sources: "Active sources", capped: "100 000+ (count capped)" },
    sources: "Sources", sourcesIntro: "A sender is accepted only from an enabled source network. Networks cannot overlap, and none may be larger than /16 (IPv4) or /48 (IPv6).",
    noSources: "No sources yet. Nothing is accepted until you register one.",
    channel: "Channel", channels: { any: "UDP, TCP or TLS", tcp: "TCP or TLS", tls: "TLS only" }, channelHint: "Over UDP anyone in the network can write in another device’s name. TLS checks the device’s certificate.", refused: "Refused (weaker channel)", trimmed: "The message limit was reached: older messages were removed early. Raise SYSLOG_MAX_MESSAGES_PER_ORG.",
    name: "Name", network: "Network or address", networkHint: "e.g. 192.0.2.10/32 for one device, 192.0.2.0/24 for a segment",
    asset: "Asset", noAsset: "No asset",
    received: "Received", dropped: "Dropped (rate limit)", lastSeen: "Last message", lastSender: "Last sender",
    enabled: "Enabled", disabledLabel: "Disabled", enable: "Enable", disable: "Disable", remove: "Remove",
    removeConfirm: "Remove source", removeHint: "Messages already received stay until retention removes them.",
    add: "Register source", saving: "Saving…", viewer: "Viewers can read messages; only administrators manage sources.",
    messages: "Messages", empty: "No messages yet.", emptyFiltered: "No messages match these filters.",
    severityCeiling: "Severity", all: "All", source: "Source", search: "Search", searchHint: "Text in the message, host or application",
    filter: "Filter", refresh: "Refresh", older: "Older →", newest: "← Newest", time: "Received", host: "Host / app", message: "Message",
    details: "Details", facility: "Facility", format: "Format", transport: "Transport", sender: "Sender", eventTime: "Device time",
    procid: "Process", msgid: "Message ID",
    severity: ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug"],
    plainText: "Shown as plain text; device messages are never interpreted.",
    results: {
      saved: "Source registered.", deleted: "Source removed.", enabled: "Source enabled.", disabled: "Source disabled.",
      invalid_network: "Enter a valid network, e.g. 192.0.2.0/24, with the host bits set to zero.",
      network_too_large: "The network is too large: at most /16 for IPv4 or /48 for IPv6.",
      network_not_allowed: "That range cannot be a syslog source (unspecified, multicast or broadcast).",
      network_overlaps: "This network overlaps a source that is already registered (possibly in another organization).",
      duplicate_name: "A source with this name already exists.", too_many_sources: "The limit of 100 sources is reached.",
      asset_not_found: "The asset was not found.", error: "The request failed. Try again.",
    },
  },
  uz: {
    title: "Syslog",
    intro: "Router, firewall va serverlardan kelgan xabarlar. Faqat quyida ro‘yxatga olingan tarmoqlar yubora oladi, qolgani tashlab yuboriladi.",
    receiver: "Qabul qiluvchi", online: "Ishlayapti", offline: "Ishlamayapti",
    offlineHint: "Qabul qiluvchi bir daqiqadan beri xabar bermadi. Syslog konteynerini tekshiring.",
    neverSeen: "Hech qachon", heartbeat: "Oxirgi signal", port: "Port (UDP va TCP)", retention: "Saqlash muddati", days: "kun",
    rate: "Har bir manba uchun tezlik chegarasi", perSecond: "xabar/s", burst: "cho‘qqi",
    howTo: "Qanday yuboriladi",
    howToText: "Qurilmani Nazar serverining shu portiga yo‘naltiring, so‘ng qurilma manzili yoki tarmog‘ini quyida ro‘yxatga oling. Linux’dan misol: logger -n NAZAR_HOST -P 5514 -d \"test\".",
    kpi: { errors: "Xato va jiddiyroq · 24 soat", warnings: "Ogohlantirish · 24 soat", info: "Notice va info · 24 soat", debug: "Debug · 24 soat", sources: "Faol manbalar", capped: "100 000+ (hisob cheklangan)" },
    sources: "Manbalar", sourcesIntro: "Xabar faqat yoqilgan manba tarmog‘idan qabul qilinadi. Tarmoqlar bir-birini qoplamaydi va hech biri /16 (IPv4) yoki /48 (IPv6) dan katta bo‘lolmaydi.",
    noSources: "Hali manba yo‘q. Manba qo‘shilmaguncha hech narsa qabul qilinmaydi.",
    channel: "Kanal", channels: { any: "UDP, TCP yoki TLS", tcp: "TCP yoki TLS", tls: "Faqat TLS" }, channelHint: "UDP orqali tarmoqdagi istalgan kishi boshqa qurilma nomidan yozishi mumkin. TLS qurilma sertifikatini tekshiradi.", refused: "Rad etildi (zaif kanal)", trimmed: "Xabarlar chegarasiga yetildi: eskilari muddatidan oldin o‘chirildi. SYSLOG_MAX_MESSAGES_PER_ORG ni oshiring.",
    name: "Nomi", network: "Tarmoq yoki manzil", networkHint: "masalan, bitta qurilma uchun 192.0.2.10/32, segment uchun 192.0.2.0/24",
    asset: "Aktiv", noAsset: "Aktivsiz",
    received: "Qabul qilindi", dropped: "Tashlandi (tezlik chegarasi)", lastSeen: "Oxirgi xabar", lastSender: "Oxirgi yuboruvchi",
    enabled: "Yoqilgan", disabledLabel: "O‘chirilgan", enable: "Yoqish", disable: "O‘chirish", remove: "Olib tashlash",
    removeConfirm: "Manbani olib tashlash", removeHint: "Qabul qilingan xabarlar saqlash muddati tugaguncha qoladi.",
    add: "Manba qo‘shish", saving: "Saqlanmoqda…", viewer: "Kuzatuvchilar xabarlarni o‘qiy oladi; manbalarni faqat administrator boshqaradi.",
    messages: "Xabarlar", empty: "Hali xabar yo‘q.", emptyFiltered: "Bu filtrlarga mos xabar yo‘q.",
    severityCeiling: "Daraja", all: "Barchasi", source: "Manba", search: "Qidiruv", searchHint: "Xabar, host yoki ilova nomidagi matn",
    filter: "Filtrlash", refresh: "Yangilash", older: "Eskiroq →", newest: "← Eng yangi", time: "Qabul qilindi", host: "Host / ilova", message: "Xabar",
    details: "Tafsilotlar", facility: "Facility", format: "Format", transport: "Transport", sender: "Yuboruvchi", eventTime: "Qurilma vaqti",
    procid: "Jarayon", msgid: "Xabar ID",
    severity: ["Favqulodda", "Alert", "Kritik", "Xato", "Ogohlantirish", "Notice", "Info", "Debug"],
    plainText: "Oddiy matn sifatida ko‘rsatiladi; qurilma xabarlari hech qachon bajarilmaydi.",
    results: {
      saved: "Manba qo‘shildi.", deleted: "Manba olib tashlandi.", enabled: "Manba yoqildi.", disabled: "Manba o‘chirildi.",
      invalid_network: "To‘g‘ri tarmoq kiriting, masalan 192.0.2.0/24 (host bitlari nol bo‘lsin).",
      network_too_large: "Tarmoq juda katta: IPv4 uchun ko‘pi bilan /16, IPv6 uchun /48.",
      network_not_allowed: "Bu diapazon syslog manbasi bo‘lolmaydi (unspecified, multicast yoki broadcast).",
      network_overlaps: "Bu tarmoq allaqachon ro‘yxatdagi manba bilan kesishadi (boshqa tashkilotniki bo‘lishi mumkin).",
      duplicate_name: "Bu nomli manba allaqachon bor.", too_many_sources: "100 ta manba chegarasiga yetildi.",
      asset_not_found: "Aktiv topilmadi.", error: "So‘rov bajarilmadi. Qayta urinib ko‘ring.",
    },
  },
};
