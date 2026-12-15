import type { Locale } from "./messages";

export const INTEL_RESULTS = ["queued", "no_providers", "too_many", "not_public", "error"] as const;
export type IntelResult = (typeof INTEL_RESULTS)[number];
export const isIntelResult = (v: unknown): v is IntelResult => INTEL_RESULTS.includes(v as IntelResult);
export type Verdict = "malicious" | "suspicious" | "benign" | "unknown";
export type PrivacyKind = "tor" | "vpn" | "proxy" | "hosting" | "mobile" | "business" | "residential" | "unknown";
export const privacyTone: Record<PrivacyKind, string> = {
  tor: "critical", vpn: "high", proxy: "high", hosting: "medium", mobile: "info", business: "info", residential: "low", unknown: "info",
};
export const verdictTone: Record<Verdict, string> = { malicious: "critical", suspicious: "medium", benign: "low", unknown: "info" };

const en = {
  title: "Integrations and threat intelligence",
  intro: "Public blocklists, the CISA catalogue of exploited vulnerabilities and EPSS are downloaded whole: nothing about you leaves Nazar. Reputation services are asked only about public attacker addresses, and only when their key is set.",
  worker: { on: "Intel worker running", off: "Intel worker is not running (start compose with --profile intel)" },
  feeds: "Downloaded sources", providers: "Reputation services (API)",
  cols: { source: "Source", status: "Status", entries: "Entries", updated: "Updated", service: "Service", key: "Environment variable", budget: "Daily budget" },
  ok: "working", failed: "failed", never: "not downloaded yet", on: "connected", off: "no key",
  strong: "strong signal",
  howTo: "To connect a service, register for its free plan, put the key into .env on the Nazar server (never in Git or chat) and restart: docker compose --profile intel --profile telegram up -d.",
  signup: "Get a key",
  cached: "Addresses checked in the last 24 h",
  check: "Check an address", ip: "Public IP address", show: "Show", ask: "Ask the services now",
  askHint: "Results arrive within a minute; refresh the page.",
  lists: "Listed by", none: "Not on any downloaded list.", noAnswers: "No service answers yet for this address.",
  verdicts: { malicious: "Malicious", suspicious: "Suspicious", benign: "Known benign service", unknown: "No known threat" } satisfies Record<Verdict, string>,
  results: { queued: "Lookup queued.", no_providers: "No reputation service has a key yet.", too_many: "Too many lookups this hour.", not_public: "Only public addresses can be checked.", error: "The lookup could not be queued." } satisfies Record<IntelResult, string>,
  reports: "reports", engines: "engines say malicious", pulses: "threat reports",
  kev: "Actively exploited (CISA KEV)", ransomware: "used by ransomware", epss: "Exploit chance (EPSS, 30 days)",
  error: "Threat intelligence data is unavailable.",
  onKeyless: "connected (no key, about 90 a day)",
  reputation: "Reputation",
  privacy: {
    title: "VPN / proxy and network",
    kinds: { tor: "Tor network", vpn: "VPN", proxy: "Proxy", hosting: "Hosting / data-centre IP (may be a VPN)", mobile: "Mobile carrier IP", business: "Organization network", residential: "Ordinary home IP (not VPN/proxy)", unknown: "Type not determined" } satisfies Record<PrivacyKind, string>,
    protocols: "Protocols", anonymity: "anonymity", isp: "ISP", org: "Organization", net: "Network", host: "Host",
    location: "Location", risk: "Risk score", abuse: "recently abused", by: "Detected by", links: "Open in",
  },
};
type Copy = typeof en;

const uz: Copy = {
  title: "Integratsiyalar va tahdid razvedkasi",
  intro: "Ochiq qora ro‘yxatlar, CISA’ning hujumda ishlatilayotgan zaifliklar katalogi va EPSS to‘liq yuklab olinadi: siz haqingizda hech narsa tashqariga chiqmaydi. Reputatsiya xizmatlariga faqat hujumchining ochiq IP manzili yuboriladi va faqat kaliti qo‘yilgan bo‘lsa.",
  worker: { on: "Razvedka xizmati ishlayapti", off: "Razvedka xizmati ishlamayapti (compose’ni --profile intel bilan ishga tushiring)" },
  feeds: "Yuklab olinadigan manbalar", providers: "Reputatsiya xizmatlari (API)",
  cols: { source: "Manba", status: "Holat", entries: "Yozuvlar", updated: "Yangilangan", service: "Xizmat", key: "Muhit o‘zgaruvchisi", budget: "Kunlik limit" },
  ok: "ishlayapti", failed: "xato", never: "hali yuklanmagan", on: "ulangan", off: "kalit yo‘q",
  strong: "kuchli belgi",
  howTo: "Xizmatni ulash uchun uning bepul tarifida ro‘yxatdan o‘ting, kalitni Nazar serveridagi .env fayliga yozing (Git yoki chatga emas) va qayta ishga tushiring: docker compose --profile intel --profile telegram up -d.",
  signup: "Kalit olish",
  cached: "Oxirgi 24 soatda tekshirilgan manzillar",
  check: "Manzilni tekshirish", ip: "Ochiq IP manzil", show: "Ko‘rsatish", ask: "Xizmatlardan hozir so‘rash",
  askHint: "Natija bir daqiqa ichida keladi; sahifani yangilang.",
  lists: "Ro‘yxatlarda", none: "Yuklangan ro‘yxatlarning hech birida yo‘q.", noAnswers: "Bu manzil bo‘yicha xizmatlardan hali javob yo‘q.",
  verdicts: { malicious: "Xavfli", suspicious: "Shubhali", benign: "Ishonchli xizmat", unknown: "Ma’lum xavf yo‘q" },
  results: { queued: "So‘rov navbatga qo‘yildi.", no_providers: "Hali hech bir reputatsiya xizmatining kaliti yo‘q.", too_many: "Bu soatda so‘rovlar juda ko‘p.", not_public: "Faqat ochiq manzillarni tekshirish mumkin.", error: "So‘rovni yuborib bo‘lmadi." },
  reports: "ta shikoyat", engines: "antivirus xavfli degan", pulses: "ta tahdid hisoboti",
  kev: "Hujumlarda ishlatilmoqda (CISA KEV)", ransomware: "ransomware ishlatadi", epss: "Ekspluatatsiya ehtimoli (EPSS, 30 kun)",
  error: "Tahdid razvedkasi ma’lumoti mavjud emas.",
  onKeyless: "ulangan (kalitsiz, kuniga ~90 ta)",
  reputation: "Reputatsiya",
  privacy: {
    title: "VPN / Proxy va tarmoq",
    kinds: { tor: "Tor tarmog‘i", vpn: "VPN", proxy: "Proxy", hosting: "Hosting / data-markaz IP (VPN bo‘lishi mumkin)", mobile: "Mobil operator IP", business: "Tashkilot tarmog‘i", residential: "Oddiy uy IP (VPN/Proxy emas)", unknown: "Turi aniqlanmadi" },
    protocols: "Protokollar", anonymity: "anonimlik", isp: "Internet provayder", org: "Tashkilot", net: "Tarmoq", host: "Host",
    location: "Joylashuv", risk: "Xavf bali", abuse: "yaqinda suiiste’mol qilingan", by: "Aniqlagan", links: "Ochish",
  },
};

const ru: Copy = {
  title: "Интеграции и разведка угроз",
  intro: "Открытые чёрные списки, каталог CISA эксплуатируемых уязвимостей и EPSS скачиваются целиком: никакие данные о вас не покидают Nazar. Сервисам репутации отправляется только публичный адрес атакующего и только если задан ключ.",
  worker: { on: "Сервис разведки работает", off: "Сервис разведки не запущен (запустите compose с --profile intel)" },
  feeds: "Скачиваемые источники", providers: "Сервисы репутации (API)",
  cols: { source: "Источник", status: "Статус", entries: "Записей", updated: "Обновлено", service: "Сервис", key: "Переменная окружения", budget: "Дневной лимит" },
  ok: "работает", failed: "ошибка", never: "ещё не скачан", on: "подключён", off: "нет ключа",
  strong: "сильный признак",
  howTo: "Чтобы подключить сервис, зарегистрируйтесь на бесплатном тарифе, запишите ключ в .env на сервере Nazar (не в Git и не в чат) и перезапустите: docker compose --profile intel --profile telegram up -d.",
  signup: "Получить ключ",
  cached: "Адресов проверено за 24 ч",
  check: "Проверить адрес", ip: "Публичный IP-адрес", show: "Показать", ask: "Спросить сервисы сейчас",
  askHint: "Результат придёт в течение минуты; обновите страницу.",
  lists: "В списках", none: "Нет ни в одном скачанном списке.", noAnswers: "Ответов сервисов по этому адресу пока нет.",
  verdicts: { malicious: "Вредоносный", suspicious: "Подозрительный", benign: "Известный сервис", unknown: "Известных угроз нет" },
  results: { queued: "Запрос поставлен в очередь.", no_providers: "Ни у одного сервиса репутации нет ключа.", too_many: "Слишком много запросов за час.", not_public: "Проверять можно только публичные адреса.", error: "Не удалось поставить запрос." },
  reports: "жалоб", engines: "антивирусов считают опасным", pulses: "отчётов об угрозах",
  kev: "Эксплуатируется в атаках (CISA KEV)", ransomware: "используется вымогателями", epss: "Вероятность эксплуатации (EPSS, 30 дней)",
  error: "Данные разведки угроз недоступны.",
  onKeyless: "подключён (без ключа, ~90 в день)",
  reputation: "Репутация",
  privacy: {
    title: "VPN / прокси и сеть",
    kinds: { tor: "Сеть Tor", vpn: "VPN", proxy: "Прокси", hosting: "Хостинг / дата-центр (возможно VPN)", mobile: "Мобильный оператор", business: "Сеть организации", residential: "Обычный домашний IP (не VPN/прокси)", unknown: "Тип не определён" },
    protocols: "Протоколы", anonymity: "анонимность", isp: "Интернет-провайдер", org: "Организация", net: "Сеть", host: "Хост",
    location: "Местоположение", risk: "Оценка риска", abuse: "недавно замечен в злоупотреблениях", by: "Обнаружили", links: "Открыть в",
  },
};

export const intelCopy: Record<Locale, Copy> = { en, uz, ru };
export const SIGNUP: Record<string, string> = {
  abuseipdb: "https://www.abuseipdb.com/register",
  greynoise: "https://viz.greynoise.io/signup",
  otx: "https://otx.alienvault.com/",
  virustotal: "https://www.virustotal.com/gui/join-us",
  threatfox: "https://auth.abuse.ch/",
  proxycheck: "https://proxycheck.io/dashboard/",
  iphub: "https://iphub.info/pricing",
  ipqs: "https://www.ipqualityscore.com/create-account",
  vpnapi: "https://vpnapi.io/signup",
};
