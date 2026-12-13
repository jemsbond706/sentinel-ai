import type { Locale } from "./messages";

export const KB_RESULTS = ["imported", "duplicate", "not_downloaded", "error"] as const;
export type KbResult = (typeof KB_RESULTS)[number];
export const isKbResult = (v: unknown): v is KbResult => KB_RESULTS.includes(v as KbResult);

const en = {
  title: "Security knowledge",
  intro: "MITRE ATT&CK, D3FEND, CAPEC, CWE, SigmaHQ detection rules, NVD, CISA KEV and EPSS in one place. The intel worker downloads them and Nazar links them to each other: a CVE leads to its weaknesses, the attack patterns that exploit them and the ATT&CK techniques; a technique leads to its defences and detection rules.",
  search: "Search", searchLabel: "Technique, group, CWE, CAPEC, rule or countermeasure", noResults: "Nothing found in the downloaded knowledge bases.",
  kinds: {
    techniques: "ATT&CK techniques", groups: "Threat groups", mitigations: "ATT&CK mitigations", cwe: "Weaknesses (CWE)",
    capec: "Attack patterns (CAPEC)", sigma: "Detection rules (Sigma)", countermeasures: "D3FEND countermeasures",
  },
  openCve: "Open a CVE", cveLabel: "CVE ID", open: "Open",
  sources: "Knowledge sources", cols: { source: "Source", status: "Status", entries: "Entries", version: "Version", updated: "Updated", every: "Refresh" },
  ok: "working", failed: "failed", never: "not downloaded yet", hours: "every {hours} h",
  nvdOn: "on: CVE details are fetched for vulnerability registers", nvdOff: "off: set NVD_ENABLED=true or NVD_API_KEY for the intel worker",
  workerOff: "The intel worker is not running, so nothing is downloaded. Start it with: docker compose --profile intel up -d",
  standards: "Standards library",
  standardsIntro: "Freely licensed standards that the worker downloads. Importing one copies it into your Knowledge Center through the normal upload checks, so the AI can cite it in answers.",
  license: "License", import: "Import to Knowledge Center", imported: "In your Knowledge Center", notDownloaded: "not downloaded yet", adminOnly: "Only administrators can import.",
  results: {
    imported: "Imported. Indexing for AI search runs in the background.", duplicate: "This standard is already in your Knowledge Center.",
    not_downloaded: "The worker has not downloaded this standard yet.", error: "Import failed. Nothing changed.",
  },
  error: "Could not load the knowledge bases.",
  technique: {
    back: "ATT&CK matrix", tactics: "Tactics", platforms: "Platforms", parent: "Parent technique", subtechniques: "Sub-techniques",
    defend: "Defend: Blue Team", attack: "Understand and test: Red Team",
    mitigations: "ATT&CK mitigations", d3fend: "D3FEND countermeasures", sigma: "Detection rules (SigmaHQ)", shown: "{shown} of {total} shown",
    capec: "Attack patterns (CAPEC)", groups: "Threat groups that use it", incidents: "Your incidents tagged with it",
    none: "Nothing in the downloaded data.", revoked: "MITRE revoked {id}. It was replaced by", openAttack: "Open on attack.mitre.org",
    notFound: "Unknown technique.", offline: "Only the offline subset is available: details appear after the intel worker downloads ATT&CK.",
  },
  cve: {
    nvd: "NVD", cvss: "CVSS", vector: "Vector", products: "Affected products", published: "Published", modified: "Modified", status: "NVD status",
    kev: "CISA KEV: exploited in real attacks", ransomware: "used by ransomware", kevNo: "Not in the CISA KEV catalogue.", added: "Added",
    epss: "EPSS: chance of exploitation in the next 30 days", percentile: "percentile",
    weaknesses: "Weaknesses (CWE)", patterns: "Attack patterns that exploit them", techniques: "Related ATT&CK techniques",
    register: "In your vulnerability register", notRegistered: "Not in your vulnerability register.",
    nvdNotYet: "NVD details are not stored yet. The worker asks NVD about CVEs that appear in vulnerability registers.",
    nvdDisabled: "NVD lookups are off. To turn them on, set NVD_ENABLED=true (or NVD_API_KEY) for the intel worker. Only the CVE ID is sent to NVD.",
    unknownCwe: "not in the downloaded CWE list", invalid: "Not a valid CVE ID.",
  },
  cwe: { abstraction: "Abstraction", patterns: "Attack patterns (CAPEC)", techniques: "ATT&CK techniques", notFound: "Unknown CWE." },
  sigma: {
    level: "Level", status: "Status", logsource: "Log source", author: "Author", modified: "Modified", falsePositives: "Known false positives",
    techniques: "ATT&CK techniques", rule: "Rule", ruleLicense: "SigmaHQ rule, Detection Rule License (DRL) 1.1. Keep the author when you reuse it.",
    openSource: "Open in SigmaHQ", notFound: "Unknown rule.",
  },
};

const uz: typeof en = {
  title: "Xavfsizlik bilimlar bazasi",
  intro: "MITRE ATT&CK, D3FEND, CAPEC, CWE, SigmaHQ aniqlash qoidalari, NVD, CISA KEV va EPSS bir joyda. Intel worker ularni yuklab oladi, Nazar esa bir-biriga bog‘laydi: CVE’dan uning zaifliklariga, ulardan foydalanadigan hujum naqshlariga va ATT&CK texnikalariga; texnikadan esa unga qarshi himoya choralari va aniqlash qoidalariga o‘tasiz.",
  search: "Qidirish", searchLabel: "Texnika, guruh, CWE, CAPEC, qoida yoki himoya chorasi", noResults: "Yuklab olingan bazalarda hech narsa topilmadi.",
  kinds: {
    techniques: "ATT&CK texnikalari", groups: "Tahdid guruhlari", mitigations: "ATT&CK himoya choralari", cwe: "Zaiflik turlari (CWE)",
    capec: "Hujum naqshlari (CAPEC)", sigma: "Aniqlash qoidalari (Sigma)", countermeasures: "D3FEND himoya choralari",
  },
  openCve: "CVE’ni ochish", cveLabel: "CVE ID", open: "Ochish",
  sources: "Bilim manbalari", cols: { source: "Manba", status: "Holat", entries: "Yozuvlar", version: "Versiya", updated: "Yangilangan", every: "Yangilanish" },
  ok: "ishlayapti", failed: "xato", never: "hali yuklanmagan", hours: "har {hours} soatda",
  nvdOn: "yoqilgan: zaifliklar reyestridagi CVE’lar tafsiloti olinadi", nvdOff: "o‘chiq: intel worker uchun NVD_ENABLED=true yoki NVD_API_KEY qo‘ying",
  workerOff: "Intel worker ishlamayapti, shuning uchun hech narsa yuklanmaydi. Ishga tushirish: docker compose --profile intel up -d",
  standards: "Standartlar kutubxonasi",
  standardsIntro: "Worker yuklab oladigan erkin litsenziyali standartlar. Import qilsangiz, u odatiy yuklash tekshiruvlaridan o‘tib Knowledge Center’ingizga ko‘chiriladi va AI javoblarida unga havola qila oladi.",
  license: "Litsenziya", import: "Knowledge Center’ga import qilish", imported: "Knowledge Center’ingizda bor", notDownloaded: "hali yuklanmagan", adminOnly: "Faqat administratorlar import qila oladi.",
  results: {
    imported: "Import qilindi. AI qidiruvi uchun indekslash fonda davom etadi.", duplicate: "Bu standart Knowledge Center’ingizda allaqachon bor.",
    not_downloaded: "Worker bu standartni hali yuklab olmagan.", error: "Import bajarilmadi. Hech narsa o‘zgarmadi.",
  },
  error: "Bilimlar bazasini yuklab bo‘lmadi.",
  technique: {
    back: "ATT&CK matritsasi", tactics: "Taktikalar", platforms: "Platformalar", parent: "Asosiy texnika", subtechniques: "Sub-texnikalar",
    defend: "Himoya: Blue Team", attack: "Tushunish va sinash: Red Team",
    mitigations: "ATT&CK himoya choralari", d3fend: "D3FEND himoya choralari", sigma: "Aniqlash qoidalari (SigmaHQ)", shown: "{total} tadan {shown} tasi ko‘rsatilgan",
    capec: "Hujum naqshlari (CAPEC)", groups: "Uni ishlatadigan tahdid guruhlari", incidents: "Shu texnika bilan belgilangan incidentlaringiz",
    none: "Yuklab olingan ma’lumotlarda yo‘q.", revoked: "MITRE {id} ni bekor qilgan. Uning o‘rnini egallagan texnika:", openAttack: "attack.mitre.org’da ochish",
    notFound: "Noma’lum texnika.", offline: "Faqat oflayn to‘plam mavjud: tafsilotlar intel worker ATT&CK’ni yuklab olgandan keyin chiqadi.",
  },
  cve: {
    nvd: "NVD", cvss: "CVSS", vector: "Vektor", products: "Ta’sirlangan mahsulotlar", published: "E’lon qilingan", modified: "O‘zgartirilgan", status: "NVD holati",
    kev: "CISA KEV: real hujumlarda ishlatilgan", ransomware: "ransomware ishlatadi", kevNo: "CISA KEV katalogida yo‘q.", added: "Qo‘shilgan",
    epss: "EPSS: keyingi 30 kunda ekspluatatsiya qilinish ehtimoli", percentile: "persentil",
    weaknesses: "Zaiflik turlari (CWE)", patterns: "Ulardan foydalanadigan hujum naqshlari", techniques: "Bog‘liq ATT&CK texnikalari",
    register: "Zaifliklar reyestringizda", notRegistered: "Zaifliklar reyestringizda yo‘q.",
    nvdNotYet: "NVD tafsilotlari hali saqlanmagan. Worker zaifliklar reyestrida bor CVE’lar haqida NVD’dan so‘raydi.",
    nvdDisabled: "NVD so‘rovlari o‘chiq. Yoqish uchun intel worker’ga NVD_ENABLED=true (yoki NVD_API_KEY) qo‘ying. NVD’ga faqat CVE ID yuboriladi.",
    unknownCwe: "yuklab olingan CWE ro‘yxatida yo‘q", invalid: "CVE ID noto‘g‘ri.",
  },
  cwe: { abstraction: "Abstraksiya darajasi", patterns: "Hujum naqshlari (CAPEC)", techniques: "ATT&CK texnikalari", notFound: "Noma’lum CWE." },
  sigma: {
    level: "Daraja", status: "Holat", logsource: "Log manbasi", author: "Muallif", modified: "O‘zgartirilgan", falsePositives: "Ma’lum noto‘g‘ri signallar",
    techniques: "ATT&CK texnikalari", rule: "Qoida", ruleLicense: "SigmaHQ qoidasi, Detection Rule License (DRL) 1.1. Qayta ishlatganda muallifni saqlang.",
    openSource: "SigmaHQ’da ochish", notFound: "Noma’lum qoida.",
  },
};

const ru: typeof en = {
  title: "База знаний безопасности",
  intro: "MITRE ATT&CK, D3FEND, CAPEC, CWE, правила обнаружения SigmaHQ, NVD, CISA KEV и EPSS в одном месте. Intel worker загружает их, а Nazar связывает между собой: от CVE — к её слабостям, шаблонам атак на них и техникам ATT&CK; от техники — к мерам защиты и правилам обнаружения.",
  search: "Искать", searchLabel: "Техника, группа, CWE, CAPEC, правило или мера защиты", noResults: "В загруженных базах ничего не найдено.",
  kinds: {
    techniques: "Техники ATT&CK", groups: "Группировки", mitigations: "Меры ATT&CK", cwe: "Слабости (CWE)",
    capec: "Шаблоны атак (CAPEC)", sigma: "Правила обнаружения (Sigma)", countermeasures: "Контрмеры D3FEND",
  },
  openCve: "Открыть CVE", cveLabel: "CVE ID", open: "Открыть",
  sources: "Источники знаний", cols: { source: "Источник", status: "Состояние", entries: "Записей", version: "Версия", updated: "Обновлено", every: "Обновление" },
  ok: "работает", failed: "ошибка", never: "ещё не загружен", hours: "каждые {hours} ч",
  nvdOn: "включено: загружаются данные CVE из реестров уязвимостей", nvdOff: "выключено: задайте NVD_ENABLED=true или NVD_API_KEY для intel worker",
  workerOff: "Intel worker не запущен, поэтому ничего не загружается. Запуск: docker compose --profile intel up -d",
  standards: "Библиотека стандартов",
  standardsIntro: "Стандарты со свободной лицензией, которые загружает worker. При импорте стандарт проходит обычные проверки загрузки и попадает в ваш Knowledge Center, где AI может на него ссылаться.",
  license: "Лицензия", import: "Импортировать в Knowledge Center", imported: "Уже в вашем Knowledge Center", notDownloaded: "ещё не загружен", adminOnly: "Импортировать могут только администраторы.",
  results: {
    imported: "Импортировано. Индексация для AI-поиска идёт в фоне.", duplicate: "Этот стандарт уже есть в вашем Knowledge Center.",
    not_downloaded: "Worker ещё не загрузил этот стандарт.", error: "Импорт не выполнен. Ничего не изменилось.",
  },
  error: "Не удалось загрузить базы знаний.",
  technique: {
    back: "Матрица ATT&CK", tactics: "Тактики", platforms: "Платформы", parent: "Родительская техника", subtechniques: "Подтехники",
    defend: "Защита: Blue Team", attack: "Понять и проверить: Red Team",
    mitigations: "Меры ATT&CK", d3fend: "Контрмеры D3FEND", sigma: "Правила обнаружения (SigmaHQ)", shown: "показано {shown} из {total}",
    capec: "Шаблоны атак (CAPEC)", groups: "Группировки, которые её используют", incidents: "Ваши инциденты с этой техникой",
    none: "В загруженных данных нет.", revoked: "MITRE отозвала {id}. Её заменила техника", openAttack: "Открыть на attack.mitre.org",
    notFound: "Неизвестная техника.", offline: "Доступен только офлайн-набор: подробности появятся после загрузки ATT&CK через intel worker.",
  },
  cve: {
    nvd: "NVD", cvss: "CVSS", vector: "Вектор", products: "Затронутые продукты", published: "Опубликовано", modified: "Изменено", status: "Статус NVD",
    kev: "CISA KEV: используется в реальных атаках", ransomware: "используется вымогателями", kevNo: "Нет в каталоге CISA KEV.", added: "Добавлено",
    epss: "EPSS: вероятность эксплуатации в ближайшие 30 дней", percentile: "перцентиль",
    weaknesses: "Слабости (CWE)", patterns: "Шаблоны атак на них", techniques: "Связанные техники ATT&CK",
    register: "В вашем реестре уязвимостей", notRegistered: "Нет в вашем реестре уязвимостей.",
    nvdNotYet: "Данные NVD ещё не сохранены. Worker запрашивает NVD о CVE из реестров уязвимостей.",
    nvdDisabled: "Запросы к NVD выключены. Чтобы включить, задайте NVD_ENABLED=true (или NVD_API_KEY) для intel worker. В NVD отправляется только ID CVE.",
    unknownCwe: "нет в загруженном списке CWE", invalid: "Неверный ID CVE.",
  },
  cwe: { abstraction: "Уровень абстракции", patterns: "Шаблоны атак (CAPEC)", techniques: "Техники ATT&CK", notFound: "Неизвестная CWE." },
  sigma: {
    level: "Уровень", status: "Статус", logsource: "Источник логов", author: "Автор", modified: "Изменено", falsePositives: "Известные ложные срабатывания",
    techniques: "Техники ATT&CK", rule: "Правило", ruleLicense: "Правило SigmaHQ, Detection Rule License (DRL) 1.1. При повторном использовании сохраняйте автора.",
    openSource: "Открыть в SigmaHQ", notFound: "Неизвестное правило.",
  },
};

export const kbCopy: Record<Locale, typeof en> = { en, uz, ru };
export const fill = (text: string, values: Record<string, string | number>) =>
  text.replace(/\{(\w+)\}/g, (_, key: string) => String(values[key] ?? `{${key}}`));
