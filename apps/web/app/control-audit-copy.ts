import type { Locale } from "./messages";

export const verdicts = ["solid", "weak", "critical"] as const;
export type Verdict = (typeof verdicts)[number];
export const severities = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof severities)[number];
export const kinds = ["firewall", "waf", "ids", "proxy", "cloud_sg", "router_acl", "host_firewall", "other"] as const;
export const results = ["too_large", "empty", "unrecognised", "daily_limit", "bad_kind", "invalid", "error"] as const;
export type Result = (typeof results)[number];
export const isResult = (v: unknown): v is Result => typeof v === "string" && (results as readonly string[]).includes(v);

type Finding = { title: string; fix: string };
type Findings = Record<string, Finding>;

const enFindings: Findings = {
  any_any_allow: { title: "Allows everything (any → any, all services)", fix: "Remove this rule. Allow only the exact sources, destinations and ports that are needed, and end with a deny-all." },
  insecure_service_critical: { title: "A dangerous service is open to the whole internet", fix: "Do not expose Telnet, Docker API or similar to the internet. Reach them over a VPN, or restrict the source to a known admin network." },
  insecure_service_high: { title: "A sensitive service is open to the whole internet", fix: "Databases, RDP, SMB, VNC must not be reachable from any source. Restrict to the application or admin network, or use a VPN." },
  insecure_service_medium: { title: "A service that should be internal is open to the internet", fix: "Limit SNMP, LDAP, UPnP to the networks that actually use them." },
  cleartext_service: { title: "Allows a protocol that sends data (and passwords) in clear text", fix: "Replace it with the encrypted equivalent: SSH for Telnet, SFTP/FTPS for FTP, SNMPv3 for SNMP." },
  mgmt_from_any: { title: "Device management reachable from any source", fix: "Allow SSH/RDP/WinRM/admin only from the management network or through a VPN, and require MFA." },
  no_default_deny: { title: "No default-deny: anything not explicitly blocked is allowed", fix: "Set the default policy to drop (or add a final 'deny all' rule). A firewall must deny by default and allow by exception." },
  egress_unrestricted: { title: "Outbound traffic is not restricted", fix: "Limit egress to the destinations and ports that are needed. Unrestricted egress lets malware call home and data leave." },
  broad_source: { title: "Allowed from any source", fix: "Set the source to the specific networks that need this access instead of leaving it open." },
  any_service_allow: { title: "All services allowed to this destination", fix: "Open only the ports the service uses, not every port." },
  broad_port_range: { title: "A very wide port range is opened", fix: "Open only the specific ports needed; a wide range usually exposes far more than intended." },
  no_logging: { title: "An allow rule without logging", fix: "Turn on logging for allow rules so traffic can be investigated and the rule proven in use." },
  shadowed_rule: { title: "Dead rule: never reached (an earlier rule already covers it)", fix: "Reorder or remove it. As written it never takes effect, which hides mistakes and bloats the policy." },
  never_matches: { title: "Rule never matches (an earlier rule with the opposite action covers it)", fix: "Move the more specific rule above the broad one, or remove it: it can never allow or deny anything." },
  duplicate_rule: { title: "Duplicate of an earlier rule", fix: "Remove the duplicate to keep the policy readable." },
  disabled_rule: { title: "Rule is disabled", fix: "Remove disabled rules once they are no longer needed, so the policy reflects reality." },
};

const uzFindings: Findings = {
  any_any_allow: { title: "Hamma narsaga ruxsat beradi (any → any, barcha xizmatlar)", fix: "Bu qoidani olib tashlang. Faqat kerakli manba, manzil va portlarga ruxsat bering va oxirida hammasini taqiqlang (deny-all)." },
  insecure_service_critical: { title: "Xavfli xizmat butun internetga ochiq", fix: "Telnet, Docker API kabilarni internetga ochmang. Ularga VPN orqali kiring yoki manbani ma’lum admin tarmoq bilan cheklang." },
  insecure_service_high: { title: "Muhim xizmat butun internetga ochiq", fix: "Ma’lumotlar bazalari, RDP, SMB, VNC har qanday manbadan ochiq bo‘lmasligi kerak. Ilova yoki admin tarmoq bilan cheklang yoki VPN ishlating." },
  insecure_service_medium: { title: "Ichki bo‘lishi kerak xizmat internetga ochiq", fix: "SNMP, LDAP, UPnP’ni faqat ulardan foydalanadigan tarmoqlar bilan cheklang." },
  cleartext_service: { title: "Ma’lumot (va parollarni) ochiq matnda yuboradigan protokolga ruxsat beradi", fix: "Shifrlangan muqobil bilan almashtiring: Telnet o‘rniga SSH, FTP o‘rniga SFTP/FTPS, SNMP o‘rniga SNMPv3." },
  mgmt_from_any: { title: "Qurilma boshqaruvi har qanday manbadan ochiq", fix: "SSH/RDP/WinRM/admin’ni faqat boshqaruv tarmog‘idan yoki VPN orqali ruxsat bering va MFA talab qiling." },
  no_default_deny: { title: "Default-deny yo‘q: aniq taqiqlanmagan hamma narsa ruxsat etilgan", fix: "Standart siyosatni drop qiling (yoki oxiriga ‘deny all’ qoidasi qo‘shing). Firewall standart holatda taqiqlab, faqat istisno sifatida ruxsat berishi kerak." },
  egress_unrestricted: { title: "Chiquvchi trafik cheklanmagan", fix: "Chiqishni kerakli manzil va portlar bilan cheklang. Cheklanmagan chiqish malware’ga aloqa qilish va ma’lumot chiqishiga yo‘l ochadi." },
  broad_source: { title: "Har qanday manbadan ruxsat berilgan", fix: "Manbani butun internet o‘rniga aynan shu kirish kerak bo‘lgan tarmoqlar bilan cheklang." },
  any_service_allow: { title: "Bu manzilga barcha xizmatlar ruxsat etilgan", fix: "Hamma portni emas, faqat xizmat ishlatadigan portlarni oching." },
  broad_port_range: { title: "Juda keng port oralig‘i ochilgan", fix: "Faqat kerakli portlarni oching; keng oraliq odatda mo‘ljaldagidan ancha ko‘proq narsani ochib qo‘yadi." },
  no_logging: { title: "Log yozmaydigan ruxsat qoidasi", fix: "Ruxsat qoidalari uchun logni yoqing — trafikni tekshirish va qoidaning ishlatilishini isbotlash uchun." },
  shadowed_rule: { title: "O‘lik qoida: hech qachon yetib bormaydi (oldingi qoida uni qoplaydi)", fix: "Tartibini o‘zgartiring yoki olib tashlang. Hozir u hech qachon ishlamaydi, bu xatolarni yashiradi va siyosatni shishiradi." },
  never_matches: { title: "Qoida hech qachon mos kelmaydi (oldingi qarama-qarshi qoida uni qoplaydi)", fix: "Aniqroq qoidani keng qoidadan yuqoriga ko‘chiring yoki olib tashlang: u hech narsaga ruxsat ham, taqiq ham bera olmaydi." },
  duplicate_rule: { title: "Oldingi qoidaning nusxasi", fix: "Nusxani olib tashlang — siyosat o‘qilishi uchun." },
  disabled_rule: { title: "Qoida o‘chirilgan", fix: "Keraksiz bo‘lgan o‘chirilgan qoidalarni olib tashlang, siyosat haqiqatni aks ettirsin." },
};

const ruFindings: Findings = {
  any_any_allow: { title: "Разрешает всё (any → any, все сервисы)", fix: "Удалите это правило. Разрешайте только нужные источники, назначения и порты, а в конце поставьте запрет всего (deny-all)." },
  insecure_service_critical: { title: "Опасный сервис открыт всему интернету", fix: "Не открывайте Telnet, Docker API и подобное в интернет. Доступ — через VPN или с ограничением источника до админ-сети." },
  insecure_service_high: { title: "Чувствительный сервис открыт всему интернету", fix: "Базы данных, RDP, SMB, VNC не должны быть доступны из любого источника. Ограничьте сетью приложения/админа или используйте VPN." },
  insecure_service_medium: { title: "Сервис, который должен быть внутренним, открыт в интернет", fix: "Ограничьте SNMP, LDAP, UPnP сетями, которые их реально используют." },
  cleartext_service: { title: "Разрешает протокол, передающий данные (и пароли) открытым текстом", fix: "Замените на шифрованный аналог: SSH вместо Telnet, SFTP/FTPS вместо FTP, SNMPv3 вместо SNMP." },
  mgmt_from_any: { title: "Управление устройством доступно из любого источника", fix: "Разрешите SSH/RDP/WinRM/админ только из сети управления или через VPN и требуйте MFA." },
  no_default_deny: { title: "Нет запрета по умолчанию: всё, что явно не заблокировано, разрешено", fix: "Установите политику по умолчанию в drop (или добавьте финальное правило ‘deny all’). Межсетевой экран должен запрещать по умолчанию." },
  egress_unrestricted: { title: "Исходящий трафик не ограничен", fix: "Ограничьте исходящий трафик нужными адресами и портами. Без ограничений вредонос может связаться с C2 и утечь данные." },
  broad_source: { title: "Разрешено из любого источника", fix: "Укажите конкретные сети-источники вместо открытого доступа." },
  any_service_allow: { title: "К этому назначению разрешены все сервисы", fix: "Откройте только порты сервиса, а не все порты." },
  broad_port_range: { title: "Открыт очень широкий диапазон портов", fix: "Откройте только нужные порты; широкий диапазон обычно открывает гораздо больше, чем нужно." },
  no_logging: { title: "Разрешающее правило без журналирования", fix: "Включите журналирование для разрешающих правил, чтобы можно было расследовать трафик и доказать использование правила." },
  shadowed_rule: { title: "Мёртвое правило: недостижимо (его перекрывает более раннее)", fix: "Переставьте или удалите. Сейчас оно не действует — это скрывает ошибки и раздувает политику." },
  never_matches: { title: "Правило никогда не срабатывает (его перекрывает раннее правило с противоположным действием)", fix: "Поднимите более конкретное правило выше широкого или удалите его." },
  duplicate_rule: { title: "Дубликат более раннего правила", fix: "Удалите дубликат для читаемости политики." },
  disabled_rule: { title: "Правило отключено", fix: "Удаляйте отключённые правила, когда они больше не нужны, чтобы политика отражала реальность." },
};

const en = {
  title: "Firewall & control audit",
  intro: "Paste or upload a firewall policy, router ACL, host firewall, cloud security group, WAF or proxy rule set. Nazar checks whether the rules are set correctly and gives you an evidence report — with the exact rule, the problem, how to fix it, and proof.",
  safety: "Reading a configuration is not an attack: no scope authorization is needed. The config is parsed and dropped — only the parsed rules and findings are kept.",
  upload: "Audit a configuration", name: "Name", kind: "Control type", format: "Format", formatAuto: "Detect automatically",
  config: "Configuration", configHint: "Paste the rules (iptables, Cisco/IOS ACL, FortiGate, UFW, or a CSV table), or upload a file.",
  or: "or upload a file", analyse: "Audit", analysing: "Auditing…",
  kindName: { firewall: "Firewall", waf: "Web firewall (WAF)", ids: "IDS/IPS", proxy: "Proxy", cloud_sg: "Cloud security group", router_acl: "Router ACL", host_firewall: "Host firewall", other: "Other control" } as Record<string, string>,
  formatName: { iptables: "iptables / nftables", cisco: "Cisco ASA / IOS ACL", fortigate: "FortiGate", ufw: "UFW", table: "CSV table", unknown: "Unrecognised" } as Record<string, string>,
  kpi: { total: "Audited in 30 days", critical: "Critical" },
  history: "Audited configurations", none: "No configurations audited yet.",
  cols: { when: "When", name: "Name", type: "Type", rules: "Rules", verdict: "Verdict", by: "By" },
  verdict: { solid: "Rules look solid", weak: "Weaknesses found", critical: "Serious misconfigurations" } satisfies Record<Verdict, string>,
  verdictLong: {
    solid: "Static review found no dangerous rules. This checks the rules themselves, not the device state — confirm the config shown is the one actually running.",
    weak: "Some rules are too loose or out of order. Fix the findings below to tighten the policy.",
    critical: "The policy has serious problems: it lets through traffic that should be blocked. Fix the critical findings first.",
  } satisfies Record<Verdict, string>,
  score: "Risk score", summary: "Summary", rulesParsed: "Rules read", allow: "Allow", deny: "Deny",
  findings: "Findings", noFindings: "No problems found in these rules.", howToFix: "How to fix", evidence: "Evidence", layer: "OSI",
  rule: "Rule", severityName: { critical: "Critical", high: "High", medium: "Medium", low: "Low" } satisfies Record<Severity, string>,
  parsedRules: "Parsed rules", showRules: "Show the parsed rules ({n})",
  ruleCols: { n: "#", action: "Action", dir: "Dir", proto: "Proto", src: "Source", dst: "Destination", ports: "Ports", log: "Log" },
  actionName: { allow: "allow", deny: "deny", other: "—" } as Record<string, string>,
  back: "All audits", print: "Print / save as PDF", report: "Audit report",
  results: {
    too_large: "The configuration is too large.", empty: "Paste or upload a configuration.", unrecognised: "The format was not recognised. Supported: iptables, Cisco ACL, FortiGate, UFW, CSV table.",
    daily_limit: "Daily limit reached (200 audits).", bad_kind: "Choose a control type.", invalid: "Check the fields.", error: "The audit failed. Try again.",
  } satisfies Record<Result, string>,
  error: "The control audit is unavailable right now.",
  findingText: enFindings,
};
type Copy = typeof en;

const uz: Copy = {
  title: "Firewall va himoya ekspertizasi",
  intro: "Firewall siyosati, router ACL, host firewall, bulut security group, WAF yoki proksi qoidalarini joylang yoki yuklang. Nazar qoidalar to‘g‘ri kiritilganini tekshiradi va dalil bilan hisobot beradi — aniq qoida, muammo, tuzatish yo‘li va isbot bilan.",
  safety: "Konfiguratsiyani o‘qish hujum emas: ruxsat doirasi talab qilinmaydi. Konfiguratsiya tahlil qilinib tashlanadi — faqat ajratilgan qoidalar va topilmalar qoladi.",
  upload: "Konfiguratsiyani tekshirish", name: "Nomi", kind: "Himoya turi", format: "Format", formatAuto: "Avtomatik aniqlash",
  config: "Konfiguratsiya", configHint: "Qoidalarni joylang (iptables, Cisco/IOS ACL, FortiGate, UFW yoki CSV jadval) yoki fayl yuklang.",
  or: "yoki fayl yuklash", analyse: "Tekshirish", analysing: "Tekshirilmoqda…",
  kindName: { firewall: "Firewall", waf: "Web firewall (WAF)", ids: "IDS/IPS", proxy: "Proksi", cloud_sg: "Bulut security group", router_acl: "Router ACL", host_firewall: "Host firewall", other: "Boshqa himoya" },
  formatName: { iptables: "iptables / nftables", cisco: "Cisco ASA / IOS ACL", fortigate: "FortiGate", ufw: "UFW", table: "CSV jadval", unknown: "Aniqlanmadi" },
  kpi: { total: "30 kunda tekshirilgan", critical: "Kritik" },
  history: "Tekshirilgan konfiguratsiyalar", none: "Hali konfiguratsiya tekshirilmagan.",
  cols: { when: "Qachon", name: "Nomi", type: "Turi", rules: "Qoidalar", verdict: "Xulosa", by: "Kim" },
  verdict: { solid: "Qoidalar mustahkam ko‘rinadi", weak: "Zaifliklar topildi", critical: "Jiddiy noto‘g‘ri sozlashlar" },
  verdictLong: {
    solid: "Statik tahlil xavfli qoida topmadi. Bu qurilma holatini emas, qoidalarning o‘zini tekshiradi — ko‘rsatilgan konfiguratsiya haqiqatan ishlab turgani ekanini tasdiqlang.",
    weak: "Ayrim qoidalar juda bo‘sh yoki tartibi noto‘g‘ri. Siyosatni kuchaytirish uchun quyidagi topilmalarni tuzating.",
    critical: "Siyosatda jiddiy muammolar bor: u bloklanishi kerak trafikni o‘tkazadi. Avval kritik topilmalarni tuzating.",
  },
  score: "Xavf balli", summary: "Xulosa", rulesParsed: "O‘qilgan qoidalar", allow: "Ruxsat", deny: "Taqiq",
  findings: "Topilmalar", noFindings: "Bu qoidalarda muammo topilmadi.", howToFix: "Qanday tuzatish", evidence: "Dalil", layer: "OSI",
  rule: "Qoida", severityName: { critical: "Kritik", high: "Yuqori", medium: "O‘rta", low: "Past" },
  parsedRules: "Ajratilgan qoidalar", showRules: "Ajratilgan qoidalarni ko‘rsatish ({n})",
  ruleCols: { n: "#", action: "Amal", dir: "Yo‘n.", proto: "Proto", src: "Manba", dst: "Manzil", ports: "Portlar", log: "Log" },
  actionName: { allow: "ruxsat", deny: "taqiq", other: "—" },
  back: "Barcha ekspertizalar", print: "Chop etish / PDF saqlash", report: "Ekspertiza hisoboti",
  results: {
    too_large: "Konfiguratsiya juda katta.", empty: "Konfiguratsiyani joylang yoki yuklang.", unrecognised: "Format aniqlanmadi. Qo‘llab-quvvatlanadi: iptables, Cisco ACL, FortiGate, UFW, CSV jadval.",
    daily_limit: "Kunlik chegara tugadi (200 ta).", bad_kind: "Himoya turini tanlang.", invalid: "Maydonlarni tekshiring.", error: "Tekshiruv bajarilmadi. Qayta urinib ko‘ring.",
  },
  error: "Himoya ekspertizasi hozir mavjud emas.",
  findingText: uzFindings,
};

const ru: Copy = {
  title: "Аудит межсетевого экрана и средств защиты",
  intro: "Вставьте или загрузите политику межсетевого экрана, ACL маршрутизатора, хостовый firewall, облачную security group, WAF или правила прокси. Nazar проверит, правильно ли заданы правила, и выдаст доказательный отчёт — с точным правилом, проблемой, способом исправления и доказательством.",
  safety: "Чтение конфигурации — не атака: авторизация области не нужна. Конфигурация разбирается и удаляется — остаются только разобранные правила и находки.",
  upload: "Проверить конфигурацию", name: "Название", kind: "Тип средства", format: "Формат", formatAuto: "Определить автоматически",
  config: "Конфигурация", configHint: "Вставьте правила (iptables, Cisco/IOS ACL, FortiGate, UFW или CSV-таблица) или загрузите файл.",
  or: "или загрузить файл", analyse: "Проверить", analysing: "Проверка…",
  kindName: { firewall: "Межсетевой экран", waf: "Web-экран (WAF)", ids: "IDS/IPS", proxy: "Прокси", cloud_sg: "Облачная security group", router_acl: "ACL маршрутизатора", host_firewall: "Хостовый firewall", other: "Другое средство" },
  formatName: { iptables: "iptables / nftables", cisco: "Cisco ASA / IOS ACL", fortigate: "FortiGate", ufw: "UFW", table: "CSV-таблица", unknown: "Не распознано" },
  kpi: { total: "Проверено за 30 дней", critical: "Критические" },
  history: "Проверенные конфигурации", none: "Конфигурации ещё не проверялись.",
  cols: { when: "Когда", name: "Название", type: "Тип", rules: "Правила", verdict: "Вывод", by: "Кто" },
  verdict: { solid: "Правила выглядят надёжно", weak: "Найдены слабости", critical: "Серьёзные ошибки конфигурации" },
  verdictLong: {
    solid: "Статический разбор не нашёл опасных правил. Проверяются сами правила, а не состояние устройства — убедитесь, что показанная конфигурация действительно работает.",
    weak: "Некоторые правила слишком широкие или стоят не по порядку. Исправьте находки ниже, чтобы ужесточить политику.",
    critical: "В политике серьёзные проблемы: она пропускает трафик, который должен блокироваться. Сначала исправьте критические находки.",
  },
  score: "Оценка риска", summary: "Сводка", rulesParsed: "Прочитано правил", allow: "Разрешить", deny: "Запретить",
  findings: "Находки", noFindings: "В этих правилах проблем не найдено.", howToFix: "Как исправить", evidence: "Доказательство", layer: "OSI",
  rule: "Правило", severityName: { critical: "Критический", high: "Высокий", medium: "Средний", low: "Низкий" },
  parsedRules: "Разобранные правила", showRules: "Показать разобранные правила ({n})",
  ruleCols: { n: "#", action: "Действие", dir: "Напр.", proto: "Прото", src: "Источник", dst: "Назначение", ports: "Порты", log: "Журн." },
  actionName: { allow: "разрешить", deny: "запретить", other: "—" },
  back: "Все проверки", print: "Печать / сохранить PDF", report: "Отчёт аудита",
  results: {
    too_large: "Конфигурация слишком большая.", empty: "Вставьте или загрузите конфигурацию.", unrecognised: "Формат не распознан. Поддерживаются: iptables, Cisco ACL, FortiGate, UFW, CSV-таблица.",
    daily_limit: "Дневной лимит исчерпан (200).", bad_kind: "Выберите тип средства.", invalid: "Проверьте поля.", error: "Проверка не выполнена. Попробуйте ещё раз.",
  },
  error: "Аудит средств защиты сейчас недоступен.",
  findingText: ruFindings,
};

export const controlAuditCopy: Record<Locale, Copy> = { en, uz, ru };
