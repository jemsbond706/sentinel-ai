import type { Locale } from "./messages";

export type Status = "healthy" | "partial" | "missing" | "unknown";
export const CONTROLS = [
  "firewall", "dpi_ids", "endpoint", "siem_logging", "waf", "proxy_dns",
  "email_security", "vuln_mgmt", "mfa_identity", "backup", "segmentation", "device_monitoring",
] as const;
export const PHASES = [
  "recon", "access", "credential", "execution", "malware", "c2", "lateral", "collection", "exfiltration", "impact",
] as const;

type Copy = {
  title: string; intro: string; error: string; safety: string;
  coverage: string; score: string; scoreOf: string;
  statusName: Record<Status, string>;
  controlName: Record<string, string>; controlWhat: Record<string, string>;
  recommend: string; evidence: string;
  devices: string; deviceClasses: string; defensiveDevices: string; noDevices: string;
  up: string; down: string; unknown: string; state: Record<string, string>;
  className: Record<string, string>;
  chains: string; chainsIntro: string; noChains: string; funnel: string;
  attacker: string; targets: string; events: string; reached: string; step: string;
  phaseName: Record<string, string>;
  window: (d: number) => string; seen: string;
};

const classNames = (en: Record<string, string>) => en;

export const defenseCopy: Record<Locale, Copy> = {
  en: {
    title: "Defence coverage & attack chains",
    intro: "Which SOC and security systems are watching your network — firewalls, DPI/IDS, endpoint, SIEM, and every device — and how recent attacks chain together, from first scan to impact.",
    error: "Could not load the defence view.",
    safety: "Read-only. Built from monitoring, logs and device profiles Nazar already holds; no device is contacted.",
    coverage: "Security-control coverage",
    score: "Coverage", scoreOf: "out of 100",
    statusName: { healthy: "Healthy", partial: "Partial", missing: "Missing", unknown: "Unknown" },
    controlName: {
      firewall: "Firewall", dpi_ids: "DPI / IDS / IPS", endpoint: "Endpoint protection",
      siem_logging: "SIEM & log collection", waf: "Web application firewall", proxy_dns: "Web / DNS filtering",
      email_security: "E-mail security", vuln_mgmt: "Vulnerability management", mfa_identity: "Identity / MFA",
      backup: "Backup & recovery", segmentation: "Network segmentation", device_monitoring: "Device monitoring",
    },
    controlWhat: {
      firewall: "Perimeter and internal firewalls, and their logs reaching the SIEM",
      dpi_ids: "Deep-packet inspection and intrusion detection/prevention sensors",
      endpoint: "EDR / antivirus on servers and workstations",
      siem_logging: "The analyzer and log sources that feed every other detection",
      waf: "Protection in front of web applications",
      proxy_dns: "Web proxy and DNS filtering of outbound traffic",
      email_security: "Spam and phishing protection on mail",
      vuln_mgmt: "Scanning and tracking of known vulnerabilities",
      mfa_identity: "Multi-factor authentication for administrative access",
      backup: "Backups that make ransomware recoverable",
      segmentation: "Separating sensitive and IoT devices from the flat network",
      device_monitoring: "Live up/down monitoring across every device class",
    },
    recommend: "Act on this", evidence: "Evidence",
    devices: "Devices & defensive sensors", deviceClasses: "Every device class, live",
    defensiveDevices: "Firewalls, DPI and network sensors", noDevices: "No devices monitored yet.",
    up: "Up", down: "Down", unknown: "Unknown",
    state: { up: "Up", down: "Down", unknown: "No data" },
    className: classNames({
      firewall: "Firewalls", network: "Network", server: "Servers", workstation: "Workstations",
      iot: "IoT", camera: "Cameras", printer: "Printers", storage: "Storage", router: "Routers",
      switch: "Switches", unknown: "Unclassified",
    }),
    chains: "Analytical attack chains",
    chainsIntro: "Recent attack events grouped by attacker and ordered along the kill chain, so you read the story, not a flat list.",
    noChains: "No attack chains in this window — nothing has strung together into a sequence.",
    funnel: "How far attacks reached",
    attacker: "Attacker", targets: "Targets", events: "events", reached: "Reached", step: "step",
    phaseName: {
      recon: "Reconnaissance", access: "Initial access", credential: "Credential access",
      execution: "Execution / exploitation", malware: "Malware", c2: "Command & control",
      lateral: "Lateral movement", collection: "Collection", exfiltration: "Exfiltration", impact: "Impact",
    },
    window: (d) => `last ${d} days`, seen: "seen",
  },
  uz: {
    title: "Himoya qamrovi va hujum zanjirlari",
    intro: "Qaysi SOC va xavfsizlik tizimlari tarmog‘ingizni kuzatmoqda — firewall, DPI/IDS, endpoint, SIEM va barcha qurilmalar — hamda so‘nggi hujumlar birinchi skandan ta’sirgacha qanday zanjirlanadi.",
    error: "Himoya ko‘rinishini yuklab bo‘lmadi.",
    safety: "Faqat o‘qish. Nazar’dagi monitoring, log va qurilma profillaridan; hech qaysi qurilmaga ulanilmaydi.",
    coverage: "Xavfsizlik nazoratlari qamrovi",
    score: "Qamrov", scoreOf: "100 dan",
    statusName: { healthy: "Sog‘lom", partial: "Qisman", missing: "Yo‘q", unknown: "Noma’lum" },
    controlName: {
      firewall: "Firewall", dpi_ids: "DPI / IDS / IPS", endpoint: "Endpoint himoyasi",
      siem_logging: "SIEM va log yig‘ish", waf: "Veb-ilova firewalli", proxy_dns: "Veb / DNS filtrlash",
      email_security: "Pochta xavfsizligi", vuln_mgmt: "Zaifliklarni boshqarish", mfa_identity: "Identifikatsiya / MFA",
      backup: "Zaxira va tiklash", segmentation: "Tarmoq segmentatsiyasi", device_monitoring: "Qurilma monitoringi",
    },
    controlWhat: {
      firewall: "Perimetr va ichki firewalllar, hamda ularning loglari SIEM’ga yetishi",
      dpi_ids: "Chuqur paket tahlili va intruziyani aniqlash/oldini olish sensorlari",
      endpoint: "Serverlar va ish stansiyalarida EDR / antivirus",
      siem_logging: "Boshqa barcha aniqlashni ta’minlaydigan analizator va log manbalari",
      waf: "Veb-ilovalar oldidagi himoya",
      proxy_dns: "Chiquvchi trafikni veb-proksi va DNS filtrlash",
      email_security: "Pochtada spam va fishingdan himoya",
      vuln_mgmt: "Ma’lum zaifliklarni skanerlash va kuzatish",
      mfa_identity: "Administrativ kirish uchun ko‘p faktorli autentifikatsiya",
      backup: "Ransomware’dan tiklashni ta’minlaydigan zaxiralar",
      segmentation: "Muhim va IoT qurilmalarni yassi tarmoqdan ajratish",
      device_monitoring: "Har bir qurilma sinfi bo‘yicha jonli ishlayapti/yo‘q monitoringi",
    },
    recommend: "Shuni bajaring", evidence: "Dalil",
    devices: "Qurilmalar va himoya sensorlari", deviceClasses: "Har bir qurilma sinfi, jonli",
    defensiveDevices: "Firewall, DPI va tarmoq sensorlari", noDevices: "Hali qurilma kuzatilmagan.",
    up: "Ishlayapti", down: "O‘chiq", unknown: "Noma’lum",
    state: { up: "Ishlayapti", down: "O‘chiq", unknown: "Ma’lumot yo‘q" },
    className: classNames({
      firewall: "Firewalllar", network: "Tarmoq", server: "Serverlar", workstation: "Ish stansiyalari",
      iot: "IoT", camera: "Kameralar", printer: "Printerlar", storage: "Saqlash", router: "Routerlar",
      switch: "Kommutatorlar", unknown: "Tasniflanmagan",
    }),
    chains: "Tahliliy hujum zanjirlari",
    chainsIntro: "So‘nggi hujum hodisalari hujumchi bo‘yicha guruhlanib, kill-chain tartibida — shunda yassi ro‘yxat emas, voqea o‘qiladi.",
    noChains: "Bu oynada hujum zanjiri yo‘q — hech narsa ketma-ketlikka bog‘lanmagan.",
    funnel: "Hujumlar qay darajagacha yetgan",
    attacker: "Hujumchi", targets: "Nishonlar", events: "hodisa", reached: "Yetgan", step: "qadam",
    phaseName: {
      recon: "Razvedka", access: "Dastlabki kirish", credential: "Hisob ma’lumotlari",
      execution: "Bajarish / ekspluatatsiya", malware: "Zararli dastur", c2: "Boshqaruv (C2)",
      lateral: "Yon harakat", collection: "To‘plash", exfiltration: "Ma’lumot o‘g‘irlash", impact: "Ta’sir",
    },
    window: (d) => `oxirgi ${d} kun`, seen: "ko‘rilgan",
  },
  ru: {
    title: "Охват защиты и цепочки атак",
    intro: "Какие SOC- и защитные системы следят за вашей сетью — межсетевые экраны, DPI/IDS, endpoint, SIEM и все устройства — и как недавние атаки складываются в цепочку, от первого скана до воздействия.",
    error: "Не удалось загрузить представление защиты.",
    safety: "Только чтение. Построено из мониторинга, журналов и профилей устройств Nazar; ни одно устройство не опрашивается.",
    coverage: "Охват средств защиты",
    score: "Охват", scoreOf: "из 100",
    statusName: { healthy: "В норме", partial: "Частично", missing: "Отсутствует", unknown: "Неизвестно" },
    controlName: {
      firewall: "Межсетевой экран", dpi_ids: "DPI / IDS / IPS", endpoint: "Защита конечных точек",
      siem_logging: "SIEM и сбор журналов", waf: "WAF", proxy_dns: "Веб / DNS фильтрация",
      email_security: "Защита почты", vuln_mgmt: "Управление уязвимостями", mfa_identity: "Идентификация / MFA",
      backup: "Резервное копирование", segmentation: "Сегментация сети", device_monitoring: "Мониторинг устройств",
    },
    controlWhat: {
      firewall: "Периметровые и внутренние экраны и поступление их журналов в SIEM",
      dpi_ids: "Глубокий анализ пакетов и датчики обнаружения/предотвращения вторжений",
      endpoint: "EDR / антивирус на серверах и рабочих станциях",
      siem_logging: "Анализатор и источники журналов, питающие всё обнаружение",
      waf: "Защита перед веб-приложениями",
      proxy_dns: "Веб-прокси и DNS-фильтрация исходящего трафика",
      email_security: "Защита почты от спама и фишинга",
      vuln_mgmt: "Сканирование и учёт известных уязвимостей",
      mfa_identity: "Многофакторная аутентификация для админ-доступа",
      backup: "Резервные копии для восстановления после шифровальщика",
      segmentation: "Отделение важных и IoT-устройств от плоской сети",
      device_monitoring: "Живой мониторинг доступности по всем классам устройств",
    },
    recommend: "Сделайте это", evidence: "Данные",
    devices: "Устройства и датчики защиты", deviceClasses: "Все классы устройств, вживую",
    defensiveDevices: "Межсетевые экраны, DPI и сетевые датчики", noDevices: "Устройства ещё не отслеживаются.",
    up: "Доступно", down: "Недоступно", unknown: "Неизвестно",
    state: { up: "Доступно", down: "Недоступно", unknown: "Нет данных" },
    className: classNames({
      firewall: "Экраны", network: "Сеть", server: "Серверы", workstation: "Рабочие станции",
      iot: "IoT", camera: "Камеры", printer: "Принтеры", storage: "Хранилище", router: "Маршрутизаторы",
      switch: "Коммутаторы", unknown: "Без класса",
    }),
    chains: "Аналитические цепочки атак",
    chainsIntro: "Недавние события атак, сгруппированные по атакующему и упорядоченные по kill chain — читается история, а не плоский список.",
    noChains: "В этом окне нет цепочек атак — ничего не сложилось в последовательность.",
    funnel: "Как далеко зашли атаки",
    attacker: "Атакующий", targets: "Цели", events: "событий", reached: "Достигнуто", step: "шаг",
    phaseName: {
      recon: "Разведка", access: "Первичный доступ", credential: "Доступ к учётным данным",
      execution: "Выполнение / эксплуатация", malware: "ВПО", c2: "Управление (C2)",
      lateral: "Боковое перемещение", collection: "Сбор", exfiltration: "Эксфильтрация", impact: "Воздействие",
    },
    window: (d) => `последние ${d} дн.`, seen: "замечено",
  },
};
