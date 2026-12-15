import type { Locale } from "./messages";

export const nav = {
  uz: {
    overview: "Umumiy ko‘rinish", assets: "Qurilmalar", topology: "Topologiya", monitoring: "Monitoring",
    logs: "Loglar", connect: "Qurilma ulash", integrations: "Integratsiyalar", section: "Infratuzilma",
    setup: "Sozlash", signIn: "Kirish", signOut: "Chiqish",
  },
  en: {
    overview: "Overview", assets: "Assets", topology: "Topology", monitoring: "Monitoring",
    logs: "Logs", connect: "Connect devices", integrations: "Integrations", section: "Infrastructure",
    setup: "Setup", signIn: "Sign in", signOut: "Sign out",
  },
};

export const live = {
  uz: {
    // overview
    dashboard: "Infratuzilma holati",
    dashboardIntro: "Real qurilmalar, ogohlantirishlar va loglar bitta panelda.",
    total: "Qurilmalar", up: "Ishlayapti", down: "Javob bermayapti", unknown: "Tekshirilmagan",
    openAlerts: "Ochiq ogohlantirishlar", logs24: "Loglar · 24 soat", errors24: "Xatolar · 24 soat",
    liveDevices: "real kuzatuvda", simulatedDevices: "sintetik",
    services: "Servislar holati", collector: "Collector", syslog: "Syslog qabul qilgich",
    online: "Ishlayapti", offline: "Aloqa yo‘q", never: "Hali ishga tushmagan",
    lastSeen: "Oxirgi signal", logsChart: "Kelgan loglar", logsChartPeriod: "Oxirgi 24 soat, soatbay",
    recentAlerts: "So‘nggi ogohlantirishlar", noAlerts: "Ochiq ogohlantirish yo‘q. Hammasi joyida.",
    vendors: "Ishlab chiqaruvchilar", noVendors: "SNMP orqali aniqlangan qurilma hali yo‘q.",
    checklist: "Ulanish bosqichlari", checklistIntro: "Real qurilmalarni ulash uchun quyidagi bosqichlarni bajaring.",
    stepNetwork: "Tarmoq diapazonini qo‘shing", stepSnmp: "SNMP profilini yarating (ixtiyoriy)",
    stepDiscover: "Tarmoqni skanerlang va qurilmalarni import qiling", stepSchedule: "Kuzatuv jadvalini yoqing",
    stepSyslog: "Qurilmalardan syslog yo‘naltiring", open: "Ochish", done: "Bajarildi",
    noMembership: "Hisobingiz tashkilotga biriktirilmagan. README’dagi assign-membership buyrug‘ini bajaring.",
    // connect page
    connectIntro: "Tarmoq ruxsati → SNMP → discovery → monitoring → syslog. Har bir bosqich auditga yoziladi.",
    networks: "1. Ruxsat etilgan tarmoqlar", networksHelp: "Collector faqat shu diapazonlardagi manzillarga murojaat qiladi. Masalan: 192.168.1.0/24. Eng kattasi /16.",
    networkName: "Nomi", cidr: "Diapazon (CIDR)", add: "Qo‘shish", remove: "O‘chirish", assetsIn: "qurilma",
    noNetworks: "Hali tarmoq qo‘shilmagan.",
    snmp: "2. SNMP profillari", snmpHelp: "Parol va community shifrlangan holda saqlanadi va hech qachon qaytarib ko‘rsatilmaydi. Iloji bo‘lsa SNMPv3 authPriv ishlating.",
    version: "Versiya", port: "Port", community: "Community", username: "Foydalanuvchi", authProtocol: "Autentifikatsiya",
    authKey: "Auth paroli", privProtocol: "Shifrlash", privKey: "Priv paroli", noProfiles: "Profil yo‘q.",
    secretsMissing: "SENTINEL_SECRET_KEY sozlanmagan — SNMP profilini saqlab bo‘lmaydi. .env faylini to‘ldiring.",
    discovery: "3. Tarmoqni skanerlash", discoveryHelp: "Bir martada /22 gacha (1024 manzil). ICMP, tanlangan TCP portlar va SNMP bilan tekshiriladi.",
    ports: "TCP portlar (vergul bilan)", profile: "SNMP profili", none: "Yo‘q", scan: "Skanerlashni boshlash",
    jobs: "So‘nggi skanerlar", status: "Holat", found: "topildi", scanned: "tekshirildi", results: "Natijalar",
    importSelected: "Tanlanganlarni import qilish", alreadyAdded: "inventarda bor", noResults: "Javob bergan qurilma topilmadi.",
    jobStatus: { queued: "Navbatda", running: "Bajarilmoqda", done: "Tugadi", failed: "Xato" },
    schedule: "4. Kuzatuv jadvali", scheduleHelp: "Jadval yoqilgach collector har bir real qurilmani belgilangan oraliqda tekshiradi.",
    toMonitoring: "Monitoring sahifasida yoqish",
    syslogTitle: "5. Syslog yo‘naltirish", syslogHelp: "Qurilmada syslog serverini shu kompyuterning LAN IP manziliga yo‘naltiring. So‘ng inventarda qurilma uchun “Syslog” ni yoqing.",
    syslogTarget: "Syslog manzili", syslogPort: "port", yourIp: "<kompyuter-IP>",
    syslogBind: "Standart sozlamada qabul qilgich faqat shu kompyuterdan qabul qiladi. LAN qurilmalari uchun .env da SYSLOG_BIND=0.0.0.0 qiling va Windows Firewall’da UDP/TCP 514 portini oching.",
    refresh: "Yangilash",
    // asset monitoring
    liveChecks: "Real tekshiruvlar", liveEnabled: "Real monitoringni yoqish", icmp: "Ping (ICMP)",
    tcpPorts: "TCP portlar", syslogEnabled: "Bu qurilmadan syslog qabul qilish", save: "Saqlash", probe: "Hozir tekshirish",
    probeQueued: "Tekshiruv navbatga qo‘yildi. Bir necha soniyadan keyin yangilang.",
    outOfScope: "Bu manzil ruxsat etilgan tarmoqlardan tashqarida. Avval “Qurilma ulash” sahifasida tarmoq qo‘shing.",
    facts: "Qurilma ma’lumotlari", vendor: "Ishlab chiqaruvchi", sysName: "Tizim nomi", sysDescr: "Tavsif",
    uptime: "Ishlash vaqti", lastCheck: "So‘nggi tekshiruv", lastLog: "So‘nggi log", latency: "Kechikish",
    checkOk: "OK", simulatedNote: "Bu sintetik qurilma — real tekshiruvlar uchun alohida qurilma qo‘shing.",
    // logs
    logsTitle: "Loglar", logsIntro: "Qurilmalardan kelgan syslog xabarlari. Faqat “Syslog” yoqilgan qurilmalardan qabul qilinadi.",
    search: "Matn bo‘yicha qidiruv", severity: "Muhimlik", allSeverities: "Barchasi", vendorFilter: "Ishlab chiqaruvchi",
    filter: "Filtrlash", time: "Vaqt", source: "Manba", message: "Xabar", noLogs: "Hali log kelmagan. “Qurilma ulash → Syslog” bo‘limiga qarang.",
    older: "Eskiroqlari",
    severities: ["Favqulodda", "Signal", "Kritik", "Xato", "Ogohlantirish", "Eslatma", "Ma’lumot", "Debug"],
    // errors
    saved: "Saqlandi.", failed: "Amal bajarilmadi.", limited: "Juda ko‘p so‘rov. Bir daqiqadan keyin urinib ko‘ring.",
    codes: {
      invalid: "Diapazon noto‘g‘ri. Masalan 192.168.1.0/24 (host bitlari nol bo‘lsin).",
      too_large: "Diapazon juda katta. /16 yoki kichikroq kiriting.",
      reserved: "Loopback, link-local, multicast va rezerv diapazonlarga ruxsat yo‘q.",
      public: "Ommaviy (internet) diapazonlar o‘chirilgan. Faqat o‘zingizga tegishli bo‘lsa .env da LIVE_ALLOW_PUBLIC_NETWORKS=true qiling.",
      outside: "Manzil yoki diapazon ruxsat etilgan tarmoqlardan tashqarida.",
      discovery_too_large: "Bir martada ko‘pi bilan 1024 manzil (/22) skanerlanadi.",
      community: "SNMP v2c uchun community kiriting.",
      v3: "SNMPv3 uchun foydalanuvchi, auth va priv parollari (kamida 8 belgi) kerak.",
      secrets: "SENTINEL_SECRET_KEY sozlanmagan.",
      no_checks: "Kamida bitta tekshiruvni tanlang.",
      profile: "SNMP profili topilmadi.",
      simulated: "Sintetik qurilma uchun real tekshiruv yoqilmaydi.",
      duplicate: "Bu qiymat allaqachon mavjud.",
      ioc_private: "Indikator sifatida ommaviy IP manzilni kiriting.",
      ioc_invalid: "IP manzil yoki domen kiriting (masalan evil.example).",
      no_ioc: "Bu stsenariy uchun avval kamida bitta indikator (IOC) qo‘shing.",
      ai_off: "AI tahlil o‘chirilgan. “AI tahlil” sahifasida rejimni yoqing.",
      claude_key: "Claude uchun serverda ANTHROPIC_API_KEY sozlanmagan (.env).",
      claude_consent: "Claude rejimi uchun ma’lumot yuborishga rozilik belgisini qo‘ying.",
    } as Record<string, string>,
  },
  en: {
    dashboard: "Infrastructure overview",
    dashboardIntro: "Real devices, alerts and logs in one place.",
    total: "Assets", up: "Reachable", down: "Unreachable", unknown: "Not checked",
    openAlerts: "Open alerts", logs24: "Logs · 24 h", errors24: "Errors · 24 h",
    liveDevices: "monitored live", simulatedDevices: "synthetic",
    services: "Service status", collector: "Collector", syslog: "Syslog receiver",
    online: "Online", offline: "No signal", never: "Not started yet",
    lastSeen: "Last heartbeat", logsChart: "Incoming logs", logsChartPeriod: "Last 24 hours, hourly",
    recentAlerts: "Recent alerts", noAlerts: "No open alerts. All clear.",
    vendors: "Vendors", noVendors: "No devices identified through SNMP yet.",
    checklist: "Getting connected", checklistIntro: "Follow these steps to connect real devices.",
    stepNetwork: "Add a network range", stepSnmp: "Create an SNMP profile (optional)",
    stepDiscover: "Scan the network and import devices", stepSchedule: "Turn on the check schedule",
    stepSyslog: "Forward syslog from devices", open: "Open", done: "Done",
    noMembership: "Your account has no organization yet. Run the assign-membership command from the README.",
    connectIntro: "Network approval → SNMP → discovery → monitoring → syslog. Every step is audited.",
    networks: "1. Approved networks", networksHelp: "The collector only contacts addresses inside these ranges, for example 192.168.1.0/24. Largest allowed is /16.",
    networkName: "Name", cidr: "Range (CIDR)", add: "Add", remove: "Remove", assetsIn: "assets",
    noNetworks: "No networks yet.",
    snmp: "2. SNMP profiles", snmpHelp: "Passwords and communities are encrypted at rest and never shown again. Prefer SNMPv3 authPriv.",
    version: "Version", port: "Port", community: "Community", username: "User", authProtocol: "Authentication",
    authKey: "Auth password", privProtocol: "Privacy", privKey: "Privacy password", noProfiles: "No profiles.",
    secretsMissing: "SENTINEL_SECRET_KEY is not configured, so SNMP profiles cannot be saved. Fill it in .env.",
    discovery: "3. Scan a network", discoveryHelp: "Up to a /22 (1024 addresses) per scan, using ICMP, the chosen TCP ports and SNMP.",
    ports: "TCP ports (comma separated)", profile: "SNMP profile", none: "None", scan: "Start scan",
    jobs: "Recent scans", status: "Status", found: "found", scanned: "checked", results: "Results",
    importSelected: "Import selected", alreadyAdded: "already in inventory", noResults: "No device answered.",
    jobStatus: { queued: "Queued", running: "Running", done: "Finished", failed: "Failed" },
    schedule: "4. Check schedule", scheduleHelp: "Once enabled, the collector checks every live device at the chosen interval.",
    toMonitoring: "Enable on the Monitoring page",
    syslogTitle: "5. Forward syslog", syslogHelp: "Point the device’s syslog server at this computer’s LAN IP, then switch on “Syslog” for the device in the inventory.",
    syslogTarget: "Syslog target", syslogPort: "port", yourIp: "<computer-IP>",
    syslogBind: "By default the receiver accepts only from this computer. For LAN devices set SYSLOG_BIND=0.0.0.0 in .env and allow UDP/TCP 514 in the firewall.",
    refresh: "Refresh",
    liveChecks: "Live checks", liveEnabled: "Enable live monitoring", icmp: "Ping (ICMP)",
    tcpPorts: "TCP ports", syslogEnabled: "Accept syslog from this device", save: "Save", probe: "Check now",
    probeQueued: "Check queued. Refresh in a few seconds.",
    outOfScope: "This address is outside your approved networks. Add a network on the Connect devices page first.",
    facts: "Device facts", vendor: "Vendor", sysName: "System name", sysDescr: "Description",
    uptime: "Uptime", lastCheck: "Last check", lastLog: "Last log", latency: "Latency",
    checkOk: "OK", simulatedNote: "This is a synthetic device. Add a separate asset for real checks.",
    logsTitle: "Logs", logsIntro: "Syslog messages from your devices. Only devices with “Syslog” switched on are accepted.",
    search: "Search text", severity: "Severity", allSeverities: "All", vendorFilter: "Vendor",
    filter: "Filter", time: "Time", source: "Source", message: "Message", noLogs: "No logs yet. See Connect devices → Syslog.",
    older: "Older",
    severities: ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug"],
    saved: "Saved.", failed: "The action failed.", limited: "Too many requests. Try again in a minute.",
    codes: {
      invalid: "Invalid range. Use for example 192.168.1.0/24 (host bits must be zero).",
      too_large: "The range is too large. Use /16 or smaller.",
      reserved: "Loopback, link-local, multicast and reserved ranges are not allowed.",
      public: "Public ranges are disabled. Set LIVE_ALLOW_PUBLIC_NETWORKS=true in .env only for ranges you own.",
      outside: "The address or range is outside your approved networks.",
      discovery_too_large: "Scan at most 1024 addresses (/22) at a time.",
      community: "Enter a community for SNMP v2c.",
      v3: "SNMPv3 needs a user and auth/privacy passwords of at least 8 characters.",
      secrets: "SENTINEL_SECRET_KEY is not configured.",
      no_checks: "Choose at least one check.",
      profile: "SNMP profile not found.",
      simulated: "Live checks cannot be enabled for synthetic devices.",
      duplicate: "This value already exists.",
      ioc_private: "Use a public IP address as an indicator.",
      ioc_invalid: "Enter an IP address or a domain (for example evil.example).",
      no_ioc: "Add at least one indicator (IOC) before this scenario.",
      ai_off: "AI analysis is off. Turn it on on the AI analysis page.",
      claude_key: "ANTHROPIC_API_KEY is not configured on the server (.env).",
      claude_consent: "Tick the consent box to use Claude.",
    } as Record<string, string>,
  },
};

export const vendorKinds: Record<string, string> = {
  mikrotik: "MikroTik", cisco: "Cisco", fortinet: "Fortinet", paloalto: "Palo Alto", checkpoint: "Check Point",
  juniper: "Juniper", huawei: "Huawei", linux: "Linux", microsoft: "Windows",
};

export function relative(locale: Locale, value: string | null | undefined) {
  if (!value) return "—";
  const seconds = Math.round((Date.now() - new Date(value).getTime()) / 1000);
  const format = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
  if (Math.abs(seconds) < 60) return format.format(-seconds, "second");
  if (Math.abs(seconds) < 3600) return format.format(-Math.round(seconds / 60), "minute");
  if (Math.abs(seconds) < 86400) return format.format(-Math.round(seconds / 3600), "hour");
  return format.format(-Math.round(seconds / 86400), "day");
}

export function duration(locale: Locale, seconds: number | null | undefined) {
  if (seconds === null || seconds === undefined) return "—";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const unit = locale === "uz" ? { d: "kun", h: "soat", m: "daq" } : { d: "d", h: "h", m: "m" };
  return days ? `${days} ${unit.d} ${hours} ${unit.h}` : hours ? `${hours} ${unit.h} ${minutes} ${unit.m}` : `${minutes} ${unit.m}`;
}
