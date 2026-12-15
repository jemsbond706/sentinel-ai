export const kinds = ["server", "router", "switch", "firewall", "vm", "other"] as const;
export type Kind = (typeof kinds)[number];
export type Asset = {
  id: string; name: string; address: string; kind: Kind; reachable: boolean | null; simulated: boolean;
  live?: boolean; vendor?: string | null;
};
export type CheckDetail = {
  icmp: { ok: boolean; latency_ms: number | null; error: string | null } | null;
  tcp: { port: number; ok: boolean; latency_ms: number | null; error: string | null }[];
  snmp: { ok: boolean; error: string | null; latency_ms: number | null } | null;
};
export type Sample = {
  observed_at: string; reachable: boolean; latency_ms: number | null; scheduled?: boolean;
  collector_protocol?: string | null; collector_error?: string | null; detail?: CheckDetail | null;
};
export type Network = { nodes: Asset[]; links: { source: string; target: string }[] };

export const inventoryCopy = {
  uz: {
    title: "Qurilmalar inventari", topology: "Tarmoq topologiyasi", back: "Umumiy ko‘rinish",
    intro: "Barcha qurilmalar: real va sintetik. Qurilmani tanlab, real tekshiruvlarni sozlang.",
    topologyIntro: "Qurilmalar roli bo‘yicha joylashtirilgan. Tasdiqlangan ulanishlar chiziq bilan ko‘rsatiladi.",
    live: "Real", synthetic: "Sintetik", legendKnown: "Tasdiqlangan ulanish",
    tiers: { edge: "Chegara: router va firewall", core: "Tarmoq yadrosi: kommutatorlar", hosts: "Serverlar va boshqa qurilmalar" },
    open: "Batafsil", all2: "Hammasi",
    demo: "Discovery, topologiya va monitoring natijalari simulyatsiya qilingan.",
    unavailable: "Inventar mavjud emas. Mahalliy hisobingizga tashkilot a’zoligi kerak yoki servis vaqtincha ishlamayapti.",
    empty: "Qurilma topilmadi.", name: "Nomi", address: "IP manzili", kind: "Turi", status: "Holati",
    kinds: { server: "Server", router: "Marshrutizator", switch: "Kommutator", firewall: "Tarmoq ekrani", vm: "Virtual mashina", other: "Boshqa" },
    all: "Barchasi", search: "Qidiruv", filter: "Filtrlash", add: "Qurilma qo‘shish",
    save: "Saqlash", delete: "O‘chirish", confirm: "O‘chirishni tasdiqlayman",
    up: "Ishlayapti", down: "Javob bermayapti", unknown: "Noma’lum", history: "Monitoring tarixi",
    noHistory: "Hali kuzatuvlar yo‘q.", alerts: "Ogohlantirishlar", noAlerts: "Bu sahifada faol ogohlantirish yo‘q.",
    cidr: "Ruxsat etilgan CIDR", discovery: "Simulyatsiya qilingan discovery",
    dry: "Oldindan ko‘rish", run: "Import va namuna olish", previous: "Oldingi", next: "Keyingi",
    select: "Tafsilot uchun qurilmani tanlang.", links: "Ulangan qurilmalar", saved: "O‘zgarish saqlandi.",
    error: "Amal bajarilmadi. Qiymatlar, ruxsat yoki CIDR chegarasini tekshiring.",
    limited: "Urinishlar chegarasi. Birozdan keyin qayta urinib ko‘ring.",
    result: "Topilgan sintetik qurilmalar", audit: "Discovery tarixi", actor: "Akkaunt",
    outcomes: { preview: "Oldindan ko‘rildi", imported: "Import bajarildi", denied: "Rad etildi", limited: "Limitga yetdi", unavailable: "Servis mavjud emas" },
  },
  en: {
    title: "Asset inventory", topology: "Network topology", back: "Overview",
    intro: "Every asset, live and synthetic. Select one to configure live checks.",
    topologyIntro: "Devices are placed by role. Confirmed connections are drawn as lines.",
    live: "Live", synthetic: "Synthetic", legendKnown: "Confirmed link",
    tiers: { edge: "Edge: routers and firewalls", core: "Core: switches", hosts: "Servers and other devices" },
    open: "Details", all2: "All",
    demo: "Discovery, topology and monitoring results are simulated.",
    unavailable: "Inventory is unavailable. Your local account needs organization membership or the service is temporarily unavailable.",
    empty: "No assets found.", name: "Name", address: "IP address", kind: "Type", status: "Status",
    kinds: { server: "Server", router: "Router", switch: "Switch", firewall: "Firewall", vm: "Virtual machine", other: "Other" },
    all: "All", search: "Search", filter: "Apply filters", add: "Add asset",
    save: "Save", delete: "Delete", confirm: "Confirm deletion",
    up: "Reachable", down: "Unreachable", unknown: "Unknown", history: "Monitoring history",
    noHistory: "No observations yet.", alerts: "Alerts", noAlerts: "No active alerts on this page.",
    cidr: "Allowed CIDR", discovery: "Simulated discovery",
    dry: "Preview", run: "Import and sample", previous: "Previous", next: "Next",
    select: "Select a device to see details.", links: "Connected devices", saved: "Changes saved.",
    error: "The action failed. Check your values, permissions or allowed CIDR.",
    limited: "Rate limit reached. Try again shortly.",
    result: "Matching synthetic devices", audit: "Discovery history", actor: "Account",
    outcomes: { preview: "Previewed", imported: "Imported", denied: "Denied", limited: "Rate limited", unavailable: "Unavailable" },
  },
};

export function status(reachable: boolean | null) {
  return reachable === null ? "unknown" : reachable ? "up" : "down";
}
