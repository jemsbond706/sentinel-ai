import Link from "next/link";
import { notFound } from "next/navigation";
import { AppShell } from "../../app-shell";
import { nav } from "../../live-copy";
import { isLocale } from "../../messages";

type Item = { name: string; how: { uz: string; en: string } };
type Group = { title: { uz: string; en: string }; state: "ready" | "next" | "later"; items: Item[] };

const groups: Group[] = [
  {
    title: { uz: "Hozir ishlaydi", en: "Works today" },
    state: "ready",
    items: [
      { name: "Ping (ICMP)", how: { uz: "Har qanday IP qurilma: tirikligi va kechikishi.", en: "Any IP device: liveness and latency." } },
      { name: "TCP port", how: { uz: "Servis ochiqligini tekshirish: SSH 22, HTTPS 443, RDP 3389, Winbox 8291, MySQL 3306…", en: "Service availability: SSH 22, HTTPS 443, RDP 3389, Winbox 8291, MySQL 3306…" } },
      { name: "SNMP v2c / v3", how: { uz: "Nom, model/OS, uptime va ishlab chiqaruvchini avtomatik aniqlash.", en: "Name, model/OS, uptime and vendor detection." } },
      { name: "Syslog UDP/TCP", how: { uz: "FortiGate, Palo Alto, Check Point, Cisco, MikroTik, Linux, CEF formatlari ajratiladi.", en: "FortiGate, Palo Alto, Check Point, Cisco, MikroTik, Linux and CEF are parsed." } },
      { name: "Discovery", how: { uz: "Ruxsat etilgan diapazonni skanerlash va bir bosishda import.", en: "Scan approved ranges and import in one click." } },
    ],
  },
  {
    title: { uz: "Keyingi bosqich uchun tavsiya", en: "Recommended next" },
    state: "next",
    items: [
      { name: "Telegram / e-mail", how: { uz: "Alert ochilganda va yopilganda xabar yuborish — O‘zbekistonda eng qulay kanal Telegram bot.", en: "Notify on alert open/close — a Telegram bot is the most practical channel locally." } },
      { name: "SNMP metrikalar", how: { uz: "CPU, RAM, interfeys trafigi (IF-MIB), disk — grafiklar va chegaraviy alertlar.", en: "CPU, RAM, interface traffic (IF-MIB), disk — charts and threshold alerts." } },
      { name: "LLDP / CDP topologiya", how: { uz: "Kommutatorlardan qo‘shnilarni o‘qib, haqiqiy ulanishlarni chizish.", en: "Read neighbours from switches to draw real links." } },
      { name: "Log qoidalari", how: { uz: "Masalan: 5 daqiqada 10 ta muvaffaqiyatsiz login → alert; FortiGate “deny” portlashi.", en: "E.g. 10 failed logins in 5 minutes → alert; FortiGate deny bursts." } },
      { name: "HTTP/HTTPS va SSL", how: { uz: "Sayt javob kodi, javob vaqti, sertifikat tugash muddati.", en: "Status code, response time and certificate expiry." } },
    ],
  },
  {
    title: { uz: "Keyinroq ulash mumkin", en: "Later integrations" },
    state: "later",
    items: [
      { name: "Wazuh", how: { uz: "Endpoint xavfsizligi (EDR/HIDS) alertlarini API orqali olish.", en: "Pull endpoint (HIDS) alerts through its API." } },
      { name: "Zabbix", how: { uz: "Mavjud Zabbix’dagi host va muammolarni import qilish.", en: "Import hosts and problems from an existing Zabbix." } },
      { name: "FortiAnalyzer / Panorama / SmartConsole API", how: { uz: "Markaziy boshqaruvdan siyosat va tahdid ma’lumotlari.", en: "Policies and threat data from central managers." } },
      { name: "NetFlow / sFlow / IPFIX", how: { uz: "Kim qancha trafik ishlatayotganini ko‘rish.", en: "See who uses how much traffic." } },
      { name: "VMware vCenter / Proxmox", how: { uz: "Virtual mashinalar inventari va holati.", en: "Virtual machine inventory and health." } },
      { name: "Hikvision / Dahua NVR", how: { uz: "Kameralar va NVR’lar onlayn holati (Ping + ONVIF/HTTP).", en: "Camera and NVR online status (Ping + ONVIF/HTTP)." } },
      { name: "1C, UPS (APC), printerlar", how: { uz: "SNMP orqali UPS batareyasi va printer holati.", en: "UPS battery and printer status via SNMP." } },
      { name: "AI Gateway (Ollama)", how: { uz: "Alert va loglarni o‘zbek tilida tushuntirish — lokal model bilan, ma’lumot tashqariga chiqmaydi.", en: "Explain alerts and logs locally with Ollama — data stays on-site." } },
    ],
  },
];

export default async function Integrations({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const badge = {
    ready: locale === "uz" ? "Tayyor" : "Ready",
    next: locale === "uz" ? "Tavsiya" : "Next",
    later: locale === "uz" ? "Reja" : "Planned",
  };
  return (
    <AppShell locale={locale} area="integrations" title={nav[locale].integrations}
      intro={locale === "uz"
        ? "Qaysi tizimlar ulanadi va loyihani qanday rivojlantirish mumkin."
        : "What connects today and how the platform can grow."}>
      {groups.map((group) => (
        <section key={group.state} className="integration-group" aria-labelledby={`group-${group.state}`}>
          <h2 id={`group-${group.state}`}>{group.title[locale]}</h2>
          <ul className="cards" role="list">
            {group.items.map((item) => (
              <li key={item.name} className="panel card">
                <div className="card-head"><strong>{item.name}</strong><span className={`tag ${group.state}`}>{badge[group.state]}</span></div>
                <p className="muted">{item.how[locale]}</p>
              </li>
            ))}
          </ul>
        </section>
      ))}
      <p className="muted"><Link href={`/${locale}/connect`}>{nav[locale].connect} →</Link></p>
    </AppShell>
  );
}
