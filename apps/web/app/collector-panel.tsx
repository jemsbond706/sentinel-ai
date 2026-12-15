import { saveCollector } from "./monitoring-actions";
import type { Locale } from "./messages";
import { Submit } from "./submit";

type Protocol = "icmp" | "snmpv3";
export type Collector = {
  enabled: boolean;
  role: "admin" | "viewer";
  targets: { address: string; protocol: Protocol }[];
  devices: { name: string; address: string; protocol: Protocol | null; observed_at: string | null;
    reachable: boolean | null; error: "unreachable" | "timeout" | null }[];
};

const copy = {
  uz: {
    title: "Collector · Simulyatsiya", disabled: "Collector o‘chirilgan", optIn: "Sintetik collectorga ruxsat beraman",
    waiting: "Tekshiruv kutilmoqda", up: "Ishlayapti", down: "Javob bermayapti", timeout: "Vaqt chegarasi oshdi",
    skip: "Ruxsat berilmagan", save: "Collector sozlamalarini saqlash", loading: "Yuklanmoqda…",
    empty: "Avval inventarga sintetik qurilmalarni import qiling.", last: "So‘nggi tekshiruv",
    scheduled: "Ishga tushishi uchun kuzatuv jadvali ham yoqilgan bo‘lishi kerak.",
  },
  ru: {
    title: "Коллектор · Симуляция", disabled: "Коллектор выключен", optIn: "Включить синтетический коллектор",
    waiting: "Ожидание проверки", up: "Доступно", down: "Недоступно", timeout: "Истекло время проверки",
    skip: "Не разрешено", save: "Сохранить настройки коллектора", loading: "Загрузка…",
    empty: "Сначала импортируйте синтетические устройства в реестр.", last: "Последняя проверка",
    scheduled: "Также должно быть включено расписание мониторинга.",
  },
  en: {
    title: "Collector · Simulation", disabled: "Collector disabled", optIn: "Enable the synthetic collector",
    waiting: "Waiting for a check", up: "Reachable", down: "Unreachable", timeout: "Check timed out",
    skip: "Not allowed", save: "Save collector settings", loading: "Loading…",
    empty: "Import synthetic devices into the inventory first.", last: "Last check",
    scheduled: "The monitoring schedule must also be enabled.",
  },
};

export function CollectorPanel({ locale, collector, time, scheduled }: {
  locale: Locale; collector: Collector; time: (value: string | null) => string; scheduled: boolean;
}) {
  const t = copy[locale];
  const editable = collector.role === "admin";
  return (
    <section className="panel inventory-panel">
      <h2>{t.title}</h2>
      <p>{collector.enabled ? t.optIn : t.disabled}</p>
      {collector.enabled && !scheduled && <p>{t.scheduled}</p>}
      {!collector.devices.length && <p>{t.empty}</p>}
      <form action={saveCollector.bind(null, locale)}>
        {editable && <label className="monitoring-toggle"><input type="checkbox" name="enabled" defaultChecked={collector.enabled} /> {t.optIn}</label>}
        <ul className="device-list" role="list">
          {collector.devices.map(device => {
            const selected = collector.targets.find(target => target.address === device.address);
            return <li key={device.address}>
              <div><strong>{device.name}</strong><br /><code>{device.address}</code></div>
              <span>{device.error === "timeout" ? t.timeout : device.reachable === null ? t.waiting : device.reachable ? t.up : t.down}</span>
              <span>{t.last} · {time(device.observed_at)}{device.protocol && <><br />{device.protocol.toUpperCase()}</>}</span>
              {editable
                ? <div><label htmlFor={`collector-${device.address}`}>{device.name}</label>
                  <select id={`collector-${device.address}`} name={`target:${device.address}`} defaultValue={selected?.protocol ?? ""}>
                    <option value="">{t.skip}</option><option value="icmp">ICMP</option><option value="snmpv3">SNMPv3 authPriv</option>
                  </select></div>
                : <span>{selected?.protocol.toUpperCase() ?? t.skip}</span>}
            </li>;
          })}
        </ul>
        {editable && <Submit label={t.save} pending={t.loading} />}
      </form>
    </section>
  );
}
