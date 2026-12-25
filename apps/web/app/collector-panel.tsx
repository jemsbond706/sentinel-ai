import { collectorVersion, retiredTargets } from "./monitoring/model";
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
    retire: "Inventarda yo‘q quyidagi nishonlarni sozlamalardan olib tashlashni tasdiqlayman. Boshqa nishon bo‘lmasa, collectorni o‘chiring.",
    partial: "Collector javobining bir qismi o‘qilmadi. Mavjud sozlamalar o‘chib ketmasligi uchun tahrirlash o‘chirilgan.",
  },
  ru: {
    title: "Коллектор · Симуляция", disabled: "Коллектор выключен", optIn: "Включить синтетический коллектор",
    waiting: "Ожидание проверки", up: "Доступно", down: "Недоступно", timeout: "Истекло время проверки",
    skip: "Не разрешено", save: "Сохранить настройки коллектора", loading: "Загрузка…",
    empty: "Сначала импортируйте синтетические устройства в реестр.", last: "Последняя проверка",
    scheduled: "Также должно быть включено расписание мониторинга.",
    retire: "Подтверждаю удаление из настроек следующих целей, отсутствующих в реестре. Если других целей нет, отключите коллектор.",
    partial: "Часть ответа коллектора не прочитана. Редактирование отключено, чтобы не стереть существующие настройки.",
  },
  en: {
    title: "Collector · Simulation", disabled: "Collector disabled", optIn: "Enable the synthetic collector",
    waiting: "Waiting for a check", up: "Reachable", down: "Unreachable", timeout: "Check timed out",
    skip: "Not allowed", save: "Save collector settings", loading: "Loading…",
    empty: "Import synthetic devices into the inventory first.", last: "Last check",
    scheduled: "The monitoring schedule must also be enabled.",
    retire: "Remove these targets missing from inventory when saving. Disable the collector if no targets remain.",
    partial: "Part of the collector answer could not be read. Editing is off so that existing settings are not erased.",
  },
};

/**
 * `editable` lets the page be stricter than the collector's own role (Monitoring requires `/monitoring` to
 * confirm the administrator as well, and a completely read configuration); it can never make a viewer's panel
 * editable. `partial` says that some rows of the answer could not be read: saving would replace the whole
 * configuration with the readable part only, so such a panel is always read-only.
 */
export function CollectorPanel({ scope, locale, collector, time, scheduled, editable: allowed = true, partial = false }: {
  scope: string | null; locale: Locale; collector: Collector; time: (value: string | null) => string; scheduled: boolean;
  editable?: boolean; partial?: boolean;
}) {
  const t = copy[locale];
  const editable = collector.role === "admin" && allowed && !partial;
  const retired = retiredTargets(collector);
  const devices = (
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
  );
  return (
    <section className="panel inventory-panel" data-editable={editable} data-partial={partial}>
      <h2>{t.title}</h2>
      {partial && <p className="small" role="status" data-testid="collector-partial">{t.partial}</p>}
      <p>{collector.enabled ? t.optIn : t.disabled}</p>
      {collector.enabled && !scheduled && <p>{t.scheduled}</p>}
      {!collector.devices.length && <p>{t.empty}</p>}
      {/* A read-only panel has no form at all, so there is nothing that could be submitted. */}
      {editable ? (
        <form action={saveCollector.bind(null, locale, scope, collectorVersion(collector))}>
          <label className="monitoring-toggle"><input type="checkbox" name="enabled" defaultChecked={collector.enabled} /> {t.optIn}</label>
          {devices}
          {retired.length > 0 && <label className="monitoring-toggle">
            <input type="checkbox" name="confirmRetired" required />
            <span>{t.retire} {retired.map((row) => row.address + " (" + row.protocol.toUpperCase() + ")").join(", ")}</span>
          </label>}
          <Submit label={t.save} pending={t.loading} />
        </form>
      ) : devices}
    </section>
  );
}
