import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../../messages";
import { formatWhen } from "../../../secops-ui";
import { currentSession, inventoryRequest } from "../../../session";
import { RefreshPentagi } from "../../../pentagi-refresh";

const copy = {
  uz: {
    intro: "Alohida PentAGI laboratoriyasidagi sessiyalarni kuzatish.",
    scope: "NAZAR faqat sessiya holatlarini o‘qiydi. Sinovlar laboratoriyada, tasdiqlangan scope bo‘yicha alohida boshqariladi.",
    refresh: "Yangilash", scopeLink: "Sinov doirasi", reports: "Pentest hisobotlari",
    sessions: "Sessiyalar", shown: "Ko‘rsatilgan", empty: "Sessiyalar yo‘q.",
    id: "ID", state: "Holat", created: "Yaratilgan", updated: "Yangilangan",
    status: {
      connected: "Ulangan", not_configured: "Ulanish sozlanmagan",
      configuration_error: "Sozlamalarni administrator tekshirishi kerak",
      auth_failed: "PentAGI ruxsat bermadi", unavailable: "Ulanish mavjud emas",
      rate_limited: "Bir necha soniyadan keyin yangilang", invalid_response: "API javobi mos kelmadi",
      denied: "Kirishga ruxsat yo‘q",
    },
    states: { created: "Yaratilgan", running: "Jarayonda", waiting: "Kutilmoqda", finished: "Yakunlangan", failed: "Xatolik" },
  },
  ru: {
    intro: "Мониторинг сессий отдельной лаборатории PentAGI.",
    scope: "NAZAR только читает статусы. Тестирование выполняется отдельно в лаборатории в согласованных границах.",
    refresh: "Обновить", scopeLink: "Границы тестирования", reports: "Отчёты пентеста",
    sessions: "Сессии", shown: "Показано", empty: "Сессий нет.",
    id: "ID", state: "Статус", created: "Создана", updated: "Обновлена",
    status: {
      connected: "Подключено", not_configured: "Подключение не настроено",
      configuration_error: "Администратору необходимо проверить настройки",
      auth_failed: "PentAGI отказал в доступе", unavailable: "Подключение недоступно",
      rate_limited: "Обновите через несколько секунд", invalid_response: "Несовместимый ответ API",
      denied: "Доступ запрещён",
    },
    states: { created: "Создана", running: "Выполняется", waiting: "Ожидает", finished: "Завершена", failed: "Ошибка" },
  },
  en: {
    intro: "Monitor sessions in a separate PentAGI lab.",
    scope: "NAZAR reads session status only. Tests are managed separately in the lab within approved scope.",
    refresh: "Refresh", scopeLink: "Test scope", reports: "Pentest reports",
    sessions: "Sessions", shown: "Showing", empty: "No sessions.",
    id: "ID", state: "Status", created: "Created", updated: "Updated",
    status: {
      connected: "Connected", not_configured: "Connection not configured",
      configuration_error: "Administrator must check configuration",
      auth_failed: "PentAGI denied access", unavailable: "Connection unavailable",
      rate_limited: "Refresh in a few seconds", invalid_response: "Incompatible API response",
      denied: "Access denied",
    },
    states: { created: "Created", running: "Running", waiting: "Waiting", finished: "Finished", failed: "Failed" },
  },
};

type Status = keyof typeof copy.en.status;
type Flow = { id: string; status: keyof typeof copy.en.states; created_at: string | null; updated_at: string | null };
type Overview = { status: Status; flows: Flow[]; total: number | null };

export default async function Pentagi({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const session = await currentSession();
  if (!session?.username) redirect(`/${locale}/sign-in`);
  const t = copy[locale];
  const response = await inventoryRequest("/pentagi", {}, 10000);
  const data: Overview | null = response?.ok ? await response.json() : null;
  const code = data?.status ?? (response?.status === 403 ? "denied" : "unavailable");
  const connected = code === "connected";
  const when = formatWhen(locale);
  return (
    <div className="inventory">
      <header className="page-head">
        <div><h1>PentAGI</h1><p className="muted">{t.intro}</p></div>
        <RefreshPentagi label={t.refresh} />
      </header>
      <section className="panel inventory-panel">
        <p role="status"><span className={`chip tone-${connected ? "ok" : "high"}`}>{t.status[code]}</span></p>
        <p className="small muted">{t.scope}</p>
        <p><Link href={`/${locale}/scope`}>{t.scopeLink}</Link> · <Link href={`/${locale}/pentest`}>{t.reports}</Link></p>
      </section>
      {connected && data && (
        <section className="panel inventory-panel" aria-labelledby="pentagi-sessions">
          <h2 id="pentagi-sessions">{t.sessions} <span className="count">{data.total}</span></h2>
          {data.flows.length === 0 ? <p className="muted">{t.empty}</p> : <>
            <p className="muted small">{t.shown}: {data.flows.length}/{data.total}</p>
            <div className="table-wrap"><table className="sec-table stack-mobile">
              <thead><tr><th scope="col">{t.id}</th><th scope="col">{t.state}</th><th scope="col">{t.created}</th><th scope="col">{t.updated}</th></tr></thead>
              <tbody>{data.flows.map(flow => (
                <tr key={flow.id}><td data-label={t.id}>{flow.id}</td>
                  <td data-label={t.state}>{t.states[flow.status]}</td>
                  <td data-label={t.created}>{flow.created_at ? when(flow.created_at) : "—"}</td>
                  <td data-label={t.updated}>{flow.updated_at ? when(flow.updated_at) : "—"}</td></tr>
              ))}</tbody>
            </table></div>
          </>}
        </section>
      )}
    </div>
  );
}
