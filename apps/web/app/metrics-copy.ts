import type { Locale } from "./messages";

const en = {
  title: "Servers · real metrics", source: "Prometheus · live",
  states: { healthy: "Healthy", warning: "Warning", critical: "Critical", down: "Not responding" },
  reasons: { unreachable: "no answer to Prometheus", cpu: "CPU high", memory: "memory high", disk: "disk almost full" },
  cols: { server: "Server", state: "State", cpu: "CPU", memory: "RAM", disk: "Disk", load: "Load", uptime: "Up for" },
  notConfigured: "Real metrics are not connected. An administrator starts Prometheus with the metrics profile and sets PROMETHEUS_URL (docs/METRICS.md). Until then the monitoring above is a simulation.",
  notShared: "Prometheus is connected but not shared with your organization.",
  unreachable: "Prometheus does not answer right now: no current server data.",
  empty: "Prometheus has no servers to scrape yet. Add them in infra/prometheus/prometheus.yml.",
  noValue: "no data", days: "d", hours: "h", cores: "cores",
};
type Copy = typeof en;

const uz: Copy = {
  title: "Serverlar · haqiqiy ko‘rsatkichlar", source: "Prometheus · jonli",
  states: { healthy: "Sog‘lom", warning: "Ogohlantirish", critical: "Kritik", down: "Javob bermayapti" },
  reasons: { unreachable: "Prometheus’ga javob yo‘q", cpu: "CPU yuqori", memory: "xotira yuqori", disk: "disk deyarli to‘la" },
  cols: { server: "Server", state: "Holat", cpu: "CPU", memory: "RAM", disk: "Disk", load: "Yuklama", uptime: "Ishlash vaqti" },
  notConfigured: "Haqiqiy ko‘rsatkichlar ulanmagan. Administrator Prometheus’ni metrics profili bilan ishga tushirib, PROMETHEUS_URL ni sozlaydi (docs/METRICS.md). Ungacha yuqoridagi monitoring simulyatsiya.",
  notShared: "Prometheus ulangan, lekin tashkilotingiz uchun ochilmagan.",
  unreachable: "Prometheus hozir javob bermayapti: serverlar bo‘yicha joriy ma’lumot yo‘q.",
  empty: "Prometheus’da hali kuzatiladigan server yo‘q. Ularni infra/prometheus/prometheus.yml faylida qo‘shing.",
  noValue: "ma’lumot yo‘q", days: "kun", hours: "soat", cores: "yadro",
};

const ru: Copy = {
  title: "Серверы · реальные показатели", source: "Prometheus · живые",
  states: { healthy: "Норма", warning: "Предупреждение", critical: "Критично", down: "Не отвечает" },
  reasons: { unreachable: "нет ответа Prometheus", cpu: "высокая загрузка CPU", memory: "мало памяти", disk: "диск почти заполнен" },
  cols: { server: "Сервер", state: "Состояние", cpu: "CPU", memory: "RAM", disk: "Диск", load: "Нагрузка", uptime: "Работает" },
  notConfigured: "Реальные показатели не подключены. Администратор запускает Prometheus с профилем metrics и задаёт PROMETHEUS_URL (docs/METRICS.md). До этого мониторинг выше — симуляция.",
  notShared: "Prometheus подключён, но не открыт для вашей организации.",
  unreachable: "Prometheus сейчас не отвечает: текущих данных по серверам нет.",
  empty: "В Prometheus пока нет серверов для опроса. Добавьте их в infra/prometheus/prometheus.yml.",
  noValue: "нет данных", days: "д", hours: "ч", cores: "ядер",
};

export const metricsCopy: Record<Locale, Copy> = { uz, ru, en };
