import type { Words3, WorkspaceId } from "./workspaces";

/** Subjects Nazar has no data for yet, or that live inside another page: what is missing, what to connect, where to look now. */
export type Topic = { ws: WorkspaceId; title: Words3; state: "source" | "elsewhere" | "planned"; text: Words3; need: Words3 | null; links: { href: string; label: Words3 }[] };
const connections = { href: "/connections", label: ["Ulanishlar", "Подключения", "Connections"] as Words3 };
const servers = { href: "/dashboards/tpl:servers", label: ["Serverlar", "Серверы", "Servers"] as Words3 };

export const topics: Record<string, Topic> = {
  database: { ws: "system", title: ["Database", "Базы данных", "Databases"], state: "source",
    text: ["Ma’lumotlar bazalari ulanish sifatida qo‘shiladi: ulangach, istalgan ruxsat etilgan so‘rov natijasi panelga chiqadi.", "Базы данных добавляются как подключения: затем результат любого разрешённого запроса выводится на панель.", "Databases are added as connections; the result of any permitted query can then be shown on a panel."],
    need: ["PostgreSQL, MySQL/MariaDB, ClickHouse yoki Redis uchun faqat o‘qish huquqiga ega hisob.", "Учётная запись только для чтения в PostgreSQL, MySQL/MariaDB, ClickHouse или Redis.", "A read-only account in PostgreSQL, MySQL/MariaDB, ClickHouse or Redis."], links: [connections] },
  ups: { ws: "system", title: ["UPS", "ИБП", "UPS"], state: "source",
    text: ["UPS quvvati, batareya va yuklama ma’lumoti hali yig‘ilmaydi. Qurilmaning aloqasi Qurilmalar bo‘limida tekshiriladi.", "Заряд, нагрузка и состояние батареи ИБП пока не собираются. Доступность самого устройства проверяется в разделе «Устройства».", "UPS charge, load and battery state are not collected yet. Whether the device answers is checked under Devices."],
    need: ["Prometheus uchun NUT yoki SNMP exporter; natija tashqi manba paneli orqali ko‘rsatiladi.", "Экспортёр NUT или SNMP для Prometheus; результат выводится панелью внешнего источника.", "A NUT or SNMP exporter for Prometheus; show it with an external-source panel."], links: [connections, { href: "/assets", label: ["Qurilmalar", "Устройства", "Devices"] }] },
  datacenter: { ws: "system", title: ["Data Center", "ЦОД", "Data center"], state: "source",
    text: ["Xona harorati, namlik, stoyka va elektr ta’minoti ma’lumoti hali yig‘ilmaydi.", "Температура, влажность, стойки и питание помещения пока не собираются.", "Room temperature, humidity, racks and power are not collected yet."],
    need: ["Datchiklar uchun SNMP exporter yoki DCIM tizimining REST API manzili.", "SNMP-экспортёр датчиков или REST API системы DCIM.", "An SNMP exporter for the sensors, or the REST API of a DCIM system."], links: [connections, { href: "/dashboards/tpl:hardware", label: ["Server datchiklari", "Датчики серверов", "Server sensors"] }] },
  "host-agents": { ws: "system", title: ["Agentlar", "Агенты", "Agents"], state: "elsewhere",
    text: ["Nazar o‘z agentini o‘rnatmaydi. Server ko‘rsatkichlari node_exporter orqali, qurilma aloqasi collectorlar orqali keladi.", "Nazar не устанавливает собственный агент. Показатели серверов приходят через node_exporter, доступность устройств — через коллекторы.", "Nazar installs no agent of its own. Server figures come from node_exporter, device reachability from collectors."],
    need: null, links: [servers, { href: "/collectors", label: ["Collectorlar", "Коллекторы", "Collectors"] }] },
  correlation: { ws: "blue", title: ["Correlation Rules", "Правила корреляции", "Correlation rules"], state: "elsewhere",
    text: ["Korrelyatsiya qoidalari ichki agentda ishlaydi: takroriy hujumlar 15 daqiqalik oynada birlashtiriladi va incident ochiladi. Qoidalarni interfeysdan tahrirlash hali yo‘q.", "Корреляцию выполняет встроенный агент: повторные атаки объединяются в окне 15 минут и открывается инцидент. Редактора правил пока нет.", "The built-in agent correlates: repeated attacks within 15 minutes become one incident. There is no rule editor yet."],
    need: null, links: [{ href: "/incidents", label: ["Incidentlar", "Инциденты", "Incidents"] }, { href: "/defense", label: ["Aniqlash qamrovi", "Покрытие обнаружения", "Detection coverage"] }] },
  forensics: { ws: "blue", title: ["Digital Forensics", "Цифровая криминалистика", "Digital forensics"], state: "elsewhere",
    text: ["Fayl tahlili va hodisalar qidiruvi tayyor. Disk va xotira nusxalarini tahlil qilish hali yo‘q.", "Анализ файлов и поиск по событиям готовы. Анализа образов дисков и памяти пока нет.", "File analysis and event search are ready. Disk and memory image analysis is not available yet."],
    need: null, links: [{ href: "/malware", label: ["Fayl tahlili", "Анализ файлов", "File analysis"] }, { href: "/hunting", label: ["Qidiruv", "Поиск", "Investigation"] }] },
  shifts: { ws: "blue", title: ["Shift Management", "Управление сменами", "Shift management"], state: "planned",
    text: ["Smena topshirish tayyor. Smena jadvali hali ishlab chiqilmagan.", "Передача смены готова. График смен ещё не разработан.", "Shift handover is ready. Shift schedules are not built yet."],
    need: null, links: [{ href: "/handover", label: ["Smena topshirish", "Передача смены", "Shift handover"] }, { href: "/dashboards/tpl:incidents", label: ["Incidentlar navbati", "Очередь инцидентов", "Incident queue"] }] },
  evidence: { ws: "red", title: ["Dalillar", "Доказательства", "Evidence"], state: "elsewhere",
    text: ["Topilma va pentest dalillari o‘z yozuvining ichida saqlanadi. Incident dalillari uchun Blue Team’da Dalillar markazi bor.", "Доказательства находок и пентестов хранятся внутри своих записей. Для инцидентов в Blue Team есть Центр доказательств.", "Evidence of findings and engagements is kept inside each record. For incidents Blue Team has the Evidence center."],
    need: null, links: [{ href: "/vulnerabilities", label: ["Topilmalar", "Находки", "Findings"] }, { href: "/pentest", label: ["Pentest markazi", "Центр пентестов", "Pentest center"] }, { href: "/webscan", label: ["Veb tekshiruvlar", "Веб-проверки", "Web checks"] }] },
  prompts: { ws: "ai", title: ["Prompt Management", "Управление промптами", "Prompt management"], state: "planned",
    text: ["Tizim promptlari kodda versiyalanadi va interfeysdan o‘zgartirilmaydi: shu tarzda himoya qoidalari chetlab o‘tilmaydi.", "Системные промпты версионируются в коде и не меняются из интерфейса: так нельзя обойти правила защиты.", "System prompts are versioned in code and cannot be changed here, so protection rules cannot be bypassed."],
    need: null, links: [{ href: "/ai-shield", label: ["AI Firewall", "AI Firewall", "AI Firewall"] }] },
  gpu: { ws: "ai", title: ["GPU Monitoring", "Мониторинг GPU", "GPU monitoring"], state: "source",
    text: ["GPU yuklamasi, VRAM va harorati Prometheus’dan o‘qiladi. Exporter ulangach, panellar o‘zi to‘ladi.", "Загрузка GPU, VRAM и температура читаются из Prometheus. После подключения экспортёра панели заполнятся сами.", "GPU load, VRAM and temperature are read from Prometheus. The panels fill in once the exporter is connected."],
    need: ["GPU serverida NVIDIA DCGM exporter va Prometheus’da uning manzili.", "NVIDIA DCGM exporter на сервере с GPU и его адрес в Prometheus.", "NVIDIA DCGM exporter on the GPU server, scraped by Prometheus."], links: [{ href: "/dashboards/tpl:ai-resources", label: ["Resurslar paneli", "Панель ресурсов", "Resources dashboard"] }] },
  "ai-audit": { ws: "ai", title: ["AI Audit", "Аудит AI", "AI audit"], state: "elsewhere",
    text: ["Har bir AI so‘rovi kim, qaysi model va qanday natija bilan yoziladi; matnning o‘zi saqlanmaydi.", "Каждый запрос к AI записывается: кто, какая модель и результат; сам текст не хранится.", "Every AI request is recorded with who, which model and the outcome; the text itself is not stored."],
    need: null, links: [{ href: "/discover?ds=ai_requests", label: ["So‘rovlar jurnali", "Журнал запросов", "Request log"] }, { href: "/ai-defense/events", label: ["AI tahdidlari", "Угрозы AI", "AI threats"] }] },
};
