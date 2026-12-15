import type { Locale } from "./messages";
import type { NavId } from "./shell/nav";

/** Modules that have a page but no implementation yet. Each is shown as an honest roadmap card, never as working software. */
export const roadmapModules = ["dashboards", "configs", "siem", "hunting", "pentest", "aiShield", "learning", "lab", "agents"] as const;
export type RoadmapModule = (typeof roadmapModules)[number];

/** URL segment of every module page; also used by navigation. */
export const modulePaths: Record<RoadmapModule | "incidents" | "vulns" | "playbooks" | "mitre" | "syslog", string> = {
  dashboards: "dashboards", syslog: "syslog", configs: "configs", siem: "siem", hunting: "hunting", pentest: "pentest",
  aiShield: "ai-shield", learning: "learning", lab: "lab", agents: "agents",
  incidents: "incidents", vulns: "vulnerabilities", playbooks: "playbooks", mitre: "mitre",
};

export const moduleBySegment = (segment: string): RoadmapModule | null =>
  roadmapModules.find((id) => modulePaths[id] === segment) ?? null;

/** Live modules a roadmap page links to, so the user can see what already exists. */
export const related: Record<RoadmapModule, NavId[]> = {
  dashboards: ["overview", "monitoring", "logs"],
  configs: ["assets", "logs"],
  siem: ["syslog", "logs", "incidents", "mitre"],
  hunting: ["syslog", "logs", "assets", "incidents"],
  pentest: ["scope", "vulns", "assets"],
  aiShield: ["knowledge", "aiModels", "logs"],
  learning: ["knowledge", "aiModels"],
  lab: ["scope"],
  agents: ["aiModels", "knowledge", "scope"],
};

type Entry = { summary: string; will: string[]; needs: string[]; guard: string[] };

const en: Record<RoadmapModule, Entry> = {
  dashboards: {
    summary: "Build your own dashboards from the widgets that already exist on the overview pages.",
    will: ["Pick, order and resize widgets per user", "Share a layout with the organization", "Every widget keeps its Live / Synthetic / Not collected label"],
    needs: ["A saved-layout table per user and organization"],
    guard: ["Widgets read only data the signed-in role may see", "No widget may show invented numbers"],
  },
  configs: {
    summary: "Keep a history of device configurations and see exactly what changed between two versions.",
    will: ["Upload or paste a configuration per asset", "Side-by-side difference between versions", "Passwords, keys and SNMP communities are masked before storage"],
    needs: ["Configuration snapshots table", "Later: read-only backup over SSH with a stored credential and an approved scope"],
    guard: ["Nazar never pushes a configuration to a device", "Secrets are masked before they are saved, not only when shown"],
  },
  siem: {
    summary: "Correlate events from syslog, the activity log and monitoring into alerts and incidents.",
    will: ["Deterministic correlation rules (count, sequence, threshold)", "Each rule mapped to MITRE ATT&CK techniques", "A matching rule opens an incident with the evidence attached"],
    needs: ["The Syslog receiver (available now)", "A normalized event store with retention"],
    guard: ["Rules only raise alerts; they never block traffic or change devices", "AI summaries are labelled as drafts"],
  },
  hunting: {
    summary: "Search across logs, assets, incidents and vulnerabilities with saved, reviewable queries.",
    will: ["Structured query builder (field, operator, value)", "Saved hunts with owner and last result count", "Turn a hunt result into an incident"],
    needs: ["The SIEM event store for log-wide searches"],
    guard: ["Read-only: a hunt can never modify data", "Results are limited to the user's own organization"],
  },
  pentest: {
    summary: "Run authorized, non-destructive security assessments and track their findings.",
    will: ["Assessments bound to an approved Scope Manager authorization", "Low-risk adapters first: testssl.sh, Trivy, Semgrep, Gitleaks", "Findings flow into the Vulnerabilities register"],
    needs: ["The isolated Security Lab, to verify each adapter before use", "An assessment worker with per-run network isolation"],
    guard: ["Every target passes the scope check before any tool starts", "No exploitation, credential attacks, persistence or lateral movement", "Intrusive checks need a separate approval for each run"],
  },
  aiShield: {
    summary: "Inventory the AI applications you use and check prompts for sensitive data before they leave.",
    will: ["Register AI apps, providers and the data classes they may receive", "DLP detectors: card numbers, IBAN, keys, personal IDs, with block / redact / alert per policy", "Prompt-injection screening based on the Knowledge Center rules"],
    needs: ["A policy table per organization", "Later: an inline proxy in front of external AI providers"],
    guard: ["Detection is deterministic and explains which rule fired", "The Shield never claims complete prevention"],
  },
  learning: {
    summary: "Keep the knowledge base current from approved sources, with evaluation before anything goes live.",
    will: ["Register approved sources with a schedule and integrity check", "Candidate knowledge versions evaluated against your question sets", "Promotion by an administrator, with one-click rollback"],
    needs: ["Evaluation sets", "A worker that fetches only approved sources"],
    guard: ["Nothing is promoted automatically", "No changes to code, policies, permissions or model weights"],
  },
  lab: {
    summary: "An isolated laboratory with intentionally vulnerable applications for safe practice and tool verification.",
    will: ["Separate Compose project and network with no route to production", "Pinned images such as OWASP Juice Shop and DVWA", "Lab verification records for every assessment adapter"],
    needs: ["Disk space and an explicit decision to start the lab"],
    guard: ["The lab network cannot reach the data network or the internet", "Lab targets never count as authorization for real systems"],
  },
  agents: {
    summary: "Specialised AI assistants (SOC analyst, network analyst, report writer) that use typed, read-only tools.",
    will: ["Agent profiles with an allowed tool list and output schema", "Tools call Nazar's own API with the user's permissions", "Change requests become proposals that a person approves"],
    needs: ["A configured AI model (Model Manager)", "The policy engine for proposals"],
    guard: ["No shell, raw network or credential access", "An agent cannot change its own permissions or policies"],
  },
};

const uz: Record<RoadmapModule, Entry> = {
  dashboards: {
    summary: "Bosh sahifadagi mavjud vidjetlardan o‘zingizga mos panel yig‘ing.",
    will: ["Har bir foydalanuvchi vidjetlarni tanlaydi, tartiblaydi va o‘lchamini o‘zgartiradi", "Panelni tashkilot bilan ulashish", "Har bir vidjet Jonli / Sintetik / Yig‘ilmagan belgisini saqlaydi"],
    needs: ["Foydalanuvchi va tashkilot uchun saqlangan panel jadvali"],
    guard: ["Vidjetlar faqat joriy rol ko‘rishi mumkin bo‘lgan ma’lumotni o‘qiydi", "Hech bir vidjet o‘ylab topilgan raqam ko‘rsatmaydi"],
  },
  configs: {
    summary: "Qurilma konfiguratsiyalari tarixini saqlash va ikki versiya orasida nima o‘zgarganini aniq ko‘rish.",
    will: ["Har bir aktiv uchun konfiguratsiyani yuklash yoki joylash", "Versiyalar orasidagi farqni yonma-yon ko‘rish", "Parollar, kalitlar va SNMP community saqlashdan oldin yashiriladi"],
    needs: ["Konfiguratsiya nusxalari jadvali", "Keyinroq: saqlangan kirish ma’lumoti va tasdiqlangan doira bilan SSH orqali faqat o‘qish"],
    guard: ["Nazar hech qachon qurilmaga konfiguratsiya yubormaydi", "Maxfiy qiymatlar ko‘rsatishda emas, saqlashdan oldin yashiriladi"],
  },
  siem: {
    summary: "Syslog, faoliyat logi va monitoring hodisalarini bog‘lab, alert va incidentlarga aylantirish.",
    will: ["Aniq korrelyatsiya qoidalari (soni, ketma-ketlik, chegara)", "Har bir qoida MITRE ATT&CK texnikalariga bog‘langan", "Mos kelgan qoida dalillari bilan incident ochadi"],
    needs: ["Syslog qabul qiluvchi (endi mavjud)", "Saqlash muddati belgilangan, normallashtirilgan hodisalar ombori"],
    guard: ["Qoidalar faqat alert chiqaradi; trafikni bloklamaydi va qurilmani o‘zgartirmaydi", "AI xulosalari qoralama deb belgilanadi"],
  },
  hunting: {
    summary: "Loglar, aktivlar, incidentlar va zaifliklar bo‘ylab saqlanadigan, tekshiriladigan so‘rovlar bilan qidirish.",
    will: ["Tuzilgan so‘rov yaratuvchi (maydon, operator, qiymat)", "Egasi va oxirgi natija soni bilan saqlangan qidiruvlar", "Qidiruv natijasidan incident yaratish"],
    needs: ["Butun loglar bo‘ylab qidirish uchun SIEM hodisalar ombori"],
    guard: ["Faqat o‘qish: qidiruv hech qachon ma’lumotni o‘zgartirmaydi", "Natijalar faqat foydalanuvchining o‘z tashkiloti bilan cheklanadi"],
  },
  pentest: {
    summary: "Ruxsat berilgan, buzmaydigan xavfsizlik tekshiruvlarini o‘tkazish va topilmalarni kuzatish.",
    will: ["Tekshiruvlar Ruxsat doirasidagi tasdiqlangan ruxsatga bog‘lanadi", "Avval kam xavfli vositalar: testssl.sh, Trivy, Semgrep, Gitleaks", "Topilmalar Zaifliklar reyestriga tushadi"],
    needs: ["Har bir vositani ishlatishdan oldin tekshirish uchun alohida Security Lab", "Har bir ishga tushirish uchun tarmog‘i ajratilgan tekshiruv ishchisi"],
    guard: ["Har bir maqsad vosita ishga tushishidan oldin doira tekshiruvidan o‘tadi", "Ekspluatatsiya, parol hujumlari, tizimda qolib ketish va yon tomonga harakat yo‘q", "Tizimga ta’sir qiluvchi tekshiruvlar har safar alohida tasdiqlanadi"],
  },
  aiShield: {
    summary: "Ishlatilayotgan AI ilovalarini ro‘yxatga olish va so‘rovlar tashqariga chiqishidan oldin maxfiy ma’lumotni tekshirish.",
    will: ["AI ilovalari, provayderlar va ularga beriladigan ma’lumot turlarini ro‘yxatga olish", "DLP detektorlari: karta raqami, IBAN, kalitlar, shaxsiy ID; siyosat bo‘yicha bloklash, yashirish yoki ogohlantirish", "Knowledge Center qoidalari asosida prompt-injection tekshiruvi"],
    needs: ["Tashkilot uchun siyosat jadvali", "Keyinroq: tashqi AI provayderlari oldidagi proksi"],
    guard: ["Aniqlash deterministik va qaysi qoida ishlaganini tushuntiradi", "Shield hech qachon to‘liq himoya va’da qilmaydi"],
  },
  learning: {
    summary: "Bilim bazasini tasdiqlangan manbalardan yangilab borish; hamma narsa ishga tushishdan oldin baholanadi.",
    will: ["Jadval va yaxlitlik tekshiruvi bilan tasdiqlangan manbalarni ro‘yxatga olish", "Yangi bilim versiyalari sizning savollar to‘plamingizda baholanadi", "Administrator tasdiqlaydi, bir bosishda orqaga qaytarish mumkin"],
    needs: ["Baholash to‘plamlari", "Faqat tasdiqlangan manbalarni yuklaydigan ishchi"],
    guard: ["Hech narsa avtomatik ishga tushmaydi", "Kod, siyosat, ruxsatlar yoki model og‘irliklari o‘zgartirilmaydi"],
  },
  lab: {
    summary: "Xavfsiz mashq qilish va vositalarni tekshirish uchun ataylab zaif ilovalari bor alohida laboratoriya.",
    will: ["Ishlab chiqarish tarmog‘iga yo‘li yo‘q alohida Compose loyiha va tarmoq", "OWASP Juice Shop va DVWA kabi qat’iy versiyali obrazlar", "Har bir tekshiruv vositasi uchun laboratoriya tekshiruvi yozuvi"],
    needs: ["Disk joyi va laboratoriyani ishga tushirish bo‘yicha aniq qaror"],
    guard: ["Laboratoriya tarmog‘i ma’lumotlar tarmog‘iga ham, internetga ham chiqa olmaydi", "Laboratoriya maqsadlari haqiqiy tizimlar uchun ruxsat hisoblanmaydi"],
  },
  agents: {
    summary: "Turli vazifali AI yordamchilar (SOC tahlilchi, tarmoq tahlilchi, hisobot yozuvchi) faqat o‘qiydigan, aniq turdagi vositalar bilan.",
    will: ["Ruxsat etilgan vositalar ro‘yxati va javob sxemasiga ega agent profillari", "Vositalar Nazar API’ni foydalanuvchining o‘z huquqlari bilan chaqiradi", "O‘zgartirish so‘rovlari inson tasdiqlaydigan taklifga aylanadi"],
    needs: ["Sozlangan AI model (Model Manager)", "Takliflar uchun siyosat mexanizmi"],
    guard: ["Shell, to‘g‘ridan-to‘g‘ri tarmoq yoki kirish ma’lumotlariga ruxsat yo‘q", "Agent o‘z ruxsatlari va siyosatlarini o‘zgartira olmaydi"],
  },
};

const ru: Record<RoadmapModule, Entry> = {
  dashboards: {
    summary: "Соберите собственную панель из виджетов, которые уже есть на обзорных страницах.",
    will: ["Каждый пользователь выбирает, упорядочивает и меняет размер виджетов", "Общий макет для всей организации", "Каждый виджет сохраняет метку Живые / Синтетические / Не собирается"],
    needs: ["Таблица сохранённых макетов по пользователю и организации"],
    guard: ["Виджеты читают только данные, доступные текущей роли", "Ни один виджет не показывает выдуманные числа"],
  },
  configs: {
    summary: "Храните историю конфигураций устройств и смотрите, что именно изменилось между версиями.",
    will: ["Загрузка или вставка конфигурации для каждого актива", "Сравнение версий бок о бок", "Пароли, ключи и SNMP-сообщества маскируются до сохранения"],
    needs: ["Таблица снимков конфигураций", "Позже: резервное копирование только на чтение по SSH с сохранённой учётной записью и одобренной областью"],
    guard: ["Nazar никогда не отправляет конфигурацию на устройство", "Секреты маскируются до сохранения, а не только при показе"],
  },
  siem: {
    summary: "Сопоставляйте события syslog, журнала действий и мониторинга в оповещения и инциденты.",
    will: ["Детерминированные правила корреляции (счётчик, последовательность, порог)", "Каждое правило сопоставлено техникам MITRE ATT&CK", "Сработавшее правило открывает инцидент с приложенными доказательствами"],
    needs: ["Приёмник syslog (уже доступен)", "Нормализованное хранилище событий со сроком хранения"],
    guard: ["Правила только поднимают оповещения; они не блокируют трафик и не меняют устройства", "Сводки AI помечены как черновики"],
  },
  hunting: {
    summary: "Ищите по журналам, активам, инцидентам и уязвимостям с сохраняемыми и проверяемыми запросами.",
    will: ["Конструктор запросов (поле, оператор, значение)", "Сохранённые поиски с владельцем и числом последних результатов", "Превращение результата поиска в инцидент"],
    needs: ["Хранилище событий SIEM для поиска по всем журналам"],
    guard: ["Только чтение: поиск никогда не меняет данные", "Результаты ограничены собственной организацией пользователя"],
  },
  pentest: {
    summary: "Проводите разрешённые неразрушающие оценки безопасности и отслеживайте их находки.",
    will: ["Оценки привязаны к одобренному разрешению в «Области разрешений»", "Сначала адаптеры низкого риска: testssl.sh, Trivy, Semgrep, Gitleaks", "Находки попадают в реестр уязвимостей"],
    needs: ["Изолированная лаборатория безопасности для проверки каждого адаптера", "Исполнитель оценок с сетевой изоляцией каждого запуска"],
    guard: ["Каждая цель проходит проверку области до запуска любого инструмента", "Без эксплуатации, атак на учётные данные, закрепления и бокового перемещения", "Интрузивные проверки требуют отдельного одобрения на каждый запуск"],
  },
  aiShield: {
    summary: "Ведите учёт используемых AI-приложений и проверяйте запросы на чувствительные данные до их отправки.",
    will: ["Реестр AI-приложений, провайдеров и классов данных, которые им можно передавать", "DLP-детекторы: номера карт, IBAN, ключи, персональные ID — блокировка / маскирование / оповещение по политике", "Проверка на prompt injection по правилам Центра знаний"],
    needs: ["Таблица политик по организациям", "Позже: встроенный прокси перед внешними AI-провайдерами"],
    guard: ["Обнаружение детерминировано и объясняет, какое правило сработало", "Защита никогда не заявляет о полной гарантии"],
  },
  learning: {
    summary: "Поддерживайте базу знаний актуальной из одобренных источников с оценкой до публикации.",
    will: ["Реестр одобренных источников с расписанием и проверкой целостности", "Кандидатные версии знаний проверяются на ваших наборах вопросов", "Публикация администратором с откатом в один клик"],
    needs: ["Наборы для оценки", "Исполнитель, загружающий только одобренные источники"],
    guard: ["Ничего не публикуется автоматически", "Никаких изменений кода, политик, прав или весов модели"],
  },
  lab: {
    summary: "Изолированная лаборатория с намеренно уязвимыми приложениями для безопасной практики и проверки инструментов.",
    will: ["Отдельный Compose-проект и сеть без маршрута в рабочую среду", "Закреплённые образы, например OWASP Juice Shop и DVWA", "Записи о проверке каждого адаптера оценки в лаборатории"],
    needs: ["Место на диске и явное решение запустить лабораторию"],
    guard: ["Сеть лаборатории не имеет доступа к сети данных и интернету", "Цели лаборатории никогда не считаются разрешением для реальных систем"],
  },
  agents: {
    summary: "Специализированные AI-ассистенты (аналитик SOC, сетевой аналитик, автор отчётов) с типизированными инструментами только для чтения.",
    will: ["Профили агентов со списком разрешённых инструментов и схемой ответа", "Инструменты вызывают API Nazar с правами самого пользователя", "Запросы на изменение превращаются в предложения, которые утверждает человек"],
    needs: ["Настроенная AI-модель (Управление моделями)", "Механизм политик для предложений"],
    guard: ["Нет доступа к shell, сырой сети и учётным данным", "Агент не может менять свои права и политики"],
  },
};

export const modulesCopy = {
  en: {
    stage: "In development", status: "Not working yet",
    honest: "This module is not implemented yet. The page shows what it will do and what it needs; it does not collect, scan or analyse anything.",
    will: "What it will do", needs: "What it needs first", guard: "Safety rules", related: "Already working", modules: en,
  },
  uz: {
    stage: "Ishlab chiqilmoqda", status: "Hali ishlamaydi",
    honest: "Bu modul hali amalga oshirilmagan. Sahifa u nima qilishini va unga nima kerakligini ko‘rsatadi; hech narsa yig‘ilmaydi, skanerlanmaydi va tahlil qilinmaydi.",
    will: "Nima qiladi", needs: "Avval nima kerak", guard: "Xavfsizlik qoidalari", related: "Hozir ishlaydiganlar", modules: uz,
  },
  ru: {
    stage: "В разработке", status: "Пока не работает",
    honest: "Этот модуль ещё не реализован. Страница показывает, что он будет делать и что ему нужно; ничего не собирается, не сканируется и не анализируется.",
    will: "Что он будет делать", needs: "Что нужно сначала", guard: "Правила безопасности", related: "Уже работает", modules: ru,
  },
} satisfies Record<Locale, unknown>;
