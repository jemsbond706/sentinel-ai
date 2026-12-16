import type { Locale } from "./messages";

export const KINDS = ["host", "network", "web_app", "mobile", "iot", "ai_system", "firewall"] as const;
export type Kind = (typeof KINDS)[number];
export const RESULTS = ["created", "error", "empty", "daily_limit", "forbidden"] as const;
export type Result = (typeof RESULTS)[number];
export const isResult = (v: unknown): v is Result => typeof v === "string" && (RESULTS as readonly string[]).includes(v);

type Copy = {
  title: string; intro: string; error: string; safety: string; boundary: string;
  generate: string; generating: string; name: string; kind: string; scope: string; scopeNone: string;
  kindName: Record<Kind, string>;
  history: string; none: string; cols: { when: string; target: string; type: string; scope: string; by: string };
  results: Record<Result, string>;
  report: string; back: string; print: string;
  withinScope: string; outOfScope: string; outOfScopeNote: string;
  aiUsed: string; aiNot: string; aiSummary: string; model: string;
  phase: string; osi: string; techniques: string; steps: string; evidence: string; artifact: string;
  eicarTitle: string; eicarWhat: string; markerTitle: string; markerWhat: string;
  artifactEicar: string; artifactMarker: string; copyHint: string;
};

export const redteamAiCopy: Record<Locale, Copy> = {
  en: {
    title: "AI red-team planner",
    intro: "An AI-assisted, scope-gated test plan: ordered phases mapped to OSI layers and MITRE ATT&CK, concrete steps for a human to run, the evidence to capture, and benign test artifacts — down to phones.",
    error: "Could not load the planner.",
    safety: "Read-only planning. Nazar never runs a step and never generates working exploit or malware code; it only uses the harmless EICAR anti-malware test string to prove a control reacts.",
    boundary: "Why no auto-malware? A tool that writes and launches real malware is itself the attack. Nazar plans the test and proves defences with safe artifacts; a human operator runs it under written authorization.",
    generate: "Generate a plan", generating: "Generating…",
    name: "Target name", kind: "Target type", scope: "Authorized scope (optional)", scopeNone: "No scope — plan only, do not execute",
    kindName: {
      host: "Host / server", network: "Network segment", web_app: "Web application", mobile: "Phone / tablet",
      iot: "IoT device", ai_system: "AI system", firewall: "Firewall / control",
    },
    history: "Plans", none: "No plans yet.",
    cols: { when: "When", target: "Target", type: "Type", scope: "Scope", by: "By" },
    results: {
      created: "Plan generated.", error: "Could not generate the plan.", empty: "Enter a target name.",
      daily_limit: "Daily plan limit reached.", forbidden: "Only administrators can generate plans.",
    },
    report: "Red-team plan", back: "All plans", print: "Print / save PDF",
    withinScope: "Within approved scope", outOfScope: "No approved scope",
    outOfScopeNote: "This plan is for reference only. Do not execute any step until the target is covered by a written, approved scope authorization.",
    aiUsed: "AI model enriched this plan", aiNot: "Curated methodology (AI model not used)", aiSummary: "Priority",
    model: "Model",
    phase: "Phase", osi: "OSI", techniques: "MITRE ATT&CK", steps: "Steps", evidence: "Evidence to capture", artifact: "Test artifact",
    eicarTitle: "EICAR anti-malware test string", eicarWhat: "Place this harmless standard string as a file; any working anti-malware must detect it. It is not malware and does nothing.",
    markerTitle: "Benign marker file", markerWhat: "Create a small harmless file (e.g. a text file with a known name) to confirm logging and file-integrity monitoring noticed the activity.",
    artifactEicar: "Uses the EICAR test file", artifactMarker: "Uses a benign marker file", copyHint: "Select to copy",
  },
  uz: {
    title: "AI red-team rejalashtiruvchi",
    intro: "AI yordamidagi, scope bilan chegaralangan test rejasi: OSI darajalari va MITRE ATT&CK bilan bog‘langan bosqichlar, inson bajaradigan aniq qadamlar, to‘planadigan dalil va zararsiz test artefaktlari — telefonlargacha.",
    error: "Rejalashtiruvchini yuklab bo‘lmadi.",
    safety: "Faqat rejalashtirish. Nazar hech qachon qadamni bajarmaydi va ishlaydigan ekspluatatsiya yoki zararli dastur kodini yaratmaydi; faqat zararsiz EICAR anti-malware test satridan foydalanib nazorat ishlashini isbotlaydi.",
    boundary: "Nega avto-malware yo‘q? Haqiqiy zararli dastur yozib ishga tushiradigan vosita o‘zi hujumdir. Nazar testni rejalashtiradi va himoyani xavfsiz artefaktlar bilan isbotlaydi; uni inson yozma ruxsat ostida bajaradi.",
    generate: "Reja tuzish", generating: "Tuzilmoqda…",
    name: "Nishon nomi", kind: "Nishon turi", scope: "Ruxsat etilgan doira (ixtiyoriy)", scopeNone: "Doira yo‘q — faqat reja, bajarmang",
    kindName: {
      host: "Host / server", network: "Tarmoq segmenti", web_app: "Veb-ilova", mobile: "Telefon / planshet",
      iot: "IoT qurilma", ai_system: "AI tizim", firewall: "Firewall / nazorat",
    },
    history: "Rejalar", none: "Hali reja yo‘q.",
    cols: { when: "Vaqt", target: "Nishon", type: "Turi", scope: "Doira", by: "Kim" },
    results: {
      created: "Reja tuzildi.", error: "Rejani tuzib bo‘lmadi.", empty: "Nishon nomini kiriting.",
      daily_limit: "Kunlik reja chegarasiga yetildi.", forbidden: "Faqat administratorlar reja tuza oladi.",
    },
    report: "Red-team rejasi", back: "Barcha rejalar", print: "Chop etish / PDF",
    withinScope: "Ruxsat etilgan doirada", outOfScope: "Tasdiqlangan doira yo‘q",
    outOfScopeNote: "Bu reja faqat ma’lumot uchun. Nishon yozma, tasdiqlangan doira bilan qamralmaguncha hech bir qadamni bajarmang.",
    aiUsed: "AI model bu rejani boyitdi", aiNot: "Kuratsiyalangan metodologiya (AI model ishlatilmagan)", aiSummary: "Ustuvorlik",
    model: "Model",
    phase: "Bosqich", osi: "OSI", techniques: "MITRE ATT&CK", steps: "Qadamlar", evidence: "To‘planadigan dalil", artifact: "Test artefakti",
    eicarTitle: "EICAR anti-malware test satri", eicarWhat: "Bu zararsiz standart satrni fayl qilib joylang; har qanday ishlaydigan anti-malware uni aniqlashi shart. Bu zararli dastur emas va hech narsa qilmaydi.",
    markerTitle: "Zararsiz marker fayl", markerWhat: "Kichik zararsiz fayl (masalan, ma’lum nomli matn fayl) yarating — log va fayl-butunligi monitoringi faoliyatni sezganini tasdiqlaydi.",
    artifactEicar: "EICAR test faylidan foydalanadi", artifactMarker: "Zararsiz marker fayldan foydalanadi", copyHint: "Nusxa olish uchun belgilang",
  },
  ru: {
    title: "ИИ-планировщик red-team",
    intro: "План теста с помощью ИИ, ограниченный областью: упорядоченные фазы с привязкой к уровням OSI и MITRE ATT&CK, конкретные шаги для человека, собираемые данные и безопасные тестовые артефакты — вплоть до телефонов.",
    error: "Не удалось загрузить планировщик.",
    safety: "Только планирование. Nazar никогда не выполняет шаг и не создаёт рабочий код эксплойта или ВПО; он лишь использует безвредную тест-строку EICAR, чтобы доказать срабатывание защиты.",
    boundary: "Почему нет авто-ВПО? Инструмент, который пишет и запускает настоящее ВПО, сам является атакой. Nazar планирует тест и доказывает защиту безопасными артефактами; выполняет его человек по письменному разрешению.",
    generate: "Создать план", generating: "Создание…",
    name: "Имя цели", kind: "Тип цели", scope: "Разрешённая область (необязательно)", scopeNone: "Без области — только план, не выполнять",
    kindName: {
      host: "Хост / сервер", network: "Сегмент сети", web_app: "Веб-приложение", mobile: "Телефон / планшет",
      iot: "IoT-устройство", ai_system: "ИИ-система", firewall: "Межсетевой экран / средство",
    },
    history: "Планы", none: "Планов пока нет.",
    cols: { when: "Когда", target: "Цель", type: "Тип", scope: "Область", by: "Кто" },
    results: {
      created: "План создан.", error: "Не удалось создать план.", empty: "Укажите имя цели.",
      daily_limit: "Достигнут дневной лимит планов.", forbidden: "Планы могут создавать только администраторы.",
    },
    report: "План red-team", back: "Все планы", print: "Печать / PDF",
    withinScope: "В пределах разрешённой области", outOfScope: "Нет утверждённой области",
    outOfScopeNote: "Этот план только для справки. Не выполняйте шаги, пока цель не покрыта письменным утверждённым разрешением.",
    aiUsed: "ИИ-модель дополнила план", aiNot: "Курируемая методология (ИИ-модель не использована)", aiSummary: "Приоритет",
    model: "Модель",
    phase: "Фаза", osi: "OSI", techniques: "MITRE ATT&CK", steps: "Шаги", evidence: "Собрать данные", artifact: "Тест-артефакт",
    eicarTitle: "Тест-строка EICAR", eicarWhat: "Поместите эту безвредную стандартную строку как файл; любое работающее средство защиты обязано её обнаружить. Это не ВПО и ничего не делает.",
    markerTitle: "Безвредный маркер-файл", markerWhat: "Создайте небольшой безвредный файл (например, текстовый с известным именем), чтобы подтвердить, что журналирование и контроль целостности это заметили.",
    artifactEicar: "Использует тест-файл EICAR", artifactMarker: "Использует безвредный маркер-файл", copyHint: "Выделите, чтобы скопировать",
  },
};
