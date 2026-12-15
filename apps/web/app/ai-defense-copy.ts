import type { Locale } from "./messages";

/** AI Defense: types shared by the pages, and every string in Uzbek, Russian and English. */
export const aiSeverities = ["critical", "high", "medium", "low"] as const;
export type AiSeverity = (typeof aiSeverities)[number];
export const aiCategories = [
  "prompt_injection", "jailbreak", "system_prompt_leak", "secret_leak", "personal_data", "token_abuse", "shadow_ai", "manual",
] as const;
export type AiCategory = (typeof aiCategories)[number];
export const aiStatuses = ["open", "acknowledged", "resolved", "false_positive"] as const;
export type AiStatus = (typeof aiStatuses)[number];
export const aiModes = ["monitor", "alert", "block", "redact", "require_approval"] as const;
export type AiMode = (typeof aiModes)[number];
export const aiAssetKinds = ["local_model", "cloud_service", "ai_api", "agent", "mcp_server", "rag", "vector_db", "inference_server"] as const;
export type AiAssetKind = (typeof aiAssetKinds)[number];
export const aiDataAccess = ["none", "public", "internal", "confidential", "personal"] as const;
export type AiDataAccess = (typeof aiDataAccess)[number];
export type AiAction = "none" | "allowed" | "blocked" | "redacted" | "held";

export type AiFigures = {
  total: number; active: number; active_by_severity: Record<AiSeverity, number>;
  by_category: Partial<Record<AiCategory, number>>; by_action: Partial<Record<AiAction, number>>;
  timeline: { day: string; count: number }[];
};
export type AiOverview = {
  generated_at: string; days: number;
  policy: { mode: AiMode; min_severity: AiSeverity; demo_enabled: boolean };
  real: AiFigures; demo: AiFigures | null;
  assets: { total: number; unapproved: number; risky: number };
  risk_score: { score: number; penalties: Record<string, number> };
  role: "admin" | "viewer";
};
export type AiEvent = {
  id: string; ref: string; category: AiCategory; severity: AiSeverity; status: AiStatus; source: string; title: string;
  action: AiAction; direction: "prompt" | "response" | null; confidence: number;
  evidence: { category: AiCategory; severity: AiSeverity; confidence: number; label: string }[];
  excerpt: string; content_sha256: string | null; content_length: number | null; is_demo: boolean;
  created_at: string; status_note: string; ai_asset_name: string | null; incident_id: string | null; incident_ref: string | null;
  created_by: string | null;
};
export type AiAsset = {
  id: string; name: string; kind: AiAssetKind; provider: string; owner: string; endpoint: string; data_access: AiDataAccess;
  approved: boolean; notes: string; risk: AiSeverity; open_events: number; created_at: string;
};
export type InspectResult = {
  action: Exclude<AiAction, "none">; severity: AiSeverity | null; mode: AiMode; min_severity: AiSeverity;
  findings: { category: AiCategory; severity: AiSeverity; confidence: number; label: string }[];
  output: string | null; event_id: string | null;
};

const resultCodes = ["saved", "error", "duplicate", "note_required", "has_incident", "demo_event", "asset_not_found", "too_many", "incident"] as const;
export type AiResult = (typeof resultCodes)[number];
export const aiResultOf = (value: unknown): AiResult | null =>
  typeof value === "string" && (resultCodes as readonly string[]).includes(value) ? (value as AiResult) : null;
export const isAiCode = (value: unknown): value is AiResult => aiResultOf(value) !== null;

const en = {
  head: { title: "AI Defense", intro: "AI threats, the AI Firewall policy and the AI services your organization uses." },
  kpi: { active: "Active AI threats", critical: "Critical", shadow: "Unapproved AI", score: "AI risk score", mode: "AI Firewall mode", total: "Recorded" },
  scoreHint: "100 minus penalties for active threats and unapproved AI. Higher is safer.",
  penalties: { critical_events: "Critical threats", high_events: "High threats", medium_events: "Medium threats", shadow_ai: "Unapproved AI", shadow_ai_sensitive: "Unapproved AI with sensitive data" } as Record<string, string>,
  verdict: { critical: "Critical AI threats to review: {n}", active: "Active AI threats: {n}", calm: "No active AI threats", empty: "No AI threats recorded yet" },
  emptyHint: "Nothing here is estimated. Threats appear when the AI Firewall checks prompts and responses, and AI services appear when you add them to the inventory.",
  steps: { firewall: "Check prompts in the AI Firewall", assets: "List the AI services your teams use", critical: "Review critical AI threats", shadow: "Approve or remove unapproved AI services: {n}" },
  byCategory: "Threats by type · last {d} days", byAction: "What the AI Firewall did · last {d} days", timeline: "Threats per day · last {d} days",
  bySeverity: "Active threats by severity", none: "None",
  categories: {
    prompt_injection: "Prompt injection", jailbreak: "Jailbreak", system_prompt_leak: "System prompt leak", secret_leak: "Secret sent to AI",
    personal_data: "Personal data sent to AI", token_abuse: "Token abuse", shadow_ai: "Shadow AI", manual: "Manual",
  } as Record<AiCategory, string>,
  severity: { critical: "Critical", high: "High", medium: "Medium", low: "Low" } as Record<AiSeverity, string>,
  status: { open: "Open", acknowledged: "Acknowledged", resolved: "Resolved", false_positive: "False positive" } as Record<AiStatus, string>,
  actions: { none: "No action", allowed: "Allowed", blocked: "Blocked", redacted: "Redacted", held: "Held for approval" } as Record<AiAction, string>,
  modes: {
    monitor: "Monitor only: record threats, never interfere", alert: "Alert: record and notify, never interfere",
    block: "Block: stop texts at or above the chosen severity", redact: "Redact: mask secrets and personal data; block instruction attacks",
    require_approval: "Require approval: hold texts until a person decides",
  } as Record<AiMode, string>,
  modeShort: { monitor: "Monitor", alert: "Alert", block: "Block", redact: "Redact", require_approval: "Require approval" } as Record<AiMode, string>,
  demo: {
    title: "Demo data", banner: "Demo Mode is on. Everything in this panel is invented for demonstration and is never counted with real data.",
    on: "Turn Demo Mode on", off: "Turn Demo Mode off and delete demo data", hint: "Demo Mode adds five clearly labelled sample threats so a team can see the screens before real data exists.",
  },
  events: {
    title: "AI threats", intro: "Every threat the AI Firewall recorded. The original text is never stored: only its SHA-256, its length and a short excerpt with secrets and personal data masked.",
    empty: "No AI threats match.", demoOnly: "Show demo data only", ref: "Ref", direction: { prompt: "Prompt", response: "Response" },
    confidence: "Confidence", excerpt: "Masked excerpt", hash: "SHA-256 of the text", length: "Length", chars: "characters",
    evidence: "Detections", asset: "AI asset", incident: "Incident", openIncident: "Open an incident", change: "Change status",
    noteHint: "A false positive needs a reason.", heuristics: "Detections are pattern-based. They can miss attacks and can flag safe text; a person decides.",
    demoChip: "DEMO",
  },
  assets: {
    title: "AI assets and shadow AI", intro: "AI services, models, agents and stores your organization uses. Unapproved ones are shadow AI.",
    create: "Add an AI asset", empty: "No AI assets yet.", name: "Name", kind: "Type", provider: "Provider", owner: "Owner",
    endpoint: "Endpoint or URL", dataAccess: "Data it can reach", approved: "Approved by the organization", notes: "Notes",
    risk: "Risk", openEvents: "Open threats", shadow: "Shadow AI", approvedChip: "Approved", approve: "Approve", revoke: "Mark unapproved",
    remove: "Remove", removeConfirm: "Remove this AI asset", passport: "Why this risk",
    riskWhy: { critical: "Not approved and can reach confidential or personal data.", high: "Not approved by the organization.", medium: "Approved, but can reach sensitive data or act on its own (agent, MCP).", low: "Approved, no sensitive data access." } as Record<AiSeverity, string>,
    kinds: { local_model: "Local model", cloud_service: "Cloud AI service", ai_api: "AI API", agent: "AI agent", mcp_server: "MCP server", rag: "RAG system", vector_db: "Vector database", inference_server: "Inference server" } as Record<AiAssetKind, string>,
    access: { none: "None", public: "Public", internal: "Internal", confidential: "Confidential", personal: "Personal data" } as Record<AiDataAccess, string>,
  },
  firewall: {
    title: "AI Firewall", intro: "Checks a prompt before it reaches a model, or a response before it reaches a person, against the organization's policy. Deterministic: no model and no Internet service is called.",
    policy: "Policy", mode: "Mode", minSeverity: "Act from severity", save: "Save policy", current: "Current policy",
    test: "Check a text", text: "Text", direction: "Direction", check: "Check", checking: "Checking…",
    placeholder: "Paste a prompt or a model response. It is checked and then discarded; only a masked excerpt of a finding is kept.",
    verdict: "Result", clean: "No threat found. The text is allowed.", output: "Text after redaction", recorded: "Recorded as",
    viewer: "Viewers can see the policy but cannot change it or check texts.", limited: "Too many checks this minute. Try again shortly.",
    error: "The check could not be completed.",
  },
  results: {
    saved: "Saved.", error: "Something went wrong. Nothing was changed.", duplicate: "An AI asset with this name already exists.",
    note_required: "Write a reason for a false positive.", has_incident: "This threat already has an incident.",
    demo_event: "Demo data cannot open real incidents.", asset_not_found: "That AI asset was not found.", too_many: "Too many requests. Try again in a minute.",
    incident: "Incident opened.",
  } as Record<AiResult, string>,
  common: { all: "All", status: "Status", severity: "Severity", category: "Type", filter: "Filter", save: "Save", saving: "Saving…", note: "Note", viewer: "Read only: viewer", when: "When", by: "By", action: "Action" },
};

type Copy = typeof en;

const uz: Copy = {
  head: { title: "AI Defense", intro: "AI tahdidlari, AI Firewall siyosati va tashkilotingiz ishlatadigan AI xizmatlari." },
  kpi: { active: "Faol AI tahdidlari", critical: "Kritik", shadow: "Tasdiqlanmagan AI", score: "AI xavf balli", mode: "AI Firewall rejimi", total: "Qayd etilgan" },
  scoreHint: "100 dan faol tahdidlar va tasdiqlanmagan AI uchun jarimalar ayiriladi. Qancha yuqori bo‘lsa, shuncha xavfsiz.",
  penalties: { critical_events: "Kritik tahdidlar", high_events: "Yuqori tahdidlar", medium_events: "O‘rta tahdidlar", shadow_ai: "Tasdiqlanmagan AI", shadow_ai_sensitive: "Maxfiy ma’lumotga yetadigan tasdiqlanmagan AI" },
  verdict: { critical: "{n} ta kritik AI tahdidi ko‘rib chiqilishi kerak", active: "{n} ta AI tahdidi faol", calm: "Faol AI tahdidi yo‘q", empty: "Hali AI tahdidi qayd etilmagan" },
  emptyHint: "Bu yerda hech narsa taxmin qilinmaydi. Tahdidlar AI Firewall so‘rov va javoblarni tekshirganda, AI xizmatlari esa ularni inventarga qo‘shganingizda paydo bo‘ladi.",
  steps: { firewall: "So‘rovlarni AI Firewall’da tekshiring", assets: "Jamoalaringiz ishlatadigan AI xizmatlarini ro‘yxatga oling", critical: "Kritik AI tahdidlarini ko‘rib chiqing", shadow: "{n} ta tasdiqlanmagan AI xizmatini tasdiqlang yoki olib tashlang" },
  byCategory: "Turlar bo‘yicha tahdidlar · oxirgi {d} kun", byAction: "AI Firewall nima qildi · oxirgi {d} kun", timeline: "Kunlik tahdidlar · oxirgi {d} kun",
  bySeverity: "Faol tahdidlar xavf darajasi bo‘yicha", none: "Yo‘q",
  categories: {
    prompt_injection: "Prompt injection", jailbreak: "Jailbreak", system_prompt_leak: "Tizim prompti sizib chiqishi", secret_leak: "AI’ga sir yuborilgan",
    personal_data: "AI’ga shaxsiy ma’lumot yuborilgan", token_abuse: "Tokenni suiiste’mol qilish", shadow_ai: "Shadow AI", manual: "Qo‘lda",
  },
  severity: { critical: "Kritik", high: "Yuqori", medium: "O‘rta", low: "Past" },
  status: { open: "Ochiq", acknowledged: "Qabul qilingan", resolved: "Hal qilingan", false_positive: "Yolg‘on signal" },
  actions: { none: "Harakatsiz", allowed: "Ruxsat berildi", blocked: "Bloklandi", redacted: "Yashirildi", held: "Tasdiq kutmoqda" },
  modes: {
    monitor: "Faqat kuzatish: tahdidni qayd etadi, aralashmaydi", alert: "Ogohlantirish: qayd etadi va xabar beradi, aralashmaydi",
    block: "Bloklash: tanlangan darajadan yuqori matnlarni to‘xtatadi", redact: "Yashirish: sir va shaxsiy ma’lumotni yashiradi, ko‘rsatma hujumlarini bloklaydi",
    require_approval: "Tasdiq talab qilish: odam qaror qilguncha matnni ushlab turadi",
  },
  modeShort: { monitor: "Kuzatish", alert: "Ogohlantirish", block: "Bloklash", redact: "Yashirish", require_approval: "Tasdiq talab" },
  demo: {
    title: "Demo ma’lumotlar", banner: "Demo Mode yoqilgan. Bu paneldagi hamma narsa namoyish uchun to‘qilgan va real ma’lumotlar bilan hech qachon birga hisoblanmaydi.",
    on: "Demo Mode’ni yoqish", off: "Demo Mode’ni o‘chirish va demo ma’lumotlarni o‘chirish", hint: "Demo Mode aniq belgilangan beshta namunaviy tahdid qo‘shadi, shunda jamoa real ma’lumot bo‘lmasdan ekranlarni ko‘ra oladi.",
  },
  events: {
    title: "AI tahdidlari", intro: "AI Firewall qayd etgan har bir tahdid. Asl matn saqlanmaydi: faqat uning SHA-256 xeshi, uzunligi va sir hamda shaxsiy ma’lumotlari yashirilgan qisqa parcha.",
    empty: "Mos AI tahdidi yo‘q.", demoOnly: "Faqat demo ma’lumotlar", ref: "Raqam", direction: { prompt: "So‘rov", response: "Javob" },
    confidence: "Ishonch", excerpt: "Yashirilgan parcha", hash: "Matnning SHA-256 xeshi", length: "Uzunlik", chars: "belgi",
    evidence: "Aniqlanganlar", asset: "AI aktivi", incident: "Insident", openIncident: "Insident ochish", change: "Holatni o‘zgartirish",
    noteHint: "Yolg‘on signal uchun sabab yozilishi kerak.", heuristics: "Aniqlash naqshlarga asoslangan. U hujumni o‘tkazib yuborishi yoki xavfsiz matnni belgilashi mumkin, qarorni odam qabul qiladi.",
    demoChip: "DEMO",
  },
  assets: {
    title: "AI aktivlari va shadow AI", intro: "Tashkilotingiz ishlatadigan AI xizmatlari, modellar, agentlar va omborlar. Tasdiqlanmaganlari shadow AI hisoblanadi.",
    create: "AI aktivini qo‘shish", empty: "Hali AI aktivi yo‘q.", name: "Nomi", kind: "Turi", provider: "Provayder", owner: "Egasi",
    endpoint: "Manzil yoki URL", dataAccess: "Yeta oladigan ma’lumot", approved: "Tashkilot tomonidan tasdiqlangan", notes: "Izoh",
    risk: "Xavf", openEvents: "Ochiq tahdidlar", shadow: "Shadow AI", approvedChip: "Tasdiqlangan", approve: "Tasdiqlash", revoke: "Tasdiqni bekor qilish",
    remove: "O‘chirish", removeConfirm: "Bu AI aktivini o‘chirish", passport: "Nega bu xavf",
    riskWhy: { critical: "Tasdiqlanmagan va maxfiy yoki shaxsiy ma’lumotga yeta oladi.", high: "Tashkilot tomonidan tasdiqlanmagan.", medium: "Tasdiqlangan, lekin maxfiy ma’lumotga yetadi yoki mustaqil harakat qiladi (agent, MCP).", low: "Tasdiqlangan, maxfiy ma’lumotga yetmaydi." },
    kinds: { local_model: "Lokal model", cloud_service: "Bulutli AI xizmati", ai_api: "AI API", agent: "AI agent", mcp_server: "MCP server", rag: "RAG tizimi", vector_db: "Vektor baza", inference_server: "Inference server" },
    access: { none: "Yo‘q", public: "Ochiq", internal: "Ichki", confidential: "Maxfiy", personal: "Shaxsiy ma’lumot" },
  },
  firewall: {
    title: "AI Firewall", intro: "So‘rovni modelga yetib borishidan oldin yoki javobni odamga yetib borishidan oldin tashkilot siyosati bo‘yicha tekshiradi. Deterministik: hech qanday model yoki internet xizmati chaqirilmaydi.",
    policy: "Siyosat", mode: "Rejim", minSeverity: "Qaysi darajadan harakat qilish", save: "Siyosatni saqlash", current: "Joriy siyosat",
    test: "Matnni tekshirish", text: "Matn", direction: "Yo‘nalish", check: "Tekshirish", checking: "Tekshirilmoqda…",
    placeholder: "So‘rov yoki model javobini qo‘ying. U tekshiriladi va o‘chiriladi; topilma bo‘lsa, faqat yashirilgan parchasi saqlanadi.",
    verdict: "Natija", clean: "Tahdid topilmadi. Matnga ruxsat berildi.", output: "Yashirilgandan keyingi matn", recorded: "Qayd etildi:",
    viewer: "Viewer siyosatni ko‘ra oladi, lekin uni o‘zgartira olmaydi va matn tekshira olmaydi.", limited: "Bu daqiqada tekshiruvlar juda ko‘p. Birozdan keyin urinib ko‘ring.",
    error: "Tekshiruvni yakunlab bo‘lmadi.",
  },
  results: {
    saved: "Saqlandi.", error: "Xatolik yuz berdi. Hech narsa o‘zgarmadi.", duplicate: "Bu nomdagi AI aktivi allaqachon bor.",
    note_required: "Yolg‘on signal uchun sabab yozing.", has_incident: "Bu tahdid uchun insident allaqachon ochilgan.",
    demo_event: "Demo ma’lumotdan real insident ochib bo‘lmaydi.", asset_not_found: "Bu AI aktivi topilmadi.", too_many: "So‘rovlar juda ko‘p. Bir daqiqadan keyin urinib ko‘ring.",
    incident: "Insident ochildi.",
  },
  common: { all: "Hammasi", status: "Holat", severity: "Xavf darajasi", category: "Turi", filter: "Filtrlash", save: "Saqlash", saving: "Saqlanmoqda…", note: "Izoh", viewer: "Faqat o‘qish: viewer", when: "Vaqt", by: "Kim", action: "Harakat" },
};

const ru: Copy = {
  head: { title: "AI Defense", intro: "AI-угрозы, политика AI Firewall и AI-сервисы, которыми пользуется организация." },
  kpi: { active: "Активные AI-угрозы", critical: "Критические", shadow: "Неутверждённый AI", score: "Оценка AI-риска", mode: "Режим AI Firewall", total: "Записано" },
  scoreHint: "100 минус штрафы за активные угрозы и неутверждённый AI. Чем выше, тем безопаснее.",
  penalties: { critical_events: "Критические угрозы", high_events: "Высокие угрозы", medium_events: "Средние угрозы", shadow_ai: "Неутверждённый AI", shadow_ai_sensitive: "Неутверждённый AI с доступом к чувствительным данным" },
  verdict: { critical: "Критических AI-угроз к проверке: {n}", active: "Активных AI-угроз: {n}", calm: "Активных AI-угроз нет", empty: "AI-угроз пока не записано" },
  emptyHint: "Здесь ничего не оценивается на глаз. Угрозы появляются, когда AI Firewall проверяет запросы и ответы, а AI-сервисы — когда вы добавляете их в инвентарь.",
  steps: { firewall: "Проверяйте запросы в AI Firewall", assets: "Внесите AI-сервисы, которыми пользуются команды", critical: "Разберите критические AI-угрозы", shadow: "Утвердите или удалите неутверждённые AI-сервисы: {n}" },
  byCategory: "Угрозы по типам · последние {d} дн.", byAction: "Что сделал AI Firewall · последние {d} дн.", timeline: "Угрозы по дням · последние {d} дн.",
  bySeverity: "Активные угрозы по уровню", none: "Нет",
  categories: {
    prompt_injection: "Prompt injection", jailbreak: "Jailbreak", system_prompt_leak: "Утечка системного промпта", secret_leak: "Секрет отправлен в AI",
    personal_data: "Персональные данные отправлены в AI", token_abuse: "Злоупотребление токенами", shadow_ai: "Теневой AI", manual: "Вручную",
  },
  severity: { critical: "Критический", high: "Высокий", medium: "Средний", low: "Низкий" },
  status: { open: "Открыта", acknowledged: "Принята", resolved: "Решена", false_positive: "Ложное срабатывание" },
  actions: { none: "Без действия", allowed: "Разрешено", blocked: "Заблокировано", redacted: "Замаскировано", held: "Ждёт утверждения" },
  modes: {
    monitor: "Только наблюдение: записывает угрозы, не вмешивается", alert: "Оповещение: записывает и уведомляет, не вмешивается",
    block: "Блокировка: останавливает тексты от выбранного уровня", redact: "Маскирование: скрывает секреты и персональные данные, блокирует атаки инструкциями",
    require_approval: "Требовать утверждения: держит текст, пока решает человек",
  },
  modeShort: { monitor: "Наблюдение", alert: "Оповещение", block: "Блокировка", redact: "Маскирование", require_approval: "Утверждение" },
  demo: {
    title: "Демо-данные", banner: "Demo Mode включён. Всё в этой панели придумано для демонстрации и никогда не считается вместе с реальными данными.",
    on: "Включить Demo Mode", off: "Выключить Demo Mode и удалить демо-данные", hint: "Demo Mode добавляет пять явно помеченных примеров угроз, чтобы команда увидела экраны до появления реальных данных.",
  },
  events: {
    title: "AI-угрозы", intro: "Каждая угроза, записанная AI Firewall. Исходный текст не хранится: только его SHA-256, длина и короткий фрагмент с замаскированными секретами и персональными данными.",
    empty: "Подходящих AI-угроз нет.", demoOnly: "Только демо-данные", ref: "Номер", direction: { prompt: "Запрос", response: "Ответ" },
    confidence: "Уверенность", excerpt: "Замаскированный фрагмент", hash: "SHA-256 текста", length: "Длина", chars: "символов",
    evidence: "Срабатывания", asset: "AI-актив", incident: "Инцидент", openIncident: "Открыть инцидент", change: "Изменить статус",
    noteHint: "Для ложного срабатывания нужна причина.", heuristics: "Обнаружение основано на шаблонах. Оно может пропустить атаку или пометить безопасный текст; решает человек.",
    demoChip: "ДЕМО",
  },
  assets: {
    title: "AI-активы и теневой AI", intro: "AI-сервисы, модели, агенты и хранилища, которыми пользуется организация. Неутверждённые — это теневой AI.",
    create: "Добавить AI-актив", empty: "AI-активов пока нет.", name: "Название", kind: "Тип", provider: "Поставщик", owner: "Владелец",
    endpoint: "Адрес или URL", dataAccess: "Доступ к данным", approved: "Утверждён организацией", notes: "Заметки",
    risk: "Риск", openEvents: "Открытые угрозы", shadow: "Теневой AI", approvedChip: "Утверждён", approve: "Утвердить", revoke: "Снять утверждение",
    remove: "Удалить", removeConfirm: "Удалить этот AI-актив", passport: "Почему такой риск",
    riskWhy: { critical: "Не утверждён и имеет доступ к конфиденциальным или персональным данным.", high: "Не утверждён организацией.", medium: "Утверждён, но имеет доступ к чувствительным данным или действует сам (агент, MCP).", low: "Утверждён, без доступа к чувствительным данным." },
    kinds: { local_model: "Локальная модель", cloud_service: "Облачный AI-сервис", ai_api: "AI API", agent: "AI-агент", mcp_server: "MCP-сервер", rag: "RAG-система", vector_db: "Векторная БД", inference_server: "Сервер инференса" },
    access: { none: "Нет", public: "Публичные", internal: "Внутренние", confidential: "Конфиденциальные", personal: "Персональные данные" },
  },
  firewall: {
    title: "AI Firewall", intro: "Проверяет запрос до того, как он попадёт в модель, или ответ до того, как его увидит человек, по политике организации. Детерминированно: модели и интернет-сервисы не вызываются.",
    policy: "Политика", mode: "Режим", minSeverity: "Действовать с уровня", save: "Сохранить политику", current: "Текущая политика",
    test: "Проверить текст", text: "Текст", direction: "Направление", check: "Проверить", checking: "Проверка…",
    placeholder: "Вставьте запрос или ответ модели. Он проверяется и удаляется; при срабатывании сохраняется только замаскированный фрагмент.",
    verdict: "Результат", clean: "Угроз не найдено. Текст разрешён.", output: "Текст после маскирования", recorded: "Записано как",
    viewer: "Наблюдатель видит политику, но не может её менять или проверять тексты.", limited: "Слишком много проверок в эту минуту. Повторите позже.",
    error: "Проверку не удалось выполнить.",
  },
  results: {
    saved: "Сохранено.", error: "Что-то пошло не так. Ничего не изменено.", duplicate: "AI-актив с таким названием уже есть.",
    note_required: "Укажите причину ложного срабатывания.", has_incident: "Для этой угрозы уже открыт инцидент.",
    demo_event: "Из демо-данных нельзя открыть реальный инцидент.", asset_not_found: "AI-актив не найден.", too_many: "Слишком много запросов. Повторите через минуту.",
    incident: "Инцидент открыт.",
  },
  common: { all: "Все", status: "Статус", severity: "Уровень", category: "Тип", filter: "Фильтр", save: "Сохранить", saving: "Сохранение…", note: "Заметка", viewer: "Только чтение: наблюдатель", when: "Когда", by: "Кто", action: "Действие" },
};

export const aiCopy: Record<Locale, Copy> = { en, uz, ru };
export const fillN = (text: string, values: Record<string, string | number>) =>
  Object.entries(values).reduce((out, [key, value]) => out.replaceAll(`{${key}}`, String(value)), text);
