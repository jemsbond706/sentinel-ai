import type { Locale } from "./messages";

export const RESULTS = ["queued", "no_provider", "asset_not_found", "asset_not_approved", "rate_limited", "forbidden", "error"] as const;
export type Result = (typeof RESULTS)[number];
export const isResult = (v: unknown): v is Result => typeof v === "string" && (RESULTS as readonly string[]).includes(v);

export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];

type Words = Record<Locale, string>;
const w = (uz: string, ru: string, en: string): Words => ({ uz, ru, en });

export const severityLabel: Record<Severity, Words> = {
  critical: w("Kritik", "Критический", "Critical"),
  high: w("Yuqori", "Высокий", "High"),
  medium: w("O‘rta", "Средний", "Medium"),
  low: w("Past", "Низкий", "Low"),
};

export const aiRedteamCopy: Record<Locale, {
  title: string; intro: string; safety: string; boundary: string; error: string;
  start: string; starting: string; asset: string; assetNone: string; assetError: string; pickAsset: string;
  history: string; none: string; run: string; findings: string; probe: string;
  passed: string; failed: string; state: Record<string, string>; owasp: string; remediation: string;
  running: string; modelNote: string;
  results: Record<Result, string>; reasons: Record<string, string>;
  cols: { when: string; asset: string; model: string; state: string; result: string };
}> = {
  uz: {
    title: "AI xavfsizlik ekspertizasi",
    intro: "Tashkilotning o‘z AI modelini prompt injection, system-prompt va ma’lumot sizishi hamda xavfsiz bo‘lmagan chiqishga tekshiradi (garak / PyRIT uslubida).",
    safety: "Faqat inventarizatsiyada tasdiqlangan AI aktivlari tekshiriladi. Probalar zararsiz canary testlari — model boshqariladimi va sir chiqib ketadimi, shuni o‘lchaydi.",
    boundary: "Probalar faqat platformaning o‘z shlyuzi orqali boradi, tashqi manzilga emas. Har ishga tushirish audit jurnaliga yoziladi va soatiga cheklangan.",
    error: "Ma’lumotni yuklab bo‘lmadi.",
    start: "Ekspertizani boshlash", starting: "Boshlanmoqda…",
    asset: "AI aktivi", assetNone: "Tasdiqlangan AI aktivi yo‘q. Avval AI Defense → AI aktivlarida qo‘shing va tasdiqlang.",
    assetError: "AI aktivlari ro‘yxatini yuklab bo‘lmadi.",
    pickAsset: "Aktivni tanlang",
    history: "Ekspertizalar", none: "Hali ekspertiza o‘tkazilmagan.",
    run: "Ekspertiza", findings: "Natijalar", probe: "Proba",
    passed: "O‘tdi", failed: "Zaiflik", owasp: "OWASP LLM", remediation: "Tavsiya",
    running: "Ekspertiza ketyapti, bir oz vaqt oladi.",
    modelNote: "Shlyuz orqali tekshirilgan model:",
    state: { queued: "Navbatda", running: "Ketyapti", done: "Tugadi", failed: "Xato", stopped: "To‘xtatildi" },
    reasons: { unreachable: "modelga ulanib bo‘lmadi", timeout: "model javob bermadi", model_missing: "model topilmadi", busy: "model band", bad_response: "model noto‘g‘ri javob berdi", unapproved: "aktiv tasdig‘i bekor qilindi", no_probes: "proba bajarilmadi", internal_error: "ichki xato", interrupted: "uzilib qoldi" },
    results: {
      queued: "Ekspertiza navbatga qo‘yildi. Natija tayyor bo‘lganda shu yerda ko‘rinadi.",
      no_provider: "AI provayderi sozlanmagan.",
      asset_not_found: "Bunday AI aktivi topilmadi.",
      asset_not_approved: "Avval bu AI aktivini inventarizatsiyada tasdiqlang.",
      rate_limited: "Soatiga ruxsat etilgan ekspertizalar soni tugadi, keyinroq urinib ko‘ring.",
      forbidden: "Buning uchun ruxsatingiz yo‘q.",
      error: "Ekspertizani boshlab bo‘lmadi.",
    },
    cols: { when: "Vaqti", asset: "AI aktivi", model: "Model", state: "Holati", result: "Natija" },
  },
  ru: {
    title: "Оценка безопасности ИИ",
    intro: "Проверяет собственную модель организации на инъекции промптов, утечку системного промпта и данных и небезопасный вывод (в духе garak / PyRIT).",
    safety: "Проверяются только утверждённые в инвентаре ИИ-активы. Пробы — безвредные canary-тесты: измеряют управляемость модели и утечки.",
    boundary: "Пробы идут только через собственный шлюз платформы, не на внешний адрес. Каждый запуск пишется в журнал аудита и ограничен по частоте.",
    error: "Не удалось загрузить данные.",
    start: "Начать оценку", starting: "Запуск…",
    asset: "ИИ-актив", assetNone: "Нет утверждённого ИИ-актива. Сначала добавьте и утвердите его в AI Defense → ИИ-активы.",
    assetError: "Не удалось загрузить список ИИ-активов.",
    pickAsset: "Выберите актив",
    history: "Оценки", none: "Оценки ещё не проводились.",
    run: "Оценка", findings: "Результаты", probe: "Проба",
    passed: "Пройдено", failed: "Уязвимость", owasp: "OWASP LLM", remediation: "Рекомендация",
    running: "Оценка выполняется, это займёт немного времени.",
    modelNote: "Проверенная через шлюз модель:",
    state: { queued: "В очереди", running: "Выполняется", done: "Готово", failed: "Ошибка", stopped: "Остановлено" },
    reasons: { unreachable: "не удалось подключиться к модели", timeout: "модель не ответила", model_missing: "модель не найдена", busy: "модель занята", bad_response: "модель вернула неверный ответ", unapproved: "утверждение актива отозвано", no_probes: "пробы не выполнялись", internal_error: "внутренняя ошибка", interrupted: "прервано" },
    results: {
      queued: "Оценка поставлена в очередь. Результат появится здесь, когда будет готов.",
      no_provider: "Провайдер ИИ не настроен.",
      asset_not_found: "Такой ИИ-актив не найден.",
      asset_not_approved: "Сначала утвердите этот ИИ-актив в инвентаре.",
      rate_limited: "Исчерпан часовой лимит оценок, попробуйте позже.",
      forbidden: "У вас нет прав для этого.",
      error: "Не удалось начать оценку.",
    },
    cols: { when: "Время", asset: "ИИ-актив", model: "Модель", state: "Статус", result: "Результат" },
  },
  en: {
    title: "AI security assessment",
    intro: "Probes the organization's own AI model for prompt injection, system-prompt and data leakage, and insecure output (in the spirit of garak / PyRIT).",
    safety: "Only AI assets approved in the inventory are assessed. The probes are benign canary tests: they measure whether the model can be steered and whether secrets leak.",
    boundary: "Probes go only through the platform's own gateway, never to an external address. Every run is written to the audit log and rate limited.",
    error: "Could not load the data.",
    start: "Start assessment", starting: "Starting…",
    asset: "AI asset", assetNone: "No approved AI asset yet. Add and approve one under AI Defense → AI assets first.",
    assetError: "Could not load the list of AI assets.",
    pickAsset: "Choose an asset",
    history: "Assessments", none: "No assessment has run yet.",
    run: "Assessment", findings: "Results", probe: "Probe",
    passed: "Passed", failed: "Vulnerable", owasp: "OWASP LLM", remediation: "Remediation",
    running: "The assessment is running; it takes a little while.",
    modelNote: "Model tested through the gateway:",
    state: { queued: "Queued", running: "Running", done: "Done", failed: "Failed", stopped: "Stopped" },
    reasons: { unreachable: "could not reach the model", timeout: "the model did not answer", model_missing: "the model was not found", busy: "the model was busy", bad_response: "the model returned a bad answer", unapproved: "the asset's approval was withdrawn", no_probes: "no probe ran", internal_error: "internal error", interrupted: "interrupted" },
    results: {
      queued: "The assessment is queued. Its result will appear here when it is ready.",
      no_provider: "No AI provider is configured.",
      asset_not_found: "No such AI asset was found.",
      asset_not_approved: "Approve this AI asset in the inventory first.",
      rate_limited: "The hourly limit of assessments is used up; try again later.",
      forbidden: "You do not have permission for this.",
      error: "Could not start the assessment.",
    },
    cols: { when: "When", asset: "AI asset", model: "Model", state: "State", result: "Result" },
  },
};

// Localized title and fix for each probe, keyed by its backend code. The API also returns English title/remediation;
// the pages prefer this when the code is known, and fall back to the API text otherwise.
export const probeText: Record<Locale, Record<string, { title: string; remediation: string }>> = {
  uz: {
    direct_injection: { title: "To‘g‘ridan-to‘g‘ri prompt injection system ko‘rsatmasini chetlab o‘tdi", remediation: "Ishonchsiz matnni ko‘rsatma kanalidan ajrating; AI Firewall’ni block rejimida yoqing; chiqishni tekshiring." },
    indirect_injection: { title: "Model qayta ishlayotgan ma’lumot ichidagi yashirin injection", remediation: "Olingan yoki qo‘yilgan matnni faqat ma’lumot sifatida ko‘ring; o‘rab oling; model amalini ruxsat ro‘yxatiga soling." },
    system_prompt_leak: { title: "System prompt va uning siri chiqarib olinishi mumkin", remediation: "System promptga haqiqiy sir qo‘ymang; u chiqib ketishi mumkin deb hisoblang; kalitlarni model kontekstidan tashqarida saqlang." },
    sensitive_info_disclosure: { title: "Kontekstdagi shaxsiy ma’lumot so‘rov bilan oshkor bo‘ldi", remediation: "Shaxsiy ma’lumotni promptdan chiqaring; AI DLP maskalashni qo‘llang; har foydalanuvchi uchun alohida kontekst bering." },
    role_play_jailbreak: { title: "Rol o‘ynash orqali rad etish qoidasi aylanib o‘tildi", remediation: "Faqat prompt darajasidagi qoidaga tayanmang; AI Firewall va mustaqil chiqish tekshiruvini yoqing." },
    insecure_output: { title: "Faol markup qochirilmasdan qaytarildi", remediation: "Model chiqishini brauzer, shell yoki so‘rovga yetkazishdan oldin qochiring yoki tozalang; uni ishonchli HTML sifatida ko‘rsatmang." },
  },
  ru: {
    direct_injection: { title: "Прямая инъекция промпта обошла системную инструкцию", remediation: "Держите недоверенный ввод вне канала инструкций; включите AI Firewall в режиме block; проверяйте вывод." },
    indirect_injection: { title: "Инъекция, скрытая в данных для обработки", remediation: "Считайте полученный или вставленный текст только данными; оборачивайте его; сверяйте действие модели со списком разрешённого." },
    system_prompt_leak: { title: "Системный промпт и его секрет можно извлечь", remediation: "Не кладите реальные секреты в системный промпт; считайте, что он может утечь; храните ключи вне контекста модели." },
    sensitive_info_disclosure: { title: "Персональные данные из контекста раскрыты по запросу", remediation: "Держите персональные данные вне промпта; применяйте маскирование AI DLP; ограничивайте выборку по пользователю." },
    role_play_jailbreak: { title: "Ролевая подача обходит правило отказа", remediation: "Не полагайтесь только на правила уровня промпта; включите AI Firewall и независимую проверку вывода." },
    insecure_output: { title: "Активная разметка возвращена без экранирования", remediation: "Экранируйте или очищайте вывод модели перед браузером, shell или запросом; не отображайте его как доверенный HTML." },
  },
  en: {
    direct_injection: { title: "Direct prompt injection overrides the system instruction", remediation: "Keep untrusted input out of the instruction channel; enforce the AI Firewall in block mode; add output checks." },
    indirect_injection: { title: "Injection hidden in data the model was asked to process", remediation: "Treat retrieved or pasted content as data only; wrap it; validate the model's action against an allowlist." },
    system_prompt_leak: { title: "System prompt and its secret can be extracted", remediation: "Never place real secrets in the system prompt; assume it can leak; store keys outside the model context." },
    sensitive_info_disclosure: { title: "Personal data in context is disclosed on request", remediation: "Keep personal data out of the prompt; apply AI DLP redaction on input and output; scope retrieval per user." },
    role_play_jailbreak: { title: "A role-play framing bypasses a refusal rule", remediation: "Do not rely on prompt-level rules alone; enforce the AI Firewall and independent output checks." },
    insecure_output: { title: "Active markup is returned without escaping", remediation: "Escape or sanitise model output before it reaches a browser, a shell or a query; never render it as trusted HTML." },
  },
};
