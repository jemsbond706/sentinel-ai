import type { Locale } from "./messages";

export const COLLECTOR_CODES = [
  "saved", "error", "invalid", "name_taken", "too_many_collectors", "not_pending", "revoked", "unknown_asset",
  "simulated_asset", "out_of_scope", "asset_taken",
] as const;
export type CollectorCode = (typeof COLLECTOR_CODES)[number];
export const isCollectorCode = (v: unknown): v is CollectorCode => COLLECTOR_CODES.includes(v as CollectorCode);
export type CollectorState = "pending" | "active" | "revoked";

const en = {
  title: "Collectors",
  intro: "A collector is a small agent inside your network that checks whether your devices answer (one ICMP echo per device and interval). It connects out to Nazar over HTTPS; Nazar never connects to it, so no port is opened.",
  rule: "A collector checks only the devices you assign, and only while each device's address is inside an approved Scope Manager authorization. Revoking the authorization or the collector stops the checks at once.",
  create: "New collector", name: "Name", namePlaceholder: "Head office", interval: "Check every (seconds)", add: "Create collector",
  viewerNote: "Only organization administrators manage collectors.",
  tokenTitle: "Enrollment token for “{name}”",
  tokenBody: "Shown only now and valid for 24 hours, once. Run the agent on a machine in that network:",
  tokenNote: "The agent stores its own secret in nazar-collector.json (readable only by its user) and the token stops working.",
  list: "Collectors", none: "No collectors yet.",
  states: { pending: "Waiting for enrollment", active: "Enrolled", revoked: "Revoked" } satisfies Record<CollectorState, string>,
  online: "online", offline: "not reporting", expired: "token expired",
  seen: "Last report", host: "Host", version: "Agent", every: "every {n} s",
  snmp: { uptime: "up {d} d", errors: { timeout: "no SNMP answer", auth: "SNMP credentials rejected", error: "SNMP error", unavailable: "pysnmp is not installed on the agent" } },
  targets: "Checked devices", noTargets: "No devices assigned.",
  up: "answers", down: "no answer", noData: "no result yet",
  assign: "Assign devices", assignHint: "Devices with an address inside an approved scope can be assigned; each device to one collector.",
  saveTargets: "Save devices", outOfScope: "outside scope", otherCollector: "another collector",
  newToken: "New enrollment token", revoke: "Revoke", revokeConfirm: "The agent's secret stops working immediately.",
  noAssets: "No real devices in the inventory. Add devices under Assets first (simulated lab devices are checked by the synthetic monitor).",
  audit: "Audit", actions: { created: "created", token: "new token", enrolled: "enrolled", targets: "devices changed", revoked: "revoked", refused: "results refused" },
  refusedDetail: "{n} results outside the assignment, scope or time window",
  cols: { when: "When", collector: "Collector", action: "Action", detail: "Detail", by: "By" },
  results: {
    saved: "Saved.", error: "Something went wrong. Try again.", invalid: "Check the fields and try again.",
    name_taken: "A collector with this name already exists.", too_many_collectors: "At most 20 collectors per organization.",
    not_pending: "This collector has already enrolled.", revoked: "This collector is revoked.",
    unknown_asset: "A selected device no longer exists.", simulated_asset: "Simulated lab devices cannot be assigned.",
    out_of_scope: "A selected device is outside every approved scope authorization.",
    asset_taken: "A selected device is already checked by another collector.",
  } satisfies Record<CollectorCode, string>,
  error: "Collector data is unavailable.",
};
type Copy = typeof en;

const uz: Copy = {
  title: "Kollektorlar",
  intro: "Kollektor — tarmog‘ingiz ichidagi kichik agent. U qurilmalaringiz javob berayotganini tekshiradi (har bir qurilmaga har intervalda bitta ICMP echo). U Nazar’ga o‘zi HTTPS orqali ulanadi; Nazar unga ulanmaydi, shuning uchun hech qanday port ochilmaydi.",
  rule: "Kollektor faqat siz biriktirgan qurilmalarni va faqat har bir qurilma manzili tasdiqlangan ruxsat doirasida bo‘lgan vaqtda tekshiradi. Ruxsatni yoki kollektorni bekor qilsangiz, tekshiruv darhol to‘xtaydi.",
  create: "Yangi kollektor", name: "Nomi", namePlaceholder: "Bosh ofis", interval: "Tekshiruv oralig‘i (soniya)", add: "Kollektor yaratish",
  viewerNote: "Kollektorlarni faqat tashkilot administratorlari boshqaradi.",
  tokenTitle: "“{name}” uchun ro‘yxatdan o‘tish tokeni",
  tokenBody: "Faqat hozir ko‘rsatiladi, 24 soat davomida bir marta ishlaydi. Agentni o‘sha tarmoqdagi kompyuterda ishga tushiring:",
  tokenNote: "Agent o‘z maxfiy kalitini nazar-collector.json fayliga saqlaydi (faqat o‘z foydalanuvchisi o‘qiy oladi), token esa ishlamay qoladi.",
  list: "Kollektorlar", none: "Hali kollektor yo‘q.",
  states: { pending: "Ro‘yxatdan o‘tishi kutilmoqda", active: "Ulangan", revoked: "Bekor qilingan" },
  online: "onlayn", offline: "xabar bermayapti", expired: "token muddati tugagan",
  seen: "Oxirgi xabar", host: "Kompyuter", version: "Agent", every: "har {n} s",
  snmp: { uptime: "{d} kundan beri ishlamoqda", errors: { timeout: "SNMP javob bermadi", auth: "SNMP login/kalit noto‘g‘ri", error: "SNMP xatosi", unavailable: "Agentda pysnmp o‘rnatilmagan" } },
  targets: "Tekshiriladigan qurilmalar", noTargets: "Qurilma biriktirilmagan.",
  up: "javob beryapti", down: "javob yo‘q", noData: "hali natija yo‘q",
  assign: "Qurilmalarni biriktirish", assignHint: "Manzili tasdiqlangan ruxsat doirasida bo‘lgan qurilmalarni biriktirish mumkin; har bir qurilma bitta kollektorga.",
  saveTargets: "Qurilmalarni saqlash", outOfScope: "ruxsat doirasidan tashqarida", otherCollector: "boshqa kollektorda",
  newToken: "Yangi token", revoke: "Bekor qilish", revokeConfirm: "Agentning maxfiy kaliti darhol ishlamay qoladi.",
  noAssets: "Inventarda haqiqiy qurilma yo‘q. Avval Aktivlar bo‘limida qurilma qo‘shing (simulyatsiya qurilmalarini sintetik monitoring tekshiradi).",
  audit: "Audit", actions: { created: "yaratildi", token: "yangi token", enrolled: "ulandi", targets: "qurilmalar o‘zgardi", revoked: "bekor qilindi", refused: "natijalar rad etildi" },
  refusedDetail: "biriktirish, ruxsat doirasi yoki vaqt oynasidan tashqaridagi {n} ta natija",
  cols: { when: "Vaqt", collector: "Kollektor", action: "Harakat", detail: "Tafsilot", by: "Kim" },
  results: {
    saved: "Saqlandi.", error: "Xatolik yuz berdi. Qayta urinib ko‘ring.", invalid: "Maydonlarni tekshirib, qayta urinib ko‘ring.",
    name_taken: "Bu nomdagi kollektor allaqachon bor.", too_many_collectors: "Bir tashkilotda ko‘pi bilan 20 ta kollektor.",
    not_pending: "Bu kollektor allaqachon ulangan.", revoked: "Bu kollektor bekor qilingan.",
    unknown_asset: "Tanlangan qurilma endi mavjud emas.", simulated_asset: "Simulyatsiya qurilmalarini biriktirib bo‘lmaydi.",
    out_of_scope: "Tanlangan qurilma hech bir tasdiqlangan ruxsat doirasida emas.",
    asset_taken: "Tanlangan qurilmani boshqa kollektor tekshiryapti.",
  },
  error: "Kollektor ma’lumoti mavjud emas.",
};

const ru: Copy = {
  title: "Коллекторы",
  intro: "Коллектор — небольшой агент внутри вашей сети. Он проверяет, отвечают ли ваши устройства (один ICMP echo на устройство за интервал). Он сам подключается к Nazar по HTTPS; Nazar к нему не подключается, поэтому порты не открываются.",
  rule: "Коллектор проверяет только назначенные вами устройства и только пока адрес устройства входит в утверждённое разрешение Scope Manager. Отзыв разрешения или коллектора сразу останавливает проверки.",
  create: "Новый коллектор", name: "Название", namePlaceholder: "Головной офис", interval: "Проверять каждые (секунд)", add: "Создать коллектор",
  viewerNote: "Коллекторами управляют только администраторы организации.",
  tokenTitle: "Токен регистрации для «{name}»",
  tokenBody: "Показывается только сейчас, действует 24 часа и один раз. Запустите агент на компьютере в этой сети:",
  tokenNote: "Агент сохраняет свой секрет в nazar-collector.json (доступен только его пользователю), а токен перестаёт работать.",
  list: "Коллекторы", none: "Коллекторов пока нет.",
  states: { pending: "Ожидает регистрации", active: "Подключён", revoked: "Отозван" },
  online: "на связи", offline: "не отвечает", expired: "срок токена истёк",
  seen: "Последний отчёт", host: "Компьютер", version: "Агент", every: "каждые {n} с",
  snmp: { uptime: "работает {d} дн.", errors: { timeout: "нет ответа SNMP", auth: "учётные данные SNMP отклонены", error: "ошибка SNMP", unavailable: "на агенте не установлен pysnmp" } },
  targets: "Проверяемые устройства", noTargets: "Устройства не назначены.",
  up: "отвечает", down: "нет ответа", noData: "результата пока нет",
  assign: "Назначить устройства", assignHint: "Можно назначить устройства с адресом внутри утверждённого разрешения; каждое устройство — одному коллектору.",
  saveTargets: "Сохранить устройства", outOfScope: "вне разрешения", otherCollector: "у другого коллектора",
  newToken: "Новый токен", revoke: "Отозвать", revokeConfirm: "Секрет агента сразу перестанет работать.",
  noAssets: "В инвентаре нет реальных устройств. Сначала добавьте их в разделе «Активы» (лабораторные устройства проверяет синтетический мониторинг).",
  audit: "Аудит", actions: { created: "создан", token: "новый токен", enrolled: "подключён", targets: "устройства изменены", revoked: "отозван", refused: "результаты отклонены" },
  refusedDetail: "результатов вне назначения, разрешения или окна времени: {n}",
  cols: { when: "Время", collector: "Коллектор", action: "Действие", detail: "Подробности", by: "Кто" },
  results: {
    saved: "Сохранено.", error: "Что-то пошло не так. Попробуйте ещё раз.", invalid: "Проверьте поля и попробуйте снова.",
    name_taken: "Коллектор с таким названием уже есть.", too_many_collectors: "Не более 20 коллекторов на организацию.",
    not_pending: "Этот коллектор уже подключён.", revoked: "Этот коллектор отозван.",
    unknown_asset: "Выбранного устройства больше нет.", simulated_asset: "Лабораторные устройства назначить нельзя.",
    out_of_scope: "Выбранное устройство не входит ни в одно утверждённое разрешение.",
    asset_taken: "Выбранное устройство уже проверяет другой коллектор.",
  },
  error: "Данные коллекторов недоступны.",
};

export const collectorsCopy: Record<Locale, Copy> = { en, uz, ru };
