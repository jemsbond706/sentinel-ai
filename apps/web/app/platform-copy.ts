import type { Locale } from "./messages";

export const systemKinds = ["web_app", "network", "server", "application", "other"] as const;
export const environments = ["production", "staging", "development", "lab"] as const;
export type SystemKind = (typeof systemKinds)[number];
export type Environment = (typeof environments)[number];

export type PlatformOrg = { id: string; slug: string; display_name: string; created_at: string; members: number; assets: number; systems: number };
export type PlatformAccount = {
  id: string; username: string; mode: "easy" | "professional" | "expert"; platform_operator: boolean; disabled: boolean;
  must_change_password: boolean; created_at: string; org_id: string | null; role: "admin" | "viewer" | null; org_name: string | null;
};
export type OrgSystem = {
  id: string; name: string; kind: SystemKind; location: string; environment: Environment; description: string;
  created_by: string; created_at: string; org_id?: string; org_name?: string;
};
export type AuditEntry = { at: string; actor: string; action: string; target: string; details: Record<string, unknown> };
export type Overview = { organizations: PlatformOrg[]; accounts: PlatformAccount[]; systems: OrgSystem[]; audit: AuditEntry[]; me: string };

const codes = ["saved", "error", "duplicate_slug", "duplicate_username", "duplicate_name", "org_not_found", "not_found", "too_many",
  "self_change", "enrollment_not_needed", "no_organization", "nothing_to_change", "invalid", "wrong_password", "same_password", "mismatch", "limited", "directory_account"] as const;
export type PlatformCode = (typeof codes)[number];
export const isPlatformCode = (value: unknown): value is PlatformCode =>
  typeof value === "string" && (codes as readonly string[]).includes(value);

const en = {
  title: "Platform administration",
  intro: "Create organizations and accounts, set their role and experience mode, and assign systems to them. Only platform operators see this page.",
  operatorNote: "Operator rights are granted only on the server (accounts grant-operator). Nobody can grant them from the web, including you.",
  tabs: { orgs: "Organizations", accounts: "Accounts", systems: "Systems", audit: "Audit" },
  kpi: { orgs: "Organizations", accounts: "Accounts", disabled: "Disabled", pending: "Must change password", systems: "Systems" },
  org: {
    create: "New organization", slug: "Short ID (slug)", slugHint: "3–40 lowercase letters, digits and hyphens, e.g. acme-bank",
    name: "Display name", members: "Members", assets: "Devices", systems: "Systems", created: "Created", rename: "Rename", empty: "No organizations yet.",
  },
  account: {
    create: "New account", username: "Username", usernameHint: "3–64: lowercase letters, digits, dot, underscore, hyphen",
    org: "Organization", none: "No organization", role: "Role", mode: "Experience mode", status: "Status",
    active: "Active", disabled: "Disabled", mustChange: "Must change password", operator: "Platform operator",
    disable: "Disable", enable: "Enable", reset: "Issue one-time password", move: "Save", detach: "Remove from organization",
    empty: "No accounts yet.", you: "you",
    mfaCode: "MFA code", mfaOnce: "Set-up code of two-step sign-in for {user}. Hand it over apart from the password, valid for 72 hours:",
    otpTitle: "One-time password for {user}",
    otpBody: "Copy it now and hand it over in person or by a secure channel. It is shown only once and is not stored anywhere readable. At first sign-in the person must choose their own password.",
    disableHint: "Disabling ends every session of the account immediately.",
  },
  roles: { admin: "Admin", viewer: "Viewer" },
  modes: { easy: "Easy", professional: "Professional", expert: "Expert" },
  system: {
    create: "Assign a system", org: "Organization", name: "Name", kind: "Type", location: "Address or URL",
    locationHint: "e.g. https://portal.example.internal, 10.20.0.0/24 or erp01.internal", environment: "Environment",
    description: "Description (optional)", remove: "Remove", empty: "No systems assigned yet.", by: "Assigned by",
  },
  kinds: { web_app: "Web application", network: "Network", server: "Server", application: "Application", other: "Other" },
  environments: { production: "Production", staging: "Staging", development: "Development", lab: "Lab" },
  audit: { when: "When", who: "Who", action: "Action", target: "Target", empty: "No platform actions yet." },
  systemsPage: {
    title: "Systems and projects",
    intro: "Web applications, networks and servers assigned to your organization. Security testing will only ever target systems listed here and covered by an approved scope.",
    viewer: "Only administrators can add or remove systems.",
  },
  password: {
    title: "Change password", forced: "Your account was issued a one-time password. Choose your own password to continue.",
    current: "Current password", currentForced: "One-time password", next: "New password", confirm: "Repeat new password",
    hint: "At least 12 characters. A passphrase of several words is easier to remember and harder to guess.",
    submit: "Change password", pending: "Saving…", done: "Password changed. Other sessions of your account were ended.",
  },
  results: {
    saved: "Saved.", error: "The request failed. Nothing was changed.", duplicate_slug: "An organization with this short ID already exists.",
    duplicate_username: "This username is taken.", duplicate_name: "A system with this name already exists in the organization.",
    org_not_found: "The organization was not found.", not_found: "Not found.", too_many: "The limit is reached.",
    enrollment_not_needed: "This account does not need a set-up code.",
    self_change: "You cannot disable yourself, move yourself or reset your own password here.",
    no_organization: "The account has no organization yet: choose one first.", nothing_to_change: "Nothing to change.",
    invalid: "Check the values: one of them is not valid.", wrong_password: "The current password is wrong.",
    same_password: "The new password must differ from the current one.", mismatch: "The two new passwords differ.", directory_account: "This password belongs to the company directory. Change it there.",
    limited: "Too many attempts. Wait a minute and try again.",
  },
};

type Copy = typeof en;

const uz: Copy = {
  title: "Platforma boshqaruvi",
  intro: "Tashkilot va hisoblar oching, ularning roli va tajriba rejimini belgilang, tizimlarni biriktiring. Bu sahifani faqat platforma operatorlari ko‘radi.",
  operatorNote: "Operator huquqi faqat serverda beriladi (accounts grant-operator). Uni webdan hech kim, jumladan siz ham bera olmaysiz.",
  tabs: { orgs: "Tashkilotlar", accounts: "Hisoblar", systems: "Tizimlar", audit: "Audit" },
  kpi: { orgs: "Tashkilotlar", accounts: "Hisoblar", disabled: "O‘chirilgan", pending: "Parolni almashtirishi kerak", systems: "Tizimlar" },
  org: {
    create: "Yangi tashkilot", slug: "Qisqa ID (slug)", slugHint: "3–40 ta kichik harf, raqam va chiziqcha, masalan acme-bank",
    name: "Ko‘rinadigan nomi", members: "A’zolar", assets: "Qurilmalar", systems: "Tizimlar", created: "Yaratilgan", rename: "Nomini o‘zgartirish", empty: "Hali tashkilot yo‘q.",
  },
  account: {
    create: "Yangi hisob", username: "Foydalanuvchi nomi", usernameHint: "3–64: kichik harflar, raqamlar, nuqta, pastki chiziq, chiziqcha",
    org: "Tashkilot", none: "Tashkilotsiz", role: "Rol", mode: "Tajriba rejimi", status: "Holat",
    active: "Faol", disabled: "O‘chirilgan", mustChange: "Parolni almashtirishi kerak", operator: "Platforma operatori",
    disable: "O‘chirish", enable: "Yoqish", reset: "Bir martalik parol berish", move: "Saqlash", detach: "Tashkilotdan chiqarish",
    empty: "Hali hisob yo‘q.", you: "siz",
    mfaCode: "MFA kodi", mfaOnce: "{user} uchun ikki bosqichli kirishni ulash kodi. Paroldan alohida yetkazing, 72 soat amal qiladi:",
    otpTitle: "{user} uchun bir martalik parol",
    otpBody: "Uni hozir nusxalang va shaxsan yoki xavfsiz kanal orqali bering. U faqat bir marta ko‘rsatiladi va o‘qiladigan ko‘rinishda hech qayerda saqlanmaydi. Birinchi kirishda foydalanuvchi o‘z parolini tanlashi shart.",
    disableHint: "O‘chirish hisobning barcha sessiyalarini darhol tugatadi.",
  },
  roles: { admin: "Administrator", viewer: "Kuzatuvchi" },
  modes: { easy: "Oddiy", professional: "Professional", expert: "Ekspert" },
  system: {
    create: "Tizim biriktirish", org: "Tashkilot", name: "Nomi", kind: "Turi", location: "Manzil yoki URL",
    locationHint: "masalan https://portal.example.internal, 10.20.0.0/24 yoki erp01.internal", environment: "Muhit",
    description: "Tavsif (ixtiyoriy)", remove: "Olib tashlash", empty: "Hali tizim biriktirilmagan.", by: "Biriktirgan",
  },
  kinds: { web_app: "Web ilova", network: "Tarmoq", server: "Server", application: "Dastur", other: "Boshqa" },
  environments: { production: "Ishlab turgan", staging: "Sinov oldi", development: "Ishlab chiqish", lab: "Laboratoriya" },
  audit: { when: "Qachon", who: "Kim", action: "Amal", target: "Obyekt", empty: "Hali platforma amallari yo‘q." },
  systemsPage: {
    title: "Tizimlar va loyihalar",
    intro: "Tashkilotingizga biriktirilgan web ilovalar, tarmoqlar va serverlar. Xavfsizlik testlari faqat shu yerda ro‘yxatda bo‘lgan va tasdiqlangan ruxsat doirasiga kirgan tizimlarda o‘tkaziladi.",
    viewer: "Tizim qo‘shish va olib tashlash faqat administratorlarga ruxsat etilgan.",
  },
  password: {
    title: "Parolni almashtirish", forced: "Hisobingizga bir martalik parol berilgan. Davom etish uchun o‘z parolingizni tanlang.",
    current: "Joriy parol", currentForced: "Bir martalik parol", next: "Yangi parol", confirm: "Yangi parolni takrorlang",
    hint: "Kamida 12 belgi. Bir nechta so‘zdan iborat ibora eslab qolishga oson va topishga qiyin.",
    submit: "Parolni almashtirish", pending: "Saqlanmoqda…", done: "Parol almashtirildi. Hisobingizning boshqa sessiyalari tugatildi.",
  },
  results: {
    saved: "Saqlandi.", error: "So‘rov bajarilmadi. Hech narsa o‘zgarmadi.", duplicate_slug: "Bu qisqa ID bilan tashkilot allaqachon bor.",
    duplicate_username: "Bu foydalanuvchi nomi band.", duplicate_name: "Tashkilotda bu nomli tizim allaqachon bor.",
    org_not_found: "Tashkilot topilmadi.", not_found: "Topilmadi.", too_many: "Chegara to‘ldi.",
    enrollment_not_needed: "Bu hisobga ulash kodi kerak emas.",
    self_change: "Bu yerda o‘zingizni o‘chira olmaysiz, ko‘chira olmaysiz va o‘z parolingizni tiklay olmaysiz.",
    no_organization: "Hisobning hali tashkiloti yo‘q: avval tashkilotni tanlang.", nothing_to_change: "O‘zgartiradigan narsa yo‘q.",
    invalid: "Qiymatlarni tekshiring: biri noto‘g‘ri.", wrong_password: "Joriy parol noto‘g‘ri.",
    same_password: "Yangi parol joriysidan farq qilishi kerak.", mismatch: "Ikki yangi parol bir xil emas.", directory_account: "Bu parol kompaniya katalogida saqlanadi. Uni o‘sha yerda almashtiring.",
    limited: "Urinishlar ko‘p. Bir daqiqa kutib, qayta urinib ko‘ring.",
  },
};

const ru: Copy = {
  title: "Администрирование платформы",
  intro: "Создавайте организации и учётные записи, задавайте им роль и режим работы, закрепляйте за ними системы. Эту страницу видят только операторы платформы.",
  operatorNote: "Права оператора выдаются только на сервере (accounts grant-operator). Из веб-интерфейса их не может выдать никто, включая вас.",
  tabs: { orgs: "Организации", accounts: "Учётные записи", systems: "Системы", audit: "Аудит" },
  kpi: { orgs: "Организации", accounts: "Учётные записи", disabled: "Отключены", pending: "Должны сменить пароль", systems: "Системы" },
  org: {
    create: "Новая организация", slug: "Краткий ID (slug)", slugHint: "3–40 строчных букв, цифр и дефисов, например acme-bank",
    name: "Отображаемое название", members: "Участники", assets: "Устройства", systems: "Системы", created: "Создана", rename: "Переименовать", empty: "Организаций пока нет.",
  },
  account: {
    create: "Новая учётная запись", username: "Имя пользователя", usernameHint: "3–64: строчные буквы, цифры, точка, подчёркивание, дефис",
    org: "Организация", none: "Без организации", role: "Роль", mode: "Режим работы", status: "Состояние",
    active: "Активна", disabled: "Отключена", mustChange: "Должен сменить пароль", operator: "Оператор платформы",
    disable: "Отключить", enable: "Включить", reset: "Выдать одноразовый пароль", move: "Сохранить", detach: "Убрать из организации",
    empty: "Учётных записей пока нет.", you: "вы",
    mfaCode: "Код MFA", mfaOnce: "Код настройки двухэтапного входа для {user}. Передайте отдельно от пароля, действует 72 часа:",
    otpTitle: "Одноразовый пароль для {user}",
    otpBody: "Скопируйте его сейчас и передайте лично или по защищённому каналу. Он показывается только один раз и нигде не хранится в читаемом виде. При первом входе человек обязан выбрать свой пароль.",
    disableHint: "Отключение немедленно завершает все сессии учётной записи.",
  },
  roles: { admin: "Администратор", viewer: "Наблюдатель" },
  modes: { easy: "Простой", professional: "Профессиональный", expert: "Эксперт" },
  system: {
    create: "Закрепить систему", org: "Организация", name: "Название", kind: "Тип", location: "Адрес или URL",
    locationHint: "например https://portal.example.internal, 10.20.0.0/24 или erp01.internal", environment: "Среда",
    description: "Описание (необязательно)", remove: "Убрать", empty: "Системы пока не закреплены.", by: "Закрепил",
  },
  kinds: { web_app: "Веб-приложение", network: "Сеть", server: "Сервер", application: "Приложение", other: "Другое" },
  environments: { production: "Рабочая", staging: "Предрелизная", development: "Разработка", lab: "Лаборатория" },
  audit: { when: "Когда", who: "Кто", action: "Действие", target: "Объект", empty: "Действий на платформе пока нет." },
  systemsPage: {
    title: "Системы и проекты",
    intro: "Веб-приложения, сети и серверы, закреплённые за вашей организацией. Тестирование безопасности будет проводиться только для систем из этого списка, входящих в утверждённую область разрешений.",
    viewer: "Добавлять и убирать системы могут только администраторы.",
  },
  password: {
    title: "Смена пароля", forced: "Вашей учётной записи выдан одноразовый пароль. Чтобы продолжить, выберите собственный пароль.",
    current: "Текущий пароль", currentForced: "Одноразовый пароль", next: "Новый пароль", confirm: "Повторите новый пароль",
    hint: "Не менее 12 символов. Фразу из нескольких слов легче запомнить и труднее подобрать.",
    submit: "Сменить пароль", pending: "Сохранение…", done: "Пароль изменён. Остальные сессии вашей учётной записи завершены.",
  },
  results: {
    saved: "Сохранено.", error: "Запрос не выполнен. Ничего не изменено.", duplicate_slug: "Организация с таким кратким ID уже существует.",
    duplicate_username: "Это имя пользователя занято.", duplicate_name: "В организации уже есть система с таким названием.",
    org_not_found: "Организация не найдена.", not_found: "Не найдено.", too_many: "Достигнут лимит.",
    enrollment_not_needed: "Этой учётной записи код настройки не нужен.",
    self_change: "Здесь нельзя отключить себя, перенести себя или сбросить собственный пароль.",
    no_organization: "У учётной записи ещё нет организации: сначала выберите её.", nothing_to_change: "Нечего менять.",
    invalid: "Проверьте значения: одно из них некорректно.", wrong_password: "Неверный текущий пароль.",
    same_password: "Новый пароль должен отличаться от текущего.", mismatch: "Новые пароли не совпадают.", directory_account: "Этот пароль хранится в каталоге компании. Меняйте его там.",
    limited: "Слишком много попыток. Подождите минуту и повторите.",
  },
};

export const platformCopy: Record<Locale, Copy> = { uz, ru, en };
