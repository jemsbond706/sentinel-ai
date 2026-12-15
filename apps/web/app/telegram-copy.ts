import type { Locale } from "./messages";

const en = {
  title: "Telegram",
  intro: "Get Nazar status, alerts and incidents in your private Telegram chat. The bot only reads: it cannot change anything.",
  botOnline: "Bot is online", botOffline: "Bot is not running", botOfflineHint: "An administrator starts it with the telegram profile (see docs/TELEGRAM_BOT.md).",
  linked: "Linked", notLinked: "Not linked", since: "since",
  getCode: "Get a link code", newCode: "Get a new code",
  steps: ["Tap “Open in Telegram”, or open the bot and send the code.", "The code works once and for 10 minutes.", "Answers come in this page's language and your current mode; change both in the bot under Settings."],
  open: "Open in Telegram", send: "Or send this to the bot:", expires: "Valid for 10 minutes, once.",
  notify: "Send new alerts and high or critical incidents", notifyOn: "Notifications on", notifyOff: "Notifications off", save: "Save",
  unlink: "Disconnect Telegram", unlinkHint: "The chat stops receiving anything at once.",
  privacy: "Messages contain device names, counts and times — never IP addresses or passwords. Telegram is an external service: link only a chat you control.",
  results: { saved: "Saved.", unlinked: "Telegram disconnected.", error: "Something went wrong. Try again.", too_many_codes: "Too many codes. Wait 10 minutes.", not_linked: "This account is not linked." },
};
type Copy = typeof en;

const uz: Copy = {
  title: "Telegram",
  intro: "Nazar holati, ogohlantirishlar va hodisalarni shaxsiy Telegram chatingizda oling. Bot faqat o‘qiydi: hech narsani o‘zgartira olmaydi.",
  botOnline: "Bot ishlayapti", botOffline: "Bot ishga tushirilmagan", botOfflineHint: "Administrator uni telegram profili bilan ishga tushiradi (docs/TELEGRAM_BOT.md).",
  linked: "Ulangan", notLinked: "Ulanmagan", since: "dan beri",
  getCode: "Ulash kodini olish", newCode: "Yangi kod olish",
  steps: ["«Telegramda ochish» tugmasini bosing yoki botni ochib kodni yuboring.", "Kod bir marta va 10 daqiqa ishlaydi.", "Javoblar shu sahifa tilida va joriy rejimingizda keladi; ikkalasini botdagi Sozlamalarda o‘zgartirish mumkin."],
  open: "Telegramda ochish", send: "Yoki botga shuni yuboring:", expires: "10 daqiqa, bir marta amal qiladi.",
  notify: "Yangi ogohlantirishlar va yuqori yoki kritik hodisalarni yuborish", notifyOn: "Xabarnoma yoqilgan", notifyOff: "Xabarnoma o‘chiq", save: "Saqlash",
  unlink: "Telegramni uzish", unlinkHint: "Chatga darhol hech narsa kelmay qoladi.",
  privacy: "Xabarlarda qurilma nomlari, sonlar va vaqt bo‘ladi — IP manzil va parollar hech qachon yuborilmaydi. Telegram tashqi xizmat: faqat o‘zingiz boshqaradigan chatni ulang.",
  results: { saved: "Saqlandi.", unlinked: "Telegram uzildi.", error: "Xatolik yuz berdi. Qayta urinib ko‘ring.", too_many_codes: "Kodlar juda ko‘p. 10 daqiqa kuting.", not_linked: "Bu hisob ulanmagan." },
};

const ru: Copy = {
  title: "Telegram",
  intro: "Получайте состояние Nazar, оповещения и инциденты в личном чате Telegram. Бот только читает: он ничего не может изменить.",
  botOnline: "Бот работает", botOffline: "Бот не запущен", botOfflineHint: "Администратор запускает его с профилем telegram (docs/TELEGRAM_BOT.md).",
  linked: "Подключено", notLinked: "Не подключено", since: "с",
  getCode: "Получить код подключения", newCode: "Получить новый код",
  steps: ["Нажмите «Открыть в Telegram» или откройте бота и отправьте код.", "Код действует один раз и 10 минут.", "Ответы приходят на языке этой страницы и в вашем текущем режиме; оба меняются в боте в Настройках."],
  open: "Открыть в Telegram", send: "Или отправьте боту:", expires: "Действует 10 минут, один раз.",
  notify: "Присылать новые оповещения и инциденты высокого и критического уровня", notifyOn: "Уведомления включены", notifyOff: "Уведомления выключены", save: "Сохранить",
  unlink: "Отключить Telegram", unlinkHint: "Чат сразу перестанет что-либо получать.",
  privacy: "В сообщениях — имена устройств, числа и время; IP-адреса и пароли не отправляются никогда. Telegram — внешний сервис: подключайте только свой чат.",
  results: { saved: "Сохранено.", unlinked: "Telegram отключён.", error: "Что-то пошло не так. Попробуйте ещё раз.", too_many_codes: "Слишком много кодов. Подождите 10 минут.", not_linked: "Эта учётная запись не подключена." },
};

export const telegramCopy: Record<Locale, Copy> = { uz, ru, en };
export type TelegramResult = keyof Copy["results"];
export const isTelegramResult = (value: unknown): value is TelegramResult =>
  typeof value === "string" && value in en.results;
