import type { Locale } from "./messages";

type Copy = {
  title: string;
  intro: string;
  on: string;
  off: string;
  enable: string;
  disable: string;
  working: string;
  adminOnly: string;
  enabledCount: string;
};

export const featuresCopy: Record<Locale, Copy> = {
  uz: {
    title: "Funksiyalar",
    intro: "Modullarni shu yerda yoqing yoki o‘chiring. O‘chirilgan modul chap menyudan yashiriladi; asosiy modullar (holat, ogohlantirish, insidentlar, SIEM) doim yoqiq.",
    on: "Yoqilgan",
    off: "O‘chirilgan",
    enable: "Yoqish",
    disable: "O‘chirish",
    working: "…",
    adminOnly: "Faqat administrator o‘zgartira oladi.",
    enabledCount: "{n} ta yoqilgan",
  },
  en: {
    title: "Features",
    intro: "Turn modules on or off here. A disabled module is hidden from the sidebar; core modules (status, alerts, incidents, SIEM) are always on.",
    on: "Enabled",
    off: "Disabled",
    enable: "Enable",
    disable: "Disable",
    working: "…",
    adminOnly: "Only an administrator can change these.",
    enabledCount: "{n} enabled",
  },
  ru: {
    title: "Функции",
    intro: "Включайте или отключайте модули здесь. Отключённый модуль скрывается из меню; основные модули (статус, оповещения, инциденты, SIEM) всегда включены.",
    on: "Включён",
    off: "Отключён",
    enable: "Включить",
    disable: "Отключить",
    working: "…",
    adminOnly: "Изменять может только администратор.",
    enabledCount: "включено: {n}",
  },
};
