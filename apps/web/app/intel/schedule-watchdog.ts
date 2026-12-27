// Timetable snapshot labels. A recorded claim is not a live process heartbeat.
const copy = {
  uz: {
    title: "Oxirgi ish holati",
    note: "Jadval yozuvi, jonli worker holati emas. Vaqt chegarasi taxminiy tekshiruv nuqtasi.",
    no_history: "Tarix yo‘q",
    unknown: "Noma’lum",
    claimed: "Ish band qilingan",
    review_needed: "Tekshirish kerak",
    retry_wait: "Qayta urinish kutilmoqda",
    retry_due: "Qayta urinish vaqti kelgan",
    retry_not_current: "Joriy jadvalda qayta urinish yo‘q",
    retry_exhausted: "Urinishlar chegarasi",
    done: "Bajarilgan",
    failed: "Xato qayd etilgan",
    cancelled: "Bekor qilingan",
  },
  ru: {
    title: "Последняя запись задания",
    note: "Запись расписания, не состояние процесса в реальном времени. Время — ориентир для проверки.",
    no_history: "Нет истории",
    unknown: "Неизвестно",
    claimed: "Задание взято",
    review_needed: "Нужно проверить",
    retry_wait: "Ожидает повтора",
    retry_due: "Наступило время повтора",
    retry_not_current: "Повтор не в текущем расписании",
    retry_exhausted: "Лимит попыток",
    done: "Выполнено",
    failed: "Ошибка зарегистрирована",
    cancelled: "Отменено",
  },
  en: {
    title: "Latest job record",
    note: "Schedule record, not a live worker heartbeat. The time is a review threshold.",
    no_history: "No history",
    unknown: "Unknown",
    claimed: "Claim recorded",
    review_needed: "Review needed",
    retry_wait: "Waiting for retry",
    retry_due: "Retry time reached",
    retry_not_current: "Retry outside current schedule",
    retry_exhausted: "Retry limit",
    done: "Completed record",
    failed: "Failure recorded",
    cancelled: "Cancelled",
  },
} as const;

export function watchdogLabel(locale: keyof typeof copy, key: string): string {
  const words = copy[locale];
  return Object.hasOwn(words, key) ? words[key as keyof typeof words] : words.unknown;
}

export type Watchdog = { status: string; observed_at: string; review_after: string | null };

export function watchdogTone(status: string): "" | "warn" | "bad" | "info" | "good" {
  if (status === "review_needed" || status === "retry_not_current" || status === "retry_exhausted") return "warn";
  if (status === "failed") return "bad";
  if (status === "done") return "good";
  return status === "claimed" || status === "retry_wait" || status === "retry_due" ? "info" : "";
}
