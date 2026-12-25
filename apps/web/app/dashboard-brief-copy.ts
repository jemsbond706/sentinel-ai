import type { Locale } from "./messages";

export type Posture = "good" | "attention" | "critical";

export type Brief = {
  posture: Posture;
  headline: string;
  highlights: string[];
  action: string;
  facts?: Record<string, number | string>;
  generated_at: string | null;
  model: string | null;
  ai_used: boolean;
  stale: boolean;
};

export const POSTURES: readonly Posture[] = ["good", "attention", "critical"];

type Copy = {
  title: string;
  subtitle: string;
  action: string;
  refresh: string;
  refreshing: string;
  aiBadge: string;
  computedBadge: string;
  staleNote: string;
  postures: Record<Posture, string>;
  when: string;
  aiHint: string;
};

export const briefCopy: Record<Locale, Copy> = {
  uz: {
    title: "Vaziyat sharhi",
    subtitle: "Tizim holati oddiy tilda — bir qarashda tushunarli",
    action: "Keyingi qadam",
    refresh: "AI bilan qayta yozish",
    refreshing: "AI yozmoqda…",
    aiBadge: "AI yozgan",
    computedBadge: "Avtomatik hisoblangan",
    staleNote: "Bu sharh eskirgan — yangilash tavsiya etiladi",
    postures: { good: "Barqaror", attention: "E’tibor kerak", critical: "Jiddiy" },
    when: "Yangilangan",
    aiHint: "Mahalliy AI model hozirgi raqamlarni jonli tilda qayta yozadi (bir necha soniya).",
  },
  en: {
    title: "Situation brief",
    subtitle: "Your security posture in plain language — clear at a glance",
    action: "Next step",
    refresh: "Rewrite with AI",
    refreshing: "AI is writing…",
    aiBadge: "Written by AI",
    computedBadge: "Computed automatically",
    staleNote: "This brief is getting old — a refresh is recommended",
    postures: { good: "Steady", attention: "Needs attention", critical: "Serious" },
    when: "Updated",
    aiHint: "The local AI model rewrites the current figures in natural language (a few seconds).",
  },
  ru: {
    title: "Сводка ситуации",
    subtitle: "Состояние безопасности простыми словами — понятно с первого взгляда",
    action: "Следующий шаг",
    refresh: "Переписать с ИИ",
    refreshing: "ИИ пишет…",
    aiBadge: "Написано ИИ",
    computedBadge: "Рассчитано автоматически",
    staleNote: "Сводка устарела — рекомендуется обновить",
    postures: { good: "Стабильно", attention: "Требует внимания", critical: "Серьёзно" },
    when: "Обновлено",
    aiHint: "Локальная модель ИИ переписывает текущие цифры простым языком (несколько секунд).",
  },
};
