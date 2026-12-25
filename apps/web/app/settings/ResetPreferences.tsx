"use client";

import { useState } from "react";
import type { Locale } from "../messages";
import { say, type Words3, type WorkspaceId } from "../workspaces";

const words: Record<"text" | "act" | "done", Words3> = {
  text: ["Shu yo‘nalishda oxirgi dashboard, davr, filtrlar va menyu holati shu brauzerda eslab qolinadi.", "В этом браузере запоминаются последний дашборд, период, фильтры и состояние меню этого направления.", "This browser remembers the last dashboard, period, filters and menu state of this workspace."],
  act: ["Asl holatga qaytarish", "Сбросить", "Reset"], done: ["Qaytarildi", "Сброшено", "Reset done"],
};
export function ResetPreferences({ locale, user, id }: { locale: Locale; user: string; id: WorkspaceId }) {
  const [done, setDone] = useState(false);
  return <p className="nz-reset">{say(words.text, locale)} <button type="button" className="btn small" onClick={() => {
    try { for (const kind of ["last", "view", "sidebar", "groups"]) window.localStorage.removeItem(`nazar.${kind}.${user}.${id}`); } catch { /* nothing was kept */ }
    setDone(true);
  }}>{say(words.act, locale)}</button> <span role="status">{done ? say(words.done, locale) : ""}</span></p>;
}
