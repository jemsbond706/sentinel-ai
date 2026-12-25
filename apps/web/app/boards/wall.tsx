"use client";

import { useEffect, useState } from "react";
import type { Locale } from "../messages";
import { boardCopy } from "./copy";
import type { Board, Datasets } from "./types";
import { BoardView } from "./view";

/** Monitor mode: favourites in turn. */
export function Wall({ locale, boards, datasets, every }: { locale: Locale; boards: Board[]; datasets: Datasets; every: number }) {
  const t = boardCopy[locale];
  const [at, setAt] = useState(0);
  const [paused, setPaused] = useState(false);
  useEffect(() => {
    if (paused || boards.length < 2) return;
    const timer = window.setTimeout(() => setAt((n) => (n + 1) % boards.length), every * 1000);
    return () => window.clearTimeout(timer);
  }, [at, paused, boards.length, every]);
  const board = boards[at % boards.length];
  return <BoardView key="wall" heading="h1" locale={locale} board={{ ...board, can_edit: false, can_create: false }} datasets={datasets} kiosk={<>
    <button type="button" className="btn small" onClick={() => setPaused(!paused)}>{paused ? t.play : t.pause}</button>
    <button type="button" className="btn small" onClick={() => setAt((at + 1) % boards.length)}>{t.next} {at + 1}/{boards.length}</button></>} />;
}
