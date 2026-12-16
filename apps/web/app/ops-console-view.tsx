"use client";

import { useRouter } from "next/navigation";
import { useEffect, useRef, useState, useSyncExternalStore, useTransition, type FormEvent, type KeyboardEvent } from "react";
import type { Locale } from "./messages";
import { useFullscreen } from "./live-hooks";
import { runConsoleCommand } from "./ops-console-actions";
import { ASK, QUICK, complete, consoleCopy, fillText, helpLines, type ConsoleZone, type Line } from "./ops-console";

type Entry = { id: number; input?: string; lines: Line[] };
const HISTORY = 50;
const noSubscription = () => () => {};
const remember = (key: string) => { try { sessionStorage.setItem(key, "1"); } catch { /* storage blocked */ } };

/**
 * The zone's operator console: a terminal for those who like to type, one-click buttons and small forms for
 * everyone else. Every answer ends with a plain-language next step.
 */
export function OpsConsole({ zone, locale, level, fullscreenLabels }: {
  zone: ConsoleZone; locale: Locale; level?: 1 | 2 | 3 | 4 | 5; fullscreenLabels: { on: string; off: string };
}) {
  const t = consoleCopy[locale];
  const router = useRouter();
  const frame = useRef<HTMLElement>(null);
  const screen = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const { on: full, toggle } = useFullscreen(frame);
  const [entries, setEntries] = useState<Entry[]>(() => [{ id: 0, lines: t.banner[zone].map((text, i) => ({ text, tone: i ? "dim" : "head" })) }]);
  const [value, setValue] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [cursor, setCursor] = useState(-1);
  const [pending, start] = useTransition();
  const [asks, setAsks] = useState<Record<string, string>>({});
  const nextId = useRef(1);

  useEffect(() => {
    const element = screen.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [entries, pending]);

  const run = (line: string) => {
    const command = line.trim();
    if (!command) return;
    setHistory((current) => [command, ...current.filter((c) => c !== command)].slice(0, HISTORY));
    setCursor(-1);
    setValue("");
    const id = nextId.current++;
    const name = command.split(/\s+/)[0].toLowerCase();
    if (name === "clear") { setEntries([]); return; }
    if (name === "help") {
      // Answered here: no round trip for the command list.
      setEntries((current) => [...current, { id, input: command, lines: helpLines(zone, t, command.split(/\s+/)[1]?.toLowerCase() ?? "") }]);
      return;
    }
    setEntries((current) => [...current, { id, input: command, lines: [] }]);
    start(async () => {
      let answer;
      try {
        answer = await runConsoleCommand(zone, locale, command);
      } catch {
        answer = { lines: [{ text: t.errors.unavailable, tone: "bad" as const }] };
      }
      if (answer.clear) { setEntries([]); return; }
      setEntries((current) => current.map((entry) => (entry.id === id ? { ...entry, lines: answer.lines } : entry)));
      if (answer.navigate) router.push(answer.navigate);
    });
  };

  const onKey = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowUp" || event.key === "ArrowDown") {
      event.preventDefault();
      const next = Math.max(-1, Math.min(history.length - 1, cursor + (event.key === "ArrowUp" ? 1 : -1)));
      setCursor(next);
      setValue(next < 0 ? "" : history[next]);
    } else if (event.key === "Tab" && !event.shiftKey && value.trim()) {
      // An empty line lets Tab move focus on, so the field never traps the keyboard.
      const options = complete(zone, value);
      if (options.length) {
        event.preventDefault();
        if (options.length === 1) setValue(options[0] + " ");
        else setEntries((current) => [...current, { id: nextId.current++, input: value, lines: [{ text: options.join("   "), tone: "dim" }] }]);
      }
    } else if (event.key === "l" && event.ctrlKey) {
      event.preventDefault();
      setEntries([]);
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    run(value);
  };

  return (
    <section ref={frame} className={`ops-console ops-${zone}${full ? " is-full" : ""}`} aria-labelledby={`ops-${zone}-title`}>
      <header className="ops-head">
        <div>
          <h2 id={`ops-${zone}-title`}><span className="ops-blink" aria-hidden="true">▮</span> {t.title[zone]}</h2>
          <p>{t.intro[zone]}</p>
        </div>
        <div className="ops-tools">
          {level && (
            <p className={`threatcon tc-${level}`} role="status" title={t.levels[level]}>
              <span>THREATCON</span>
              <span className="tc-bars" aria-hidden="true">{[5, 4, 3, 2, 1].map((n) => <i key={n} className={n >= level ? "on" : ""} />)}</span>
              <b>{level}</b>
              <span className="tc-text">{t.levels[level]}</span>
            </p>
          )}
          <button type="button" className="chip" onClick={toggle}>{full ? fullscreenLabels.off : fullscreenLabels.on}</button>
        </div>
      </header>

      <div className="ops-quick" role="group" aria-label={t.title[zone]}>
        {QUICK[zone].map((command) => (
          <button key={command} type="button" className="ops-chip" disabled={pending} onClick={() => run(command)}>
            {t.quick[command as keyof typeof t.quick]}
          </button>
        ))}
      </div>
      <div className="ops-asks">
        {ASK[zone].map((command) => (
          <form key={command} className="ops-ask" onSubmit={(event) => { event.preventDefault(); const v = (asks[command] ?? "").trim(); if (v) { run(`${command} ${v}`); setAsks((a) => ({ ...a, [command]: "" })); } }}>
            <label>
              <span>{t.ask[command]}</span>
              <input value={asks[command] ?? ""} onChange={(event) => setAsks((a) => ({ ...a, [command]: event.target.value }))}
                placeholder={t.askPlaceholder[command]} maxLength={120} spellCheck={false} autoComplete="off" />
            </label>
            <button type="submit" className="ops-go" disabled={pending} aria-label={t.ask[command]}>↵</button>
          </form>
        ))}
      </div>

      <div ref={screen} className="ops-screen" onClick={() => input.current?.focus()}>
        <div role="log" aria-live="polite">
        {entries.map((entry) => (
          <div key={entry.id} className="ops-entry">
            {entry.input !== undefined && <p className="ops-in"><span className="ops-prompt">{t.prompt[zone]}</span> {entry.input}</p>}
            {entry.lines.map((line, i) => <p key={i} className={`ops-out${line.tone ? ` t-${line.tone}` : ""}`}>{line.text}</p>)}
          </div>
        ))}
        </div>
        {pending && <p className="ops-out t-dim ops-wait" aria-hidden="true">…</p>}
        <form className="ops-line" onSubmit={submit}>
          <label htmlFor={`ops-${zone}-input`} className="ops-prompt">{t.prompt[zone]}</label>
          <input id={`ops-${zone}-input`} ref={input} value={value} onChange={(event) => setValue(event.target.value)} onKeyDown={onKey}
            placeholder={t.placeholder} maxLength={300} spellCheck={false} autoComplete="off" autoCapitalize="off" />
        </form>
      </div>
    </section>
  );
}

/**
 * The few seconds of "entering the zone": real figures typed out once per browser session. Skipped with any key
 * or click, and never shown when the person prefers reduced motion.
 */
export function ZoneBoot({ zone, locale, values }: { zone: ConsoleZone; locale: Locale; values: Record<string, number> }) {
  const t = consoleCopy[locale];
  const key = `nazar-boot-${zone}`;
  // Storage can be blocked by the browser: then the sequence is simply not shown.
  const fresh = useSyncExternalStore(noSubscription,
    () => { try { return !sessionStorage.getItem(key) && !window.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch { return false; } },
    () => false);
  const [shown, setShown] = useState(0);
  const [done, setDone] = useState(false);
  const lines = t.boot[zone].map((line) => fillText(line, values));
  // Remembered only when it ends, so the snapshot above stays "fresh" while the lines are being typed.
  const finish = () => { remember(key); setDone(true); };

  useEffect(() => {
    if (!fresh || done) return;
    const end = () => { remember(key); setDone(true); };
    const timers = lines.map((_, i) => window.setTimeout(() => setShown(i + 1), 260 * (i + 1)));
    timers.push(window.setTimeout(end, 260 * lines.length + 650));
    window.addEventListener("keydown", end);
    return () => { timers.forEach(window.clearTimeout); window.removeEventListener("keydown", end); };
    // lines are derived from props that do not change while the overlay is up
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fresh, done, key]);

  if (!fresh || done) return null;
  return (
    <div className={`zone-boot boot-${zone}`} role="status" aria-live="polite" onClick={finish}>
      <div className="boot-box">
        {lines.slice(0, shown).map((line) => <p key={line} className={line.startsWith("[+]") ? "ok" : ""}>{line}</p>)}
        <p className="boot-cursor" aria-hidden="true">▮</p>
        <p className="boot-skip">{t.boot.skip}</p>
      </div>
    </div>
  );
}
