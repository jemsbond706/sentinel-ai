"use client";

import { useEffect, useState } from "react";
import type { Locale } from "../../../messages";
import { Icon } from "../../../shell/Icon";
import { say, type Words3 } from "../../../workspaces";
import { scenarios, type Scenario } from "./scenarios";
import styles from "./lab.module.css";

export function Lab({ locale }: { locale: Locale }) {
  const [scenario, select] = useState(scenarios[0]);
  return <div className={styles.lab}>
    <header className="page-head">
      <div>
        <h1><Icon name="grid" size={22} /> {say(["Laboratoriya", "Лаборатория", "Lab"], locale)}</h1>
        <p className="muted">{say([
          "Sinov loglari faqat shu sahifada ishlaydi. Asosiy tizimga hodisa yozilmaydi.",
          "Тестовые журналы остаются на этой странице. События не попадут в рабочую систему.",
          "Test logs stay on this page. No events are written to the live system.",
        ], locale)}</p>
      </div>
      <span className="chip">{say(["Simulyatsiya", "Симуляция", "Simulation"], locale)}</span>
    </header>
    <div className={styles.choices}>
      {scenarios.map(item => <button key={item.id} className="btn" aria-pressed={scenario === item} onClick={() => select(item)}>
        <Icon name={item.icon} /> {say(item.title, locale)}
      </button>)}
    </div>
    <Replay key={scenario.id} scenario={scenario} locale={locale} />
  </div>;
}

function Replay({ scenario, locale }: { scenario: Scenario; locale: Locale }) {
  const t = (words: Words3) => say(words, locale);
  const { events } = scenario;
  const [index, setIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const last = index === events.length - 1;
  const current = events[index];

  function seek(next: number) {
    setPlaying(false);
    setIndex(next);
  }

  useEffect(() => {
    if (!playing || last) return;
    const timer = window.setTimeout(() => {
      setIndex(index + 1);
      if (index + 2 === events.length) setPlaying(false);
    }, 4000 / speed);
    return () => window.clearTimeout(timer);
  }, [events.length, index, last, playing, speed]);

  const records = events.slice(0, index + 1).map(({ detail, ...event }) =>
    ({ ...event, description: t(detail), synthetic: true, scenario: scenario.id }));
  const download = "data:application/json;charset=utf-8," + encodeURIComponent(JSON.stringify(records, null, 2));

  return <section className={styles.replay} aria-label={t(scenario.title)}>
    <div className={`panel ${styles.controls}`}>
      <button className="btn primary" onClick={() => {
        if (last) setIndex(0);
        setPlaying(!playing);
      }}>
        {playing ? t(["Pauza", "Пауза", "Pause"]) : last ? t(["Takrorlash", "Повторить", "Replay"])
          : index ? t(["Davom etish", "Продолжить", "Resume"]) : t(["Boshlash", "Запустить", "Start"])}
      </button>
      <button className="btn" disabled={last} onClick={() => seek(index + 1)}>
        {t(["Keyingi bosqich", "Следующий шаг", "Next step"])} <Icon name="right" size={14} />
      </button>
      <button className="btn" onClick={() => seek(0)}>{t(["Boshiga", "В начало", "Reset"])}</button>
      <select aria-label={t(["Tezlik", "Скорость", "Speed"])} value={speed} onChange={e => setSpeed(Number(e.target.value))}>
        {[1, 2, 4].map(n => <option key={n} value={n}>{n}×</option>)}
      </select>
      <a className="button" href={download} download={`nazar-lab-${scenario.id}.json`}>
        <Icon name="file" size={15} /> {t(["Logni yuklash", "Скачать журнал", "Download log"])}
      </a>
    </div>
    <div className={styles.columns}>
      <section className="panel">
        <h2>{t(scenario.title)} <span className="muted">{index + 1} / {events.length}</span></h2>
        <ol className={styles.steps}>
          {events.map((event, i) => <li key={event.time}>
            <button aria-current={i === index ? "step" : undefined} onClick={() => seek(i)}>
              <Icon name={i < index ? "check" : i === index ? "activity" : "clock"} />
              <strong>{event.source}</strong>
              <code>+{event.time}</code>
            </button>
          </li>)}
        </ol>
      </section>
      <section className={`panel ${styles.detail}`}>
        <div role="status">
          <span className="chip">{last ? t(["Yakunlandi", "Завершено", "Complete"]) : t(["Bosqich", "Шаг", "Step"]) + " " + (index + 1)}</span>
          <h2>{t(current.detail)}</h2>
        </div>
        <h3><Icon name="terminal" size={16} /> {t(["Sinov loglari", "Тестовый журнал", "Test logs"])}</h3>
        <ol className={styles.logs}>
          {records.toReversed().map(row => <li key={row.time}>
            <code>+{row.time} · {row.source}</code>
            <code>{row.log}</code>
          </li>)}
        </ol>
      </section>
    </div>
  </section>;
}
