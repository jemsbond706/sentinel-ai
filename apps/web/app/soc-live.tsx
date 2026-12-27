"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, useTransition } from "react";
import { socCopy } from "./soc-copy";
import type { Locale } from "./messages";

const SECONDS = 10;

/** Live bar for the SOC console: auto-refreshes the server-rendered data on an interval,
 *  with a pause toggle and a last-updated clock. router.refresh() re-runs the page's fetch. */
export function SocLive({ locale }: { locale: Locale }) {
  const t = socCopy[locale];
  const router = useRouter();
  const [live, setLive] = useState(true);
  const [stamp, setStamp] = useState<string>("");
  const [pending, start] = useTransition();

  useEffect(() => {
    if (!live) return;
    const id = setInterval(() => {
      start(() => router.refresh());
      setStamp(new Date().toLocaleTimeString(locale === "uz" ? "uz-UZ" : locale));
    }, SECONDS * 1000);
    return () => clearInterval(id);
  }, [live, router, locale]);

  return (
    <div className="soc-live" role="status" aria-live="polite">
      <span className={`soc-pulse ${live ? "on" : "off"}`} aria-hidden="true" />
      <strong className={live ? "soc-live-on" : "soc-live-off"}>{live ? t.live : t.paused}</strong>
      {live && <span className="muted small">· {t.every.replace("{n}", String(SECONDS))}</span>}
      {stamp && <span className="muted small">· {t.updated} {stamp}</span>}
      <button type="button" className="button ghost small" onClick={() => setLive((v) => !v)}>
        {live ? t.pause : t.goLive}
      </button>
      {pending && <span className="soc-refreshing" aria-hidden="true" />}
    </div>
  );
}
