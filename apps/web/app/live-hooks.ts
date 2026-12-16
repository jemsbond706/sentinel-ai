"use client";

import { useEffect, useRef, useState, useSyncExternalStore, type RefObject } from "react";

const noSubscription = () => () => {};

/** False on the server and during hydration, so time- and locale-dependent text never mismatches. */
export function useMounted() {
  return useSyncExternalStore(noSubscription, () => true, () => false);
}

/** Polls a same-origin JSON feed; keeps the last good answer when a request fails. */
export function usePoll<T>(url: string, initial: T, ms: number): { data: T; failed: boolean; at: number } {
  const [state, setState] = useState({ data: initial, failed: false, at: 0 });
  useEffect(() => {
    let stop = false;
    const tick = async () => {
      if (document.hidden) return;
      try {
        const response = await fetch(url, { cache: "no-store" });
        if (!response.ok) throw new Error(String(response.status));
        const data: T = await response.json();
        if (!stop) setState({ data, failed: false, at: Date.now() });
      } catch {
        if (!stop) setState((s) => ({ ...s, failed: true }));
      }
    };
    const timer = window.setInterval(tick, ms);
    return () => { stop = true; window.clearInterval(timer); };
  }, [url, ms]);
  return state;
}

export function useFullscreen(target: RefObject<HTMLElement | null>) {
  const [on, setOn] = useState(false);
  useEffect(() => {
    const sync = () => setOn(document.fullscreenElement === target.current);
    document.addEventListener("fullscreenchange", sync);
    return () => document.removeEventListener("fullscreenchange", sync);
  }, [target]);
  const toggle = () => {
    if (document.fullscreenElement) void document.exitFullscreen();
    else void target.current?.requestFullscreen?.();
  };
  return { on, toggle };
}

/**
 * Sizes a canvas to its box (sharp on high-DPI screens) and runs `draw` every frame. `height` picks the drawing
 * height from the box width, so a map is never squeezed into a short strip. The latest `draw` is always used.
 */
export function useCanvas(
  height: (width: number, fullscreen: boolean) => number,
  draw: (context: CanvasRenderingContext2D, width: number, height: number, time: number) => void,
) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const latest = useRef(draw);
  useEffect(() => { latest.current = draw; });
  useEffect(() => {
    const element = canvas.current, wrapper = box.current;
    const context = element?.getContext("2d");
    if (!element || !wrapper || !context) return;
    let frame = 0, width = 0, tall = 0;
    const resize = () => {
      const ratio = window.devicePixelRatio || 1;
      width = wrapper.clientWidth;
      tall = Math.round(height(width, Boolean(document.fullscreenElement)));
      element.width = Math.round(width * ratio);
      element.height = Math.round(tall * ratio);
      element.style.height = `${tall}px`;
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
    };
    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(wrapper);
    document.addEventListener("fullscreenchange", resize);
    const loop = (time: number) => {
      latest.current(context, width, tall, time);
      frame = requestAnimationFrame(loop);
    };
    frame = requestAnimationFrame(loop);
    return () => { cancelAnimationFrame(frame); observer.disconnect(); document.removeEventListener("fullscreenchange", resize); };
  }, [height]);
  return { canvas, box };
}

export const prefersReducedMotion = () => typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
