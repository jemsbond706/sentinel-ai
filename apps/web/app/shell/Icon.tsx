const paths = {
  home: "M3 11l9-8 9 8M5 10v10h5v-6h4v6h5V10",
  alert: "M12 3l10 18H2L12 3zM12 10v5M12 18v.5",
  server: "M4 4h16v6H4zM4 14h16v6H4zM8 7h.5M8 17h.5",
  globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9M12 3c-2.5 2.6-3.8 5.6-3.8 9s1.3 6.4 3.8 9",
  network: "M12 3v4M12 7H6v4M12 7h6v4M2 11h8v4H2zM14 11h8v4h-8zM6 15v3M18 15v3M3 18h6v3H3zM15 18h6v3h-6z",
  activity: "M3 12h4l3-8 4 16 3-8h4",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-5-5",
  bell: "M6 17V11a6 6 0 1 1 12 0v6l2 2H4l2-2zM10 21h4",
  bot: "M12 3v3M5 8h14v10H5zM9 13h.5M14.5 13h.5M3 12v3M21 12v3",
  maximize: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
  menu: "M4 6h16M4 12h16M4 18h16",
  star: "M12 3l2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9L12 3z",
  left: "M15 5l-7 7 7 7",
  right: "M9 5l7 7-7 7",
  down: "M6 9l6 6 6-6",
  grid: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  file: "M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6",
  terminal: "M4 5h16v14H4zM8 10l3 2-3 2M13 15h4",
  bug: "M9 8a3 3 0 0 1 6 0v8a3 3 0 0 1-6 0zM4 10h4M16 10h4M4 16h4M16 16h4M12 8v10",
  target: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
  book: "M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3zM5 17a3 3 0 0 1 3-3h11",
  close: "M6 6l12 12M18 6L6 18",
  user: "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM4 21a8 8 0 0 1 16 0",
  layers: "M12 3l9 5-9 5-9-5 9-5zM3 13l9 5 9-5",
  clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2",
  monitor: "M3 4h18v12H3zM8 20h8M12 16v4M6.5 10.5h2.5l1.5-3 2 5 1.5-2h3.5",
  shieldalert: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3zM12 8v5M12 16v.4",
  clipboard: "M6 5h12v16H6zM9 3h6v4H9zM9 11h1M12.5 11H15M9 15h1M12.5 15H15",
  check: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM8 12.5l2.8 2.8L16 9.5",
  chat: "M4 5h16v11H11l-4 4v-4H4z",
  bolt: "M13 3L5 14h6l-1 7 8-11h-6z",
  cpu: "M6 6h12v12H6zM10 10h4v4h-4zM9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3",
  bars: "M4 20V13h3v7zM10.5 20V9h3v11zM17 20V4h3v16zM3 20h18",
  gauge: "M4 18a9 9 0 1 1 16 0zM12 14l4-4",
  laptop: "M5 5h14v11H5zM2 19h20",
  database: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
  mesh: "M12 12L6 6M12 12l6-6M12 12l-6 6M12 12l6 6M5 3.5a1.8 1.8 0 1 0 0 3.6 1.8 1.8 0 0 0 0-3.6zM19 3.5a1.8 1.8 0 1 0 0 3.6 1.8 1.8 0 0 0 0-3.6zM5 17a1.8 1.8 0 1 0 0 3.6A1.8 1.8 0 0 0 5 17zM19 17a1.8 1.8 0 1 0 0 3.6 1.8 1.8 0 0 0 0-3.6z",
  lock: "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4M12 15v2",
  sitemap: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
  gear: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 2.5l1.2 2.8 2.9-1 1.4 2.7 3 .5-.6 3L22 12l-2.1 1.5.6 3-3 .5-1.4 2.7-2.9-1L12 21.5l-1.2-2.8-2.9 1-1.4-2.7-3-.5.6-3L2 12l2.1-1.5-.6-3 3-.5 1.4-2.7 2.9 1z",
  back: "M20 12H4M10 6l-6 6 6 6",
  spark: "M11 4l1.8 5.2L18 11l-5.2 1.8L11 18l-1.8-5.2L4 11l5.2-1.8zM19 3v4M17 5h4M19 17v4M17 19h4",
  building: "M5 21V7l5-3v17M10 9h9v12M3 21h18M13 12h1M16 12h1M13 15h1M16 15h1M7.5 9v.5M7.5 13v.5",
  calendar: "M4 6h16v15H4zM4 10h16M8 3v4M16 3v4",
  cmd: "M9 6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3z",
} as const;

export type IconName = keyof typeof paths;

export function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return (
    <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      <path d={paths[name]} />
    </svg>
  );
}
