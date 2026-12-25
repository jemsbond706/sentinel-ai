"use client";

import { useSyncExternalStore } from "react";
import { when } from "./boards/format";

const never = () => () => {};
/** The viewer's own clock. The server does not know that time zone, so the text appears once the browser takes over. */
export function LocalTime({ value, seconds = true }: { value: string | number; seconds?: boolean }) {
  const ready = useSyncExternalStore(never, () => true, () => false);
  return <time dateTime={new Date(value).toISOString()}>{ready ? when(value, seconds) : "··:··"}</time>;
}
