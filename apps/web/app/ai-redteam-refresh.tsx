"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

/** While a run is queued or running, pull the server view every few seconds so findings appear without a manual reload. */
export function AutoRefresh({ seconds = 4 }: { seconds?: number }) {
  const router = useRouter();
  useEffect(() => {
    const id = setInterval(() => router.refresh(), seconds * 1000);
    return () => clearInterval(id);
  }, [router, seconds]);
  return null;
}
