"use client";

import { useRouter } from "next/navigation";
import { useTransition } from "react";

export function RefreshPentagi({ label }: { label: string }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  return <button type="button" className="btn" disabled={pending} aria-busy={pending} onClick={() => startTransition(() => router.refresh())}>{label}</button>;
}
