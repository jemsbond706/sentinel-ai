"use client";

import { useFormStatus } from "react-dom";

export function Submit({ label, pending, className = "button" }: { label: string; pending: string; className?: string }) {
  const { pending: submitting } = useFormStatus();
  return <button className={className} disabled={submitting}>{submitting ? pending : label}</button>;
}
