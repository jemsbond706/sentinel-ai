"use client";

import { useEffect, useRef, type ReactNode } from "react";

/** A GET filter form that applies itself as soon as a select or checkbox changes. Text fields still submit on
 * Enter. Without JavaScript the submit button stays visible and the form works the same way. */
export function AutoFilter({ children, className = "inventory-form filter-row" }: { children: ReactNode; className?: string }) {
  const ref = useRef<HTMLFormElement>(null);
  useEffect(() => {
    const form = ref.current;
    if (!form) return;
    form.dataset.auto = "true";
    const onChange = (event: Event) => {
      const target = event.target as HTMLElement;
      if (target instanceof HTMLSelectElement || (target instanceof HTMLInputElement && target.type === "checkbox")) form.requestSubmit();
    };
    form.addEventListener("change", onChange);
    return () => form.removeEventListener("change", onChange);
  }, []);
  return <form ref={ref} className={className} method="get">{children}</form>;
}
