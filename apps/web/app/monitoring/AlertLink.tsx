import type { ReactNode } from "react";
import { alertTarget, type AlertRow } from "../alert-rows";
import type { Locale } from "../messages";
import { references } from "./navigation";
import { ScopedLink } from "./ScopedLink";

/** Generate the destination in the same request that read the alert. */
export async function AlertLink({ locale, row, children, className }: {
  locale: Locale; row: Pick<AlertRow, "id" | "asset_id">; children: ReactNode; className?: string;
}) {
  const { target, id } = alertTarget(row);
  const refs = await references(target, [id]);
  return <ScopedLink locale={locale} target={target} reference={refs[id]} className={className}>{children}</ScopedLink>;
}
