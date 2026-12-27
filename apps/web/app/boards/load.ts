import { cache } from "react";
import { cookies } from "next/headers";
import { loadLive } from "../live-data";
import { isWorkspace, workspaceCookie, workspaceIds, type WorkspaceId } from "../workspaces";
import type { Attention, Board, Datasets } from "./types";

export type Me = {
  username: string; first_name: string; last_name: string; middle_name: string; email: string; position: string; mode: string; organization: string;
  scope: "organization" | "units"; session_minutes: number | null; expires_at: string | null; role_key: string | null; role_name: string | null; home_dashboard: string;
  permissions: Record<string, string[]>; workspaces: string[]; simulated: boolean; home_workspace: string | null;
};
export const loadMe = cache(async () => {
  const me = await loadLive<Me>("/iam/me");
  if (!me || !Array.isArray(me.workspaces) || !me.permissions || typeof me.permissions !== "object"
      || Array.isArray(me.permissions) || !Object.values(me.permissions).every(Array.isArray)) return null;
  return me;
});
export const loadBoard = (id: string) => (/^(tpl:[a-z-]+|[0-9a-f-]{36})$/.test(id) ? loadLive<Board>(`/dashboards/${id}`) : Promise.resolve(null));
export const loadDatasets = async (): Promise<Datasets> => (await loadLive<Datasets>("/discover/datasets")) ?? { datasets: [], aliases: {}, can_export: false, can_ask: false };
/** Workspace named by the address, otherwise the last one used; only one this person may enter. */
export async function currentWorkspace(asked?: string): Promise<WorkspaceId> {
  const [me, store] = await Promise.all([loadMe(), cookies()]);
  const mine = me ? me.workspaces.filter(isWorkspace) : workspaceIds;
  const saved = store.get(workspaceCookie)?.value;
  return [asked, saved].filter(isWorkspace).find((id) => mine.includes(id)) ?? mine[0] ?? "system";
}
export const loadAttention = () => loadLive<Attention>("/dashboards/attention");
