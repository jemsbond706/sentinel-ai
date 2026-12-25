import { cache } from "react";
import { loadLive } from "../live-data";
import type { Attention, Board, Datasets } from "./types";

export type Me = {
  username: string; first_name: string; last_name: string; middle_name: string; email: string; position: string; mode: string; organization: string;
  scope: "organization" | "units"; session_minutes: number | null; expires_at: string | null; role_key: string | null; role_name: string | null; home_dashboard: string;
  permissions: Record<string, string[]>;
};
export const loadMe = cache(() => loadLive<Me>("/iam/me"));
export const loadBoard = (id: string) => (/^(tpl:[a-z-]+|[0-9a-f-]{36})$/.test(id) ? loadLive<Board>(`/dashboards/${id}`) : Promise.resolve(null));
export const loadDatasets = async (): Promise<Datasets> => (await loadLive<Datasets>("/discover/datasets")) ?? { datasets: [], aliases: {}, can_export: false, can_ask: false };
export const loadAttention = () => loadLive<Attention>("/dashboards/attention");
