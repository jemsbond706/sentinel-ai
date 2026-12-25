import type { Locale } from "../messages";

export type Words = string | Partial<Record<Locale, string>>;
export type Viz = "stat" | "gauge" | "line" | "area" | "stacked" | "bars" | "hbar" | "donut" | "treemap" | "heatmap" | "sankey" | "table" | "state" | "map" | "progress" | "advice" | "bars3d";
export type MetricOp = "count" | "unique" | "sum" | "avg" | "min" | "max" | "median" | "p95" | "percent" | "rate" | "latency";
export type Filter = {
  field: string; op: "is" | "in" | "exists" | ">" | ">=" | "<" | "<="; value?: string | number | boolean | string[] | null;
  negate?: boolean; enabled?: boolean; pinned?: boolean;
};
export type Time = { last?: string; start?: string; end?: string };
export type Panel = {
  id: string; type: "query" | "source" | "metrics" | "advice" | "posture"; series?: string | null; title: Words; viz: Viz; x: number; y: number; w: number; h: number;
  dataset?: string; query?: string; metric?: { op: MetricOp; field?: string | null }; by?: string[]; over_time?: boolean; limit?: number;
  columns?: string[]; sort?: string | null; ascending?: boolean; all_time?: boolean; icon?: string; tint?: string; source_id?: string | null; statement?: string;
  unit?: string; warn?: number | null; critical?: number | null; good?: "up" | "down" | null; pinned?: boolean;
};
export type BoardSettings = { last?: string; refresh?: number; filters?: Filter[] };
export type Board = {
  id: string; name: Words; description: Words; category: string; folder: string; tags: string[]; visibility: "private" | "org";
  layout: Panel[]; settings: BoardSettings; version: number; workspace?: "system" | "blue" | "red" | "ai"; locked?: boolean; template: boolean; can_edit: boolean; can_create: boolean;
  favorite: boolean; owner?: string | null; signals: string[];
};
export type Cell = string | number | boolean | null;
export type PanelError = { error: { status: number; code: string; detail?: string; module?: string } };
export type ChartData = {
  kind: "chart"; rows: { t?: string; k?: string | null | (string | null)[]; v: number | null }[]; total: number | null; records: number;
  latest?: string | null; previous?: number | null; spark?: { t: string; v: number | null }[]; groups?: number;
  from: string; to: string; bucket: number | null; ignored: string[]; took_ms: number;
};
export type TableData = {
  kind: "table"; rows: Record<string, Cell>[]; columns: string[]; total: number; from: string; to: string; ignored: string[]; took_ms: number;
};
export type SourceData = { kind: "source"; columns: string[]; rows: Cell[][]; truncated: boolean; source: string; took_ms: number };
export type PanelData = ChartData | TableData | SourceData | AdviceData | PanelError;

export type Reason = { code: string; n?: number; same?: number; severity?: string; names?: string[]; usual?: number; z?: number; total?: number };
export type Priority = {
  score: number; level: "critical" | "high" | "attention" | "monitor" | "normal"; points: Record<string, number>; floor: number | null;
  reasons: Reason[]; affected: number; first: string | null; last: string | null; action: string | null; unavailable: string[];
};
export type AttentionItem = Priority & { id: string; name: Words; category: string };
export type AdviceData = Attention & { kind: "advice" };
export type Attention = { items: AttentionItem[]; checked: string[]; unavailable: string[]; generated_at: string };
export type LibraryItem = {
  id: string; name: Words; description: Words; category: string; tags: string[]; folder: string; template: boolean; can_edit: boolean; owner: string | null;
  visibility: string; version: number; priority: Priority; panels: number; datasets: string[]; updated_at?: string;
  shape: { x: number; y: number; w: number; h: number; viz: Viz }[];
  mark: { favorite: boolean; views: number; viewed_at: string | null; snoozed_until: string | null; useful: boolean | null };
};
export type Library = { dashboards: LibraryItem[]; total: number; categories: string[]; folders: string[]; can_create: boolean; can_export: boolean; can_ask: boolean };
export type FieldInfo = { name: string; type: "keyword" | "text" | "ip" | "number" | "date" | "bool"; values: string[]; group: boolean };
export type DatasetInfo = { key: string; time: boolean; columns: string[]; sort: string; workspaces: string[]; fields: FieldInfo[] };
export type Datasets = { datasets: DatasetInfo[]; aliases: Record<string, string>; can_export: boolean; can_ask: boolean };

export const words = (value: Words, locale: Locale): string =>
  typeof value === "string" ? value : value[locale] ?? value.uz ?? value.en ?? value.ru ?? "";
export const isError = (data: PanelData | undefined): data is PanelError => Boolean(data && "error" in data);
