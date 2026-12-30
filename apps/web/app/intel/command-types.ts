/** What the API answers under /command-center. Texts (`text`, `title`, `reason`, `summary`) arrive in the asked language. */
export type Ref = { kind: string; id: string; label: string; href: string | null };
export type Control = { stopped: boolean; stopped_by: string | null; stopped_at: string | null; reason: string | null; mode: "observer" | "advisor" | "supervised" };
export type Can = { execute: boolean; approve: boolean; configure: boolean };
export type Summary = {
  control: Control; counts: { agents: number; by_group: Record<string, number>; by_implementation: Record<string, number>; by_health: Record<string, number> };
  tasks: { last_24h: number; failed_24h: number; waiting_approval: number }; connectors: { by_status: Record<string, number> }; can: Can;
};
export type AgentRow = {
  id: string; slug: string; name: string; group: string; kind: string; purpose: string; implementation: string; health: string; reason: string; enabled: boolean; visible: boolean;
  connectors: { key: string; name: string; status: string }[]; last_run: { id: string; state: string; finished_at: string | null } | null; schedule_minutes: number | null;
};
export type Fact = { text: string; refs: Ref[] };
export type Output = {
  status: "ok" | "evidence_insufficient"; summary: string; severity: string; confidence: number; observed_from: string; observed_to: string; facts: Fact[]; hypotheses: Fact[];
  missing_data: unknown[]; recommendations: unknown[]; proposed_actions: unknown[]; approval_needed: boolean; freshness: { newest_at: string | null; age_seconds: number | null; stale: boolean }; rule_version: string; demo: boolean;
};
export type Task = {
  id: string; agent_id: string; agent_name: string; state: string; trigger: string; requested_by: string | null; created_at: string; started_at: string | null; finished_at: string | null;
  duration_ms: number | null; window_hours: number; error: string | null; output: Output | null; events?: { at: string; kind: string; text: string }[];
};
export type AgentDetail = AgentRow & {
  inputs: unknown[]; outputs: unknown[]; tools: unknown[]; scopes: { module: string; action: string }[]; triggers: unknown[]; version: string; policy_version: string; input_schema: unknown; output_schema: unknown;
  tests: unknown[]; stats: { runs_7d: number; failed_7d: number; avg_ms: number | null; with_evidence: number }; runs: Task[]; can_run: boolean; cannot_run_reason: string | null;
};
export type Connector = {
  key: string; name: string; category: string; priority: string; adapter: "built" | "planned"; status: string; reason: string; last_seen: string | null; instances: number; href: string | null; used_by: string[]; verification: string;
};
export type Line = { text: string; level: string; refs: Ref[] };
export type Section = { key: string; title: string; lines: Line[] };
export type Briefing = { lang: string; hours: number; from: string; to: string; generated_at: string; mode: string; sections: Section[]; hidden: string[] };
export type Answer = { understood: boolean; intent: string | null; sections: Section[]; suggestions: string[] };
export type Plan = {
  id: string; action: string; action_text: string; target: string; reason: string; state: string; verdict: { allowed: boolean; code: string; text: string }; requested_by: string; requested_at: string; expires_at: string;
  decided_by: string | null; decided_at: string | null; execution: string; execution_text: string; mine: boolean;
};
export type Plans = { plans: Plan[]; actions: { key: string; text: string }[]; can_decide: boolean; can_propose: boolean };
export type AuditEntry = { seq: number; at: string; actor: string; action: string; text: string; hash: string };
export type Integrity = { ok: boolean; checked: number; broken_at: number | null };
