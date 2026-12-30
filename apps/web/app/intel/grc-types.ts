/** What the API answers under /command-center/grc. Worded fields (`*_name`, `*_text`, `title`, report lines) arrive in the asked language. */
export type Rights = { execute: boolean; approve: boolean; configure: boolean; export: boolean; scoped: boolean };
export type Score = { counts: Record<string, number>; applicable: number; decisive: number; undecided: number; coverage: number | null; pass_of_decisive: number | null; verified_pass: number | null };
export type Unit = {
  id: string; parent_id: string | null; kind: string; code: string; name: string; owner: string; lead: string; contact: string; authorization_ref: string; criticality: string; classification: string; mode: string;
  org_unit_id: string | null; org_unit: string | null; state: string; freshness_minutes: number; demo: boolean; has_key: boolean; profiles: number; link: string; last_verified_at: string | null; gaps: string[]; created_at: string;
};
export type Units = { units: Unit[]; scoped: boolean };
export type Evidence = { kind: string; id: string; label?: string };
export type Result = {
  verdict: string; reason: string; reason_text: string; expected: unknown; observed: unknown; evidence: Evidence[]; evidence_hidden: number; population: number | null; sample: number | null; source: string;
  checked_at: string; expires_at: string;
};
export type ControlItem = {
  id: string; domain: number; domain_name: string; title: string; method: string; check: string | null; check_name: string | null; params: unknown; severity: string; level: string; freshness_hours: number; owner: string; references: string[];
};
export type ControlRow = { assignment_id: string; unit: { id: string | null; code: string; name: string | null }; profile: { key: string; version: number }; demo: boolean; control: ControlItem; verdict: string; result: Result | null };
export type Controls = { score: Score; controls: ControlRow[] };
export type Waiting = { attestations: number; applicability: number; exceptions: number; profiles: number };
export type Run = { id: string; trigger: string; requester: string; started_at: string; finished_at: string | null; instances: number | null; summary: Partial<Score> | null };
export type Overview = {
  generated_at: string; engine_version: string; demo: boolean; score: Score; units: { id: string | null; code: string; name: string | null; link: string | null; score: Score }[];
  domains: { domain: number; name: string; score: Score }[]; heat: { unit: string; domain: number; counts: Record<string, number> }[]; links: Record<string, number>;
  findings: { open: number; overdue: number; deviations: number; accepted: number; exception_lapsed: number; without_owner: number }; waiting: Waiting | null; last_run: Run | null;
};
export type Exception = { id: string; reason: string; compensating: string; expires_at: string; state: string; requested_by: string; decided_by: string | null; decision_note: string | null; created_at: string; decided_at: string | null };
export type Finding = {
  id: string; seq: number; assignment_id: string; unit: { id: string | null; code: string; name: string | null }; control: string; title: string | null; domain: number | null; kind: string; verdict: string; severity: string;
  state: string; disposition: string; exception_lapsed: boolean; overdue: boolean; owner: string; plan: string; due_at: string; opened_at: string; closed_at: string | null; recurrence: number; exceptions: Exception[];
};
export type Findings = { findings: Finding[]; sla_days: Record<string, number> };
export type Attestation = {
  id: string; assignment_id?: string; control?: string; unit?: string; statement: string; evidence_ref: string; valid_until: string; state: string; submitter: string; reviewer: string | null; review_note: string | null;
  created_at: string; reviewed_at: string | null; own?: boolean;
};
export type Applicability = { id: string; reason: string; state: string; requester: string; decider: string | null; decision_note: string | null; created_at: string; decided_at: string | null };
export type ControlDetail = ControlRow & {
  history: { verdict: string; reason: string; reason_text: string; source: string; checked_at: string; expires_at: string }[]; attestations: Attestation[]; applicability: Applicability[]; finding: Finding | null;
};
export type Profile = {
  id: string; key: string; version: number; title: string; framework: string; state: string; digest: string; demo: boolean; created_at: string; reviewed_at: string | null; approved_at: string | null;
  controls: number; automated: number; manual: number; domains: number; assigned?: number;
};
export type Profiles = { profiles: Profile[]; domains_total: number };
export type ProfileDetail = Profile & {
  created_by: string | null; reviewed_by: string | null; approved_by: string | null; seal_intact: boolean | null; changes: { added: string[]; removed: string[]; changed: string[] } | null; items: ControlItem[];
};
export type Assignment = {
  id: string; unit: { id: string | null; code: string; name: string | null }; profile: { id: string; key: string; version: number; title: string; state: string }; in_scope: boolean; remote: boolean; controls: number; created_at: string;
};
export type Check = { key: string; name: string; levels: string[]; params: { name: string; default: number; min: number; max: number }[] };
export type Checks = { checks: Check[]; domains: { domain: number; name: string }[] };
export type Effectiveness = {
  generated_at: string; trend: { at: string; trigger: string; applicable: number | null; decisive: number | null; counts: Record<string, number> | null; coverage: number | null; verified_pass: number | null }[];
  detection: { score: Score; controls: ControlRow[] }; corrective: { open: number; closed_verified: number; overdue: number; recurrences: number; median_days_to_close: number | null };
};
export type Report = { generated_at: string; mode: string; demo: boolean; score: Score; sections: { key: string; title: string; lines: string[] }[] };
