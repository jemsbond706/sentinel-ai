-- Attached SOCs and continuous control assessment (agents C01-C12). Additive only.
-- Rollback: DROP the grc_ tables below and restore the two agent_id checks to '^[BSRAG][0-9]{2}$'.

-- The sixth group of agents (C) may be switched and run like the others.
ALTER TABLE cc_agent_settings DROP CONSTRAINT IF EXISTS cc_agent_settings_agent_id_check;
ALTER TABLE cc_agent_settings ADD CONSTRAINT cc_agent_settings_agent_id_check CHECK (agent_id ~ '^[BSRAGC][0-9]{2}$');
ALTER TABLE cc_tasks DROP CONSTRAINT IF EXISTS cc_tasks_agent_id_check;
ALTER TABLE cc_tasks ADD CONSTRAINT cc_tasks_agent_id_check CHECK (agent_id ~ '^[BSRAGC][0-9]{2}$');

-- An attached SOC, a site of it, or a security zone of a site. How many there are is data, not code.
-- mode 'local': its devices are in this Nazar (org_unit_id says which part of the organization).
-- mode 'remote': a separate deployment; only signed summaries it hands over are known here.
CREATE TABLE IF NOT EXISTS grc_units (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    parent_id uuid,
    kind text NOT NULL CHECK (kind IN ('soc', 'site', 'zone')),
    code text NOT NULL CHECK (code ~ '^[A-Z0-9][A-Z0-9-]{1,31}$'),
    name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 120),
    owner text NOT NULL DEFAULT '' CHECK (char_length(owner) <= 120),
    lead text NOT NULL DEFAULT '' CHECK (char_length(lead) <= 120),
    contact text NOT NULL DEFAULT '' CHECK (char_length(contact) <= 200),
    authorization_ref text NOT NULL DEFAULT '' CHECK (char_length(authorization_ref) <= 200),
    criticality text NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    classification text NOT NULL DEFAULT 'internal' CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    mode text NOT NULL DEFAULT 'local' CHECK (mode IN ('local', 'remote')),
    org_unit_id uuid,
    state text NOT NULL DEFAULT 'onboarding' CHECK (state IN ('onboarding', 'active', 'suspended', 'offboarded')),
    freshness_minutes integer NOT NULL DEFAULT 1440 CHECK (freshness_minutes BETWEEN 5 AND 43200),
    demo boolean NOT NULL DEFAULT false,
    -- The key summaries of a remote unit are signed with, encrypted (vault.py). Never returned after it is set.
    exchange_key bytea,
    created_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, code),
    FOREIGN KEY (org_id, parent_id) REFERENCES grc_units (org_id, id),
    FOREIGN KEY (org_id, org_unit_id) REFERENCES org_units (org_id, id) ON DELETE SET NULL (org_unit_id)
);

-- One version of a set of controls. The content of a version never changes once it left 'draft'; a change is a new
-- version. `seal` is the approver's mark on exactly this content (grc_policy.seal).
CREATE TABLE IF NOT EXISTS grc_profiles (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    key text NOT NULL CHECK (key ~ '^[a-z0-9][a-z0-9-]{1,39}$'),
    version integer NOT NULL CHECK (version >= 1),
    title text NOT NULL CHECK (char_length(title) BETWEEN 2 AND 160),
    framework text NOT NULL DEFAULT '' CHECK (char_length(framework) <= 300),
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'reviewed', 'approved', 'active', 'suspended', 'retired')),
    controls jsonb NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    seal text CHECK (seal ~ '^[0-9a-f]{64}$'),
    demo boolean NOT NULL DEFAULT false,
    created_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    reviewed_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    approved_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    reviewed_at timestamptz,
    approved_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, key, version)
);

-- A profile applied to a unit, or to the organization as a whole (unit_id IS NULL).
CREATE TABLE IF NOT EXISTS grc_assignments (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    unit_id uuid,
    active boolean NOT NULL DEFAULT true,
    created_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, profile_id) REFERENCES grc_profiles (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, unit_id) REFERENCES grc_units (org_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS grc_assignments_once ON grc_assignments (org_id, profile_id, COALESCE(unit_id, '00000000-0000-0000-0000-000000000000'::uuid));

-- "This control does not apply here" is a request one person makes and another decides.
CREATE TABLE IF NOT EXISTS grc_applicability (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    control text NOT NULL CHECK (control ~ '^[A-Z0-9][A-Z0-9.-]{1,23}$'),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 1000),
    state text NOT NULL DEFAULT 'requested' CHECK (state IN ('requested', 'approved', 'rejected', 'withdrawn')),
    requested_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    requester text NOT NULL DEFAULT '' CHECK (char_length(requester) <= 120),
    decided_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    decider text NOT NULL DEFAULT '' CHECK (char_length(decider) <= 120),
    decision_note text NOT NULL DEFAULT '' CHECK (char_length(decision_note) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    decided_at timestamptz,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, assignment_id) REFERENCES grc_assignments (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS grc_applicability_control ON grc_applicability (org_id, assignment_id, control, created_at DESC);

-- One pass of the assessment engine, with what it counted when it ended.
CREATE TABLE IF NOT EXISTS grc_runs (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    trigger text NOT NULL CHECK (trigger IN ('manual', 'scheduled', 'import')),
    requester text NOT NULL DEFAULT '' CHECK (char_length(requester) <= 120),
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    instances integer NOT NULL DEFAULT 0,
    summary jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS grc_runs_recent ON grc_runs (org_id, started_at DESC);

-- What one check said about one control of one assignment at one moment. Added to, never changed (roles.py): the
-- newest row of (assignment, control) is the standing, the older ones are its history.
CREATE TABLE IF NOT EXISTS grc_results (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    run_id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    unit_id uuid,
    control text NOT NULL,
    verdict text NOT NULL CHECK (verdict IN ('PASS', 'FAIL', 'PARTIAL', 'UNKNOWN', 'STALE', 'NOT_ASSESSED', 'NOT_APPLICABLE', 'ERROR', 'MANUAL_REVIEW_REQUIRED')),
    reason text NOT NULL CHECK (char_length(reason) <= 60),
    method text NOT NULL CHECK (method IN ('AUTOMATED', 'MANUAL', 'HYBRID')),
    check_key text,
    expected jsonb NOT NULL DEFAULT '{}',
    observed jsonb NOT NULL DEFAULT '{}',
    evidence jsonb NOT NULL DEFAULT '[]',
    population integer,
    sample integer,
    source text NOT NULL CHECK (source IN ('engine', 'import')),
    engine_version text NOT NULL,
    profile_digest text NOT NULL,
    checked_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, run_id) REFERENCES grc_runs (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, assignment_id) REFERENCES grc_assignments (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS grc_results_newest ON grc_results (org_id, assignment_id, control, id DESC);

-- A person's statement that a manual control is in place. It counts only after another person verified it, and only
-- until valid_until. evidence_ref names the document (a number, a hash); the document itself stays where it is.
CREATE TABLE IF NOT EXISTS grc_attestations (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    assignment_id uuid NOT NULL,
    control text NOT NULL CHECK (control ~ '^[A-Z0-9][A-Z0-9.-]{1,23}$'),
    statement text NOT NULL CHECK (char_length(statement) BETWEEN 10 AND 2000),
    evidence_ref text NOT NULL CHECK (char_length(evidence_ref) BETWEEN 3 AND 300),
    valid_until timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'submitted' CHECK (state IN ('submitted', 'verified', 'rejected')),
    submitted_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    submitter text NOT NULL DEFAULT '' CHECK (char_length(submitter) <= 120),
    reviewed_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    reviewer text NOT NULL DEFAULT '' CHECK (char_length(reviewer) <= 120),
    review_note text NOT NULL DEFAULT '' CHECK (char_length(review_note) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    reviewed_at timestamptz,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, assignment_id) REFERENCES grc_assignments (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS grc_attestations_control ON grc_attestations (org_id, assignment_id, control, created_at DESC);

-- The one corrective action of a control of an assignment: opened by a FAIL (or by missing evidence), closed only by
-- a fresh PASS of the same control, reopened and counted when it fails again.
CREATE TABLE IF NOT EXISTS grc_findings (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    assignment_id uuid NOT NULL,
    unit_id uuid,
    control text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('deviation', 'evidence')),
    verdict text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    state text NOT NULL DEFAULT 'OPEN' CHECK (state IN ('OPEN', 'IN_PROGRESS', 'READY_FOR_RETEST', 'CLOSED_VERIFIED')),
    owner text NOT NULL DEFAULT '' CHECK (char_length(owner) <= 120),
    plan text NOT NULL DEFAULT '' CHECK (char_length(plan) <= 2000),
    due_at timestamptz NOT NULL,
    opened_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz,
    recurrence integer NOT NULL DEFAULT 0 CHECK (recurrence >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, assignment_id, control),
    FOREIGN KEY (org_id, assignment_id) REFERENCES grc_assignments (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS grc_findings_open ON grc_findings (org_id, state, due_at);

-- A risk accepted for a time. It changes how the deviation is treated, never what the control's verdict is.
CREATE TABLE IF NOT EXISTS grc_exceptions (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    finding_id uuid NOT NULL,
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 1000),
    compensating text NOT NULL DEFAULT '' CHECK (char_length(compensating) <= 1000),
    expires_at timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'requested' CHECK (state IN ('requested', 'approved', 'rejected', 'revoked')),
    requested_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    requester text NOT NULL DEFAULT '' CHECK (char_length(requester) <= 120),
    decided_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    decider text NOT NULL DEFAULT '' CHECK (char_length(decider) <= 120),
    decision_note text NOT NULL DEFAULT '' CHECK (char_length(decision_note) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    decided_at timestamptz,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, finding_id) REFERENCES grc_findings (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS grc_exceptions_finding ON grc_exceptions (org_id, finding_id, created_at DESC);

-- Every summary handed out or taken in, by its number: the same one is never taken twice, an older one never at all.
CREATE TABLE IF NOT EXISTS grc_sync (
    org_id uuid NOT NULL,
    unit_id uuid NOT NULL,
    direction text NOT NULL CHECK (direction IN ('export', 'import')),
    sequence bigint NOT NULL CHECK (sequence >= 1),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    results integer NOT NULL DEFAULT 0,
    actor text NOT NULL DEFAULT '' CHECK (char_length(actor) <= 120),
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, unit_id, direction, sequence),
    FOREIGN KEY (org_id, unit_id) REFERENCES grc_units (org_id, id) ON DELETE CASCADE
);
