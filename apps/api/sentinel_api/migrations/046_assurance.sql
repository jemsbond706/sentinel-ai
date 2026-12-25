-- Checks of the defence: catalogues of requirements, what was assessed against them, and offline replays of samples.
ALTER TABLE dc_sources ADD COLUMN IF NOT EXISTS synthetic boolean NOT NULL DEFAULT false;
ALTER TABLE pentest_findings DROP CONSTRAINT IF EXISTS pentest_findings_source_check;
ALTER TABLE pentest_findings ADD CONSTRAINT pentest_findings_source_check CHECK (source IN ('manual', 'sarif', 'zap', 'nuclei', 'trivy', 'grype', 'ocsf', 'kube-bench', 'nessus', 'openvas'));

CREATE TABLE IF NOT EXISTS control_records (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    standard text NOT NULL,
    edition text NOT NULL,
    control_id text NOT NULL,
    subject text NOT NULL DEFAULT '' CHECK (char_length(subject) <= 200),
    asset_id uuid,
    authorization_id uuid,
    status text NOT NULL CHECK (status IN ('partly', 'met', 'not_met', 'exception')),
    protection text NOT NULL DEFAULT '' CHECK (char_length(protection) <= 2000),
    risk text NOT NULL CHECK (risk IN ('critical', 'high', 'medium', 'low')),
    impact text NOT NULL DEFAULT '' CHECK (char_length(impact) <= 2000),
    remediation text NOT NULL DEFAULT '' CHECK (char_length(remediation) <= 4000),
    source text NOT NULL DEFAULT '' CHECK (char_length(source) <= 200),
    evidence uuid[] NOT NULL DEFAULT '{}',
    runs uuid[] NOT NULL DEFAULT '{}',
    owner_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    due_on date,
    retest_on date,
    retest_result text CHECK (retest_result IN ('passed', 'failed')),
    version integer NOT NULL DEFAULT 1,
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'approved')),
    approved_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    approved_at timestamptz,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE SET NULL (asset_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS control_records_one ON control_records (org_id, standard, control_id, lower(subject), coalesce(asset_id, '00000000-0000-0000-0000-000000000000'));
CREATE TABLE IF NOT EXISTS control_history (
    org_id uuid NOT NULL,
    record_id uuid NOT NULL,
    version integer NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL,
    body jsonb NOT NULL,
    PRIMARY KEY (org_id, record_id, version, action, at),
    FOREIGN KEY (org_id, record_id) REFERENCES control_records (org_id, id) ON DELETE CASCADE
);

-- One offline replay of a scenario's samples through a rule. No table of real events is read or written by it.
CREATE TABLE IF NOT EXISTS exercise_runs (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    scenario text NOT NULL,
    scenario_version text NOT NULL,
    fixture_sha256 text NOT NULL,
    rule_id uuid,
    rule_version integer,
    results jsonb NOT NULL,
    tp integer NOT NULL, fp integer NOT NULL, fn integer NOT NULL, tn integer NOT NULL,
    no_telemetry integer NOT NULL,
    delay_seconds real,
    passed boolean NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    approved_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    approved_at timestamptz,
    note text NOT NULL DEFAULT '' CHECK (char_length(note) <= 1000),
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS exercise_runs_scenario ON exercise_runs (org_id, scenario, seq DESC);
ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS scenario text;
