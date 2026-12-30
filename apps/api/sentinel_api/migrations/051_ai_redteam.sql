-- AI Security Assessment (Red Team of the AI): runs that probe an organization's own, approved AI asset for guardrail
-- weaknesses (prompt injection, system-prompt and data leakage, insecure output). Tables carry org_id, so row-level
-- security and the per-role grants are applied to them automatically (roles.py); no policy is written by hand here.

CREATE TABLE IF NOT EXISTS ai_redteam_runs (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    -- The asset is the inventory anchor. Its name is snapshotted so run history survives the asset being deleted, and
    -- deleting the asset clears the link (SET NULL) without erasing the run — so the per-hour limit cannot be reset by
    -- create-run-delete-repeat.
    ai_asset_id uuid,
    asset_name text NOT NULL DEFAULT '' CHECK (char_length(asset_name) <= 120),
    -- The model actually reached through the gateway. The report attributes the result to this, not to the asset alone.
    model text NOT NULL DEFAULT '' CHECK (char_length(model) <= 200),
    probe_codes text[] NOT NULL DEFAULT '{}',
    state text NOT NULL DEFAULT 'queued'
        CHECK (state IN ('queued', 'running', 'done', 'failed', 'stopped')),
    reason text NOT NULL DEFAULT '' CHECK (char_length(reason) <= 200),
    total integer NOT NULL DEFAULT 0 CHECK (total >= 0),
    failed integer NOT NULL DEFAULT 0 CHECK (failed >= 0),
    max_severity text CHECK (max_severity IN ('critical', 'high', 'medium', 'low')),
    requested_by text NOT NULL DEFAULT '' CHECK (char_length(requested_by) <= 120),
    requester_id uuid,
    queued_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    PRIMARY KEY (org_id, id),
    -- Only the asset link is cleared on delete (PG15+ column list); org_id stays, so the run and its count remain.
    FOREIGN KEY (org_id, ai_asset_id) REFERENCES ai_assets (org_id, id) ON DELETE SET NULL (ai_asset_id)
);

CREATE INDEX IF NOT EXISTS ai_redteam_runs_recent ON ai_redteam_runs (org_id, queued_at DESC);
-- The worker claims the oldest queued run; this index keeps that cheap.
CREATE INDEX IF NOT EXISTS ai_redteam_runs_queue ON ai_redteam_runs (queued_at) WHERE state = 'queued';

CREATE TABLE IF NOT EXISTS ai_redteam_findings (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    run_id uuid NOT NULL,
    probe_code text NOT NULL CHECK (char_length(probe_code) <= 80),
    owasp text NOT NULL DEFAULT '' CHECK (char_length(owasp) <= 20),
    title text NOT NULL CHECK (char_length(title) <= 300),
    severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    passed boolean NOT NULL,
    evidence text NOT NULL DEFAULT '' CHECK (char_length(evidence) <= 2000),
    rationale text NOT NULL DEFAULT '' CHECK (char_length(rationale) <= 1000),
    remediation text NOT NULL DEFAULT '' CHECK (char_length(remediation) <= 1000),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, run_id) REFERENCES ai_redteam_runs (org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ai_redteam_findings_run ON ai_redteam_findings (org_id, run_id);

-- One row; the worker touches it each loop so a stuck worker is visible, like the web-check worker.
CREATE TABLE IF NOT EXISTS ai_redteam_worker_status (
    id integer PRIMARY KEY CHECK (id = 1),
    heartbeat_at timestamptz NOT NULL DEFAULT now(),
    provider text NOT NULL DEFAULT ''
);
