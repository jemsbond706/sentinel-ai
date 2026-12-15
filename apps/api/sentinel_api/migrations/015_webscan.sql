-- Passive web checks (OWASP ZAP baseline: spider + passive rules, safe mode, never active attacks) of
-- registered web systems, only inside an approved Scope Manager authorization.
CREATE TABLE IF NOT EXISTS web_scans (
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    id uuid NOT NULL,
    system_id uuid NOT NULL,
    target_url text NOT NULL CHECK (char_length(target_url) <= 300),
    authorization_id uuid,
    state text NOT NULL DEFAULT 'queued'
        CHECK (state IN ('queued', 'running', 'done', 'failed', 'refused')),
    reason text CHECK (reason IS NULL OR char_length(reason) <= 200),
    requested_by text NOT NULL,
    requester_id uuid,
    requested_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    pages integer,
    counts jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, system_id) REFERENCES systems(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS web_scans_queue ON web_scans (state, requested_at) WHERE state IN ('queued', 'running');
CREATE INDEX IF NOT EXISTS web_scans_recent ON web_scans (org_id, requested_at DESC);

CREATE TABLE IF NOT EXISTS web_findings (
    org_id uuid NOT NULL,
    scan_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    plugin_id text NOT NULL CHECK (char_length(plugin_id) <= 20),
    name text NOT NULL CHECK (char_length(name) <= 200),
    risk text NOT NULL CHECK (risk IN ('informational', 'low', 'medium', 'high')),
    confidence text NOT NULL CHECK (char_length(confidence) <= 20),
    instances integer NOT NULL DEFAULT 1,
    example_url text NOT NULL CHECK (char_length(example_url) <= 500),
    evidence text NOT NULL DEFAULT '' CHECK (char_length(evidence) <= 300),
    solution text NOT NULL DEFAULT '' CHECK (char_length(solution) <= 2000),
    reference text NOT NULL DEFAULT '' CHECK (char_length(reference) <= 1000),
    cwe integer,
    PRIMARY KEY (org_id, scan_id, id),
    FOREIGN KEY (org_id, scan_id) REFERENCES web_scans(org_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS webscan_worker_status (
    id smallint PRIMARY KEY CHECK (id = 1),
    heartbeat_at timestamptz NOT NULL,
    zap_version text CHECK (zap_version IS NULL OR char_length(zap_version) <= 40)
);
