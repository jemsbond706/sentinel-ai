-- Dashboard engine on top of custom_dashboards (035): ownership, folders, versions, personal marks, priority.
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 500);
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS category text NOT NULL DEFAULT 'custom' CHECK (char_length(category) <= 40);
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS folder text NOT NULL DEFAULT '' CHECK (char_length(folder) <= 80);
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS tags text[] NOT NULL DEFAULT '{}' CHECK (cardinality(tags) <= 12);
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS visibility text NOT NULL DEFAULT 'org' CHECK (visibility IN ('private', 'org'));
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS settings jsonb NOT NULL DEFAULT '{}';
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS version integer NOT NULL DEFAULT 1;
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS locked boolean NOT NULL DEFAULT false;
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS archived_at timestamptz;
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
CREATE INDEX IF NOT EXISTS custom_dashboards_recent ON custom_dashboards (org_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS dashboard_versions (
    org_id uuid NOT NULL,
    dashboard_id uuid NOT NULL,
    version integer NOT NULL,
    name text NOT NULL,
    layout jsonb NOT NULL,
    settings jsonb NOT NULL,
    saved_by text NOT NULL,
    saved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, dashboard_id, version),
    FOREIGN KEY (org_id, dashboard_id) REFERENCES custom_dashboards(org_id, id) ON DELETE CASCADE
);

-- `board` is a dashboard id or a template key ("tpl:..."), so templates can be favourites too.
CREATE TABLE IF NOT EXISTS dashboard_marks (
    org_id uuid NOT NULL REFERENCES organizations(id),
    account_id uuid NOT NULL REFERENCES local_accounts(id) ON DELETE CASCADE,
    board text NOT NULL CHECK (char_length(board) <= 60),
    favorite boolean NOT NULL DEFAULT false,
    views integer NOT NULL DEFAULT 0,
    viewed_at timestamptz,
    snoozed_until timestamptz,
    useful boolean,
    shown_score smallint,
    shown_at timestamptz,
    PRIMARY KEY (org_id, account_id, board)
);

CREATE TABLE IF NOT EXISTS dashboard_priority (
    org_id uuid PRIMARY KEY REFERENCES organizations(id),
    weights jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS saved_searches (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    owner_id uuid NOT NULL REFERENCES local_accounts(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    shared boolean NOT NULL DEFAULT false,
    body jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, owner_id, name)
);

-- Dashboards read events by severity and availability by time; both were sequential scans.
CREATE INDEX IF NOT EXISTS security_events_severity ON security_events (org_id, severity, occurred_at DESC);
CREATE INDEX IF NOT EXISTS monitoring_samples_time ON monitoring_samples (org_id, observed_at DESC);
