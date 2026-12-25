-- Four independent workspaces: which of them a person may enter, and which one a dashboard belongs to.
ALTER TABLE memberships ADD COLUMN IF NOT EXISTS workspaces text[]
    CHECK (workspaces <@ ARRAY['system', 'blue', 'red', 'ai']::text[]);
ALTER TABLE custom_dashboards ADD COLUMN IF NOT EXISTS workspace text NOT NULL DEFAULT 'system'
    CHECK (workspace IN ('system', 'blue', 'red', 'ai'));
-- Who has to fix a finding (the "owner" column of the remediation plan).
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS assignee_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL;
ALTER TABLE vulnerability_events DROP CONSTRAINT IF EXISTS vulnerability_events_kind_check;
ALTER TABLE vulnerability_events ADD CONSTRAINT vulnerability_events_kind_check
    CHECK (kind IN ('created', 'seen_again', 'status', 'assigned'));
