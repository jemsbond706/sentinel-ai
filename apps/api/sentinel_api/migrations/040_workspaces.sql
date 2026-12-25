-- Four independent workspaces: which of them a person may enter, and which one a dashboard belongs to.
ALTER TABLE memberships ADD COLUMN IF NOT EXISTS workspaces text[]
    CHECK (workspaces <@ ARRAY['system', 'blue', 'red', 'ai']::text[]);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = current_schema() AND table_name = 'custom_dashboards' AND column_name = 'workspace') THEN
        ALTER TABLE custom_dashboards ADD COLUMN workspace text NOT NULL DEFAULT 'system'
            CHECK (workspace IN ('system', 'blue', 'red', 'ai'));
        -- Once, for dashboards made before workspaces existed: where their data belongs.
        UPDATE custom_dashboards SET workspace = 'red' WHERE layout::text ~ 'vulnerabilities|vulns_severity|risk_assets';
        UPDATE custom_dashboards SET workspace = 'blue'
         WHERE layout::text ~ '"(events|incidents|events_timeline|open_incidents|attackers|attacks_severity)"';
    END IF;
END $$;
-- Who has to fix a finding (the "owner" column of the remediation plan).
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS assignee_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL;
ALTER TABLE vulnerability_events DROP CONSTRAINT IF EXISTS vulnerability_events_kind_check;
ALTER TABLE vulnerability_events ADD CONSTRAINT vulnerability_events_kind_check
    CHECK (kind IN ('created', 'seen_again', 'status', 'assigned'));
