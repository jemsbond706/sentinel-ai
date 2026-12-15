-- Audit trail for manual inventory changes. Rows outlive the asset on purpose (no FK to assets).
CREATE TABLE IF NOT EXISTS asset_events (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_id uuid NOT NULL,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL CHECK (action IN ('created', 'updated', 'deleted')),
    name text NOT NULL,
    address inet NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS asset_events_org ON asset_events (org_id, id DESC);
