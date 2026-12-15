-- Who deleted the activity log file, and when. Kept in PostgreSQL so deleting the file cannot erase it.
CREATE TABLE IF NOT EXISTS activity_log_resets (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    bytes_removed bigint NOT NULL CHECK (bytes_removed >= 0),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS activity_log_resets_org ON activity_log_resets (org_id, id DESC);
