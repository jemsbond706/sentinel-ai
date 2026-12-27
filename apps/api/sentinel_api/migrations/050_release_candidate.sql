-- The code an administrator needs, besides the password, to set up the second factor for the first time. It is issued on
-- the server or by another administrator and handed over separately, so whoever learned only the password cannot do it.
CREATE TABLE IF NOT EXISTS account_mfa_codes (
    account_id uuid PRIMARY KEY REFERENCES local_accounts (id) ON DELETE CASCADE,
    code_hash text NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

-- A web check that ended because its authorization was revoked or ran out while it was running.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'web_scans_states') THEN
    ALTER TABLE web_scans DROP CONSTRAINT IF EXISTS web_scans_state_check;
    ALTER TABLE web_scans ADD CONSTRAINT web_scans_states CHECK (state IN ('queued', 'running', 'done', 'failed', 'refused', 'stopped'));
  END IF;
END $$;

-- Where the hash chain of an organization's activity log stood, once a minute. The log is a file; these rows are in the
-- database, which the services can only add to, so entries that were cut off the end of the file are noticed.
CREATE TABLE IF NOT EXISTS activity_anchors (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    head text NOT NULL CHECK (head ~ '^[0-9a-f]{64}$'),
    at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS activity_anchors_newest ON activity_anchors (org_id, id DESC);
