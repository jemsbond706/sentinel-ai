-- Experience mode assigned to an account when its credentials are issued. It is a display default, not a
-- permission: what a person may do is decided by the membership role on the server.
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS experience_mode text NOT NULL DEFAULT 'professional'
    CHECK (experience_mode IN ('easy', 'professional', 'expert'));
