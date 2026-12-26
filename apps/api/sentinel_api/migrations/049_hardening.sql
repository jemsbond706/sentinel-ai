-- Where the password of an account is checked: here, or in the company directory (LDAP / Active Directory).
-- The rights always come from Nazar: a directory account opens nothing until someone adds it here.
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS auth_source text NOT NULL DEFAULT 'local';
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'local_accounts_auth_source') THEN
    ALTER TABLE local_accounts ADD CONSTRAINT local_accounts_auth_source CHECK (auth_source IN ('local', 'ldap'));
  END IF;
  -- How a syslog line arrived: 'tls' means the sender proved who it is with a certificate.
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'syslog_messages_transports') THEN
    ALTER TABLE syslog_messages DROP CONSTRAINT IF EXISTS syslog_messages_transport_check;
    ALTER TABLE syslog_messages ADD CONSTRAINT syslog_messages_transports CHECK (transport IN ('udp', 'tcp', 'tls')) NOT VALID;
  END IF;
END $$;
-- What a source must use at least. 'any' keeps what worked before; UDP lets anyone in the network write in its name.
ALTER TABLE syslog_sources ADD COLUMN IF NOT EXISTS transport text NOT NULL DEFAULT 'any' CHECK (transport IN ('any', 'tcp', 'tls'));
ALTER TABLE syslog_sources ADD COLUMN IF NOT EXISTS refused bigint NOT NULL DEFAULT 0;
-- Rows removed because the organization reached its limit before they were old enough: never silent.
ALTER TABLE syslog_sources ADD COLUMN IF NOT EXISTS trimmed_at timestamptz;

-- Alert mail. The server's address and password are in the environment of one service, never in the database.
CREATE TABLE IF NOT EXISTS mail_settings (
    org_id uuid PRIMARY KEY REFERENCES organizations (id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT false,
    recipients text[] NOT NULL DEFAULT '{}' CHECK (cardinality(recipients) <= 20),
    locale text NOT NULL DEFAULT 'uz' CHECK (locale IN ('uz', 'ru', 'en')),
    level text NOT NULL DEFAULT 'high' CHECK (level IN ('critical', 'high', 'medium')),
    cursor_at timestamptz NOT NULL DEFAULT now(),
    test_requested_at timestamptz,
    last_sent_at timestamptz,
    last_error text CHECK (length(last_error) <= 80),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS mail_log (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    group_id uuid NOT NULL,
    severity text NOT NULL,
    sent_at timestamptz NOT NULL DEFAULT now(),
    cleared_sent_at timestamptz,
    PRIMARY KEY (org_id, group_id)
);
CREATE TABLE IF NOT EXISTS mail_worker_status (
    id smallint PRIMARY KEY CHECK (id = 1),
    heartbeat_at timestamptz NOT NULL,
    configured boolean NOT NULL
);
