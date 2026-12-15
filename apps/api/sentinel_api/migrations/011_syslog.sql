-- Syslog ingestion. A sender is accepted only when its address falls inside a registered source network;
-- networks never overlap (across all organizations), so every accepted message belongs to exactly one org.
CREATE TABLE IF NOT EXISTS syslog_sources (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 80),
    network cidr NOT NULL,
    asset_id uuid,
    enabled boolean NOT NULL DEFAULT true,
    received bigint NOT NULL DEFAULT 0 CHECK (received >= 0),
    dropped bigint NOT NULL DEFAULT 0 CHECK (dropped >= 0),
    last_seen timestamptz,
    last_sender inet,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE SET NULL (asset_id),
    -- A source covers at most a /16 (IPv4) or /48 (IPv6): nobody can claim "the whole Internet".
    CHECK ((family(network) = 4 AND masklen(network) >= 16) OR (family(network) = 6 AND masklen(network) >= 48)),
    CONSTRAINT syslog_sources_no_overlap EXCLUDE USING gist (network inet_ops WITH &&)
);

CREATE TABLE IF NOT EXISTS syslog_messages (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    source_id uuid,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    sender inet NOT NULL,
    transport text NOT NULL CHECK (transport IN ('udp', 'tcp')),
    format text NOT NULL CHECK (format IN ('rfc5424', 'rfc3164', 'raw')),
    facility smallint NOT NULL CHECK (facility BETWEEN 0 AND 23),
    severity smallint NOT NULL CHECK (severity BETWEEN 0 AND 7),
    event_time timestamptz,
    hostname text CHECK (char_length(hostname) <= 255),
    app text CHECK (char_length(app) <= 48),
    procid text CHECK (char_length(procid) <= 128),
    msgid text CHECK (char_length(msgid) <= 32),
    message text NOT NULL CHECK (octet_length(message) <= 8192),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, source_id) REFERENCES syslog_sources(org_id, id) ON DELETE SET NULL (source_id)
);
CREATE INDEX IF NOT EXISTS syslog_messages_recent ON syslog_messages (org_id, id DESC);

CREATE INDEX IF NOT EXISTS syslog_messages_received ON syslog_messages (org_id, received_at);

-- One row written by the receiver process; the web page shows whether the receiver is alive.
CREATE TABLE IF NOT EXISTS syslog_receiver_status (
    id smallint PRIMARY KEY CHECK (id = 1),
    heartbeat_at timestamptz NOT NULL,
    port integer NOT NULL,
    retention_days integer NOT NULL,
    rate_per_source integer NOT NULL,
    burst_per_source integer NOT NULL,
    max_per_org bigint NOT NULL
);
