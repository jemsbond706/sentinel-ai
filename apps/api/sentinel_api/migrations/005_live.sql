-- Sprint 5: live collector, operator-approved networks, SNMP profiles and syslog.

-- Networks an organization administrator has approved for live checks and discovery.
CREATE TABLE IF NOT EXISTS networks (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    cidr cidr NOT NULL,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, cidr)
);

CREATE TABLE IF NOT EXISTS network_events (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL CHECK (action IN ('added', 'removed')),
    cidr cidr NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS network_events_org ON network_events (org_id, id DESC);

-- SNMP credentials. Secret fields are Fernet ciphertext and are never returned by the API.
CREATE TABLE IF NOT EXISTS snmp_profiles (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    version text NOT NULL CHECK (version IN ('v2c', 'v3')),
    port integer NOT NULL DEFAULT 161 CHECK (port BETWEEN 1 AND 65535),
    community bytea,
    username text,
    auth_protocol text CHECK (auth_protocol IN ('SHA', 'SHA-256', 'SHA-512')),
    auth_key bytea,
    priv_protocol text CHECK (priv_protocol IN ('AES-128', 'AES-256')),
    priv_key bytea,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name),
    CHECK (
        (version = 'v2c' AND community IS NOT NULL)
        OR (version = 'v3' AND username IS NOT NULL AND auth_key IS NOT NULL
            AND priv_key IS NOT NULL AND auth_protocol IS NOT NULL AND priv_protocol IS NOT NULL)
    )
);

-- Live check settings and facts learned from the device.
ALTER TABLE assets ADD COLUMN IF NOT EXISTS live boolean NOT NULL DEFAULT false;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS check_icmp boolean NOT NULL DEFAULT true;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS tcp_ports integer[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(tcp_ports) <= 8);
ALTER TABLE assets ADD COLUMN IF NOT EXISTS snmp_profile_id uuid;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS syslog_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS vendor text;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS sys_name text;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS sys_descr text;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS sys_object_id text;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS uptime_seconds bigint;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS facts_at timestamptz;
DO $$ BEGIN
    ALTER TABLE assets ADD CONSTRAINT assets_snmp_profile_fk
        FOREIGN KEY (org_id, snmp_profile_id) REFERENCES snmp_profiles(org_id, id)
        ON DELETE SET NULL (snmp_profile_id);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
CREATE INDEX IF NOT EXISTS assets_live ON assets (org_id) WHERE live;
CREATE INDEX IF NOT EXISTS assets_syslog ON assets (address) WHERE syslog_enabled;

-- Allow live protocols and errors on samples.
ALTER TABLE monitoring_samples DROP CONSTRAINT IF EXISTS monitoring_samples_collector_protocol_check;
ALTER TABLE monitoring_samples ADD CONSTRAINT monitoring_samples_collector_protocol_check
    CHECK (collector_protocol IN ('icmp', 'snmpv3', 'snmpv2c', 'tcp'));
ALTER TABLE monitoring_samples DROP CONSTRAINT IF EXISTS monitoring_samples_collector_error_check;
ALTER TABLE monitoring_samples ADD CONSTRAINT monitoring_samples_collector_error_check
    CHECK (collector_error IN ('unreachable', 'timeout', 'refused', 'auth', 'out_of_scope', 'error'));
ALTER TABLE monitoring_samples ADD COLUMN IF NOT EXISTS detail jsonb;

-- Work queue for live discovery and on-demand probes, executed by the collector.
CREATE TABLE IF NOT EXISTS collector_jobs (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('discovery', 'probe')),
    cidr cidr,
    asset_id uuid,
    snmp_profile_id uuid,
    tcp_ports integer[] NOT NULL DEFAULT '{}',
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    requested_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    finished_at timestamptz,
    scanned integer NOT NULL DEFAULT 0,
    results jsonb NOT NULL DEFAULT '[]',
    error text,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS collector_jobs_queue ON collector_jobs (created_at) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS collector_jobs_recent ON collector_jobs (org_id, created_at DESC);

-- Liveness of background services, shown in the UI.
CREATE TABLE IF NOT EXISTS service_heartbeats (
    name text PRIMARY KEY,
    seen_at timestamptz NOT NULL,
    detail jsonb NOT NULL DEFAULT '{}'
);

-- Syslog messages received from inventory devices with syslog enabled.
CREATE TABLE IF NOT EXISTS syslog_messages (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    asset_id uuid,
    source inet NOT NULL,
    transport text NOT NULL CHECK (transport IN ('udp', 'tcp')),
    facility smallint,
    severity smallint CHECK (severity BETWEEN 0 AND 7),
    hostname text,
    app text,
    vendor text,
    event_type text,
    message text NOT NULL,
    fields jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE SET NULL (asset_id)
);
CREATE INDEX IF NOT EXISTS syslog_messages_recent ON syslog_messages (org_id, received_at DESC);
CREATE INDEX IF NOT EXISTS syslog_messages_severity ON syslog_messages (org_id, severity, received_at DESC);
