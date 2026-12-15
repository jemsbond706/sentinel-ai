-- SIEM: security and device-health events extracted from syslog by the analyzer process.
CREATE TABLE IF NOT EXISTS security_events (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    syslog_id bigint NOT NULL,
    source_id uuid,
    occurred_at timestamptz NOT NULL,
    family text NOT NULL CHECK (family IN ('attack', 'system')),
    vendor text CHECK (char_length(vendor) <= 60),
    category text NOT NULL CHECK (char_length(category) <= 40),
    state text CHECK (state IN ('problem', 'recovered', 'info')),
    severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'information')),
    name text NOT NULL CHECK (char_length(name) <= 200),
    subject text CHECK (char_length(subject) <= 120),
    device text CHECK (char_length(device) <= 120),
    src_ip inet,
    dst_ip inet,
    src_port integer CHECK (src_port BETWEEN 0 AND 65535),
    dst_port integer CHECK (dst_port BETWEEN 0 AND 65535),
    src_country text CHECK (char_length(src_country) <= 60),
    action text CHECK (char_length(action) <= 60),
    repeats integer CHECK (repeats >= 0),
    message text NOT NULL DEFAULT '' CHECK (char_length(message) <= 500),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, syslog_id),
    FOREIGN KEY (org_id, source_id) REFERENCES syslog_sources(org_id, id) ON DELETE SET NULL (source_id)
);
CREATE INDEX IF NOT EXISTS security_events_recent ON security_events (org_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_events_attacker ON security_events (org_id, src_ip, occurred_at DESC)
    WHERE src_ip IS NOT NULL;

-- Per organization: the last syslog message the analyzer has read.
CREATE TABLE IF NOT EXISTS analyzer_state (
    org_id uuid PRIMARY KEY REFERENCES organizations(id),
    syslog_cursor bigint NOT NULL
);

CREATE TABLE IF NOT EXISTS analyzer_status (
    id smallint PRIMARY KEY CHECK (id = 1),
    heartbeat_at timestamptz NOT NULL,
    processed bigint NOT NULL DEFAULT 0
);
