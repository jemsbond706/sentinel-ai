-- Continuous security assessment (Red Team): every device, phone and AI asset is re-assessed on a schedule from
-- what Nazar already knows (inventory, monitoring, SNMP facts, vulnerabilities, SIEM, AI events) plus an expert
-- profile filled in by a person. Nazar never logs in to a device and never scans outside an approved scope.

-- What a person recorded about a device during an expert review (one row per inventory asset).
CREATE TABLE IF NOT EXISTS device_profiles (
    org_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    device_class text NOT NULL CHECK (device_class IN (
        'server', 'workstation', 'network', 'firewall', 'iot', 'camera', 'printer', 'storage', 'other')),
    os text NOT NULL DEFAULT '' CHECK (char_length(os) <= 80),
    os_version text NOT NULL DEFAULT '' CHECK (char_length(os_version) <= 80),
    firmware text NOT NULL DEFAULT '' CHECK (char_length(firmware) <= 80),
    last_update date,
    open_ports integer[] NOT NULL DEFAULT '{}'
        CHECK (cardinality(open_ports) <= 64 AND 0 < ALL (open_ports) AND 65536 > ALL (open_ports)),
    facts jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(facts) = 'object'),
    notes text NOT NULL DEFAULT '' CHECK (char_length(notes) <= 2000),
    updated_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, asset_id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE CASCADE
);

-- Phones and tablets: no fixed address, so they live in their own list.
CREATE TABLE IF NOT EXISTS mobile_devices (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 120),
    owner text NOT NULL DEFAULT '' CHECK (char_length(owner) <= 120),
    platform text NOT NULL CHECK (platform IN ('android', 'ios', 'other')),
    model text NOT NULL DEFAULT '' CHECK (char_length(model) <= 80),
    os_version text NOT NULL DEFAULT '' CHECK (char_length(os_version) <= 40),
    patch_level date,
    facts jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(facts) = 'object'),
    notes text NOT NULL DEFAULT '' CHECK (char_length(notes) <= 2000),
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS mobile_devices_name ON mobile_devices (org_id, lower(name));

-- Everything that has been assessed, with its latest risk. first_assessed_at shows when a new system was picked up.
CREATE TABLE IF NOT EXISTS assessment_subjects (
    org_id uuid NOT NULL REFERENCES organizations(id),
    kind text NOT NULL CHECK (kind IN ('asset', 'mobile', 'ai_asset', 'org')),
    subject_key text NOT NULL CHECK (char_length(subject_key) <= 64),
    name text NOT NULL CHECK (char_length(name) <= 160),
    category text NOT NULL CHECK (category IN ('infra', 'iot', 'mobile', 'ai', 'org')),
    risk smallint NOT NULL DEFAULT 0 CHECK (risk BETWEEN 0 AND 100),
    profiled boolean NOT NULL DEFAULT false,
    first_assessed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_assessed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, kind, subject_key)
);

CREATE TABLE IF NOT EXISTS assessment_findings (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL,
    subject_key text NOT NULL,
    code text NOT NULL CHECK (code ~ '^[a-z0-9_]{2,40}$'),
    category text NOT NULL CHECK (category IN ('infra', 'iot', 'mobile', 'ai', 'org')),
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    evidence text NOT NULL DEFAULT '' CHECK (char_length(evidence) <= 300),
    first_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    resolved_at timestamptz,
    reopened integer NOT NULL DEFAULT 0 CHECK (reopened >= 0),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, kind, subject_key, code),
    FOREIGN KEY (org_id, kind, subject_key) REFERENCES assessment_subjects(org_id, kind, subject_key) ON DELETE CASCADE,
    CHECK ((status = 'resolved') = (resolved_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS assessment_findings_open ON assessment_findings (org_id, status, severity);
CREATE INDEX IF NOT EXISTS assessment_findings_recent ON assessment_findings (org_id, greatest(first_seen, resolved_at) DESC);

CREATE TABLE IF NOT EXISTS assessment_state (
    org_id uuid PRIMARY KEY REFERENCES organizations(id),
    last_run_at timestamptz NOT NULL,
    duration_ms integer NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    subjects integer NOT NULL DEFAULT 0,
    opened integer NOT NULL DEFAULT 0,
    resolved integer NOT NULL DEFAULT 0
);
