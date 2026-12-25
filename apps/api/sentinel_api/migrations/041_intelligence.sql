-- Security intelligence: identity and passports, services and dependencies, scores, detections, investigations,
-- evidence, reports, connectors, recovery. Only new tables and new nullable columns; nothing existing is removed.

-- What people know about an asset beyond its address. NULL means "not known", never "no".
CREATE TABLE IF NOT EXISTS asset_details (
    org_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    subtype text CHECK (char_length(subtype) <= 40),
    model text CHECK (char_length(model) <= 120),
    criticality smallint CHECK (criticality BETWEEN 1 AND 4),
    owner_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    location text CHECK (char_length(location) <= 120),
    warranty_until date,
    backup_required boolean,
    last_backup_at timestamptz,
    last_backup_ok boolean,
    backup_source text CHECK (char_length(backup_source) <= 80),
    duplicate_of uuid,
    updated_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, asset_id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, duplicate_of) REFERENCES assets (org_id, id) ON DELETE SET NULL (duplicate_of),
    CHECK (duplicate_of IS DISTINCT FROM asset_id)
);
CREATE TABLE IF NOT EXISTS asset_identifiers (
    org_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('serial', 'mac', 'hostname', 'agent_id', 'cloud_id', 'ip')),
    value text NOT NULL CHECK (char_length(value) BETWEEN 1 AND 200),
    source text NOT NULL CHECK (char_length(source) BETWEEN 1 AND 80),
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, asset_id, kind, value, source),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS asset_identifiers_value ON asset_identifiers (org_id, kind, lower(value));
-- A person's answer about a pair that looks like one device (a < b).
CREATE TABLE IF NOT EXISTS identity_decisions (
    org_id uuid NOT NULL,
    a uuid NOT NULL,
    b uuid NOT NULL,
    same boolean NOT NULL,
    decided_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    decided_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, a, b),
    CHECK (a < b),
    FOREIGN KEY (org_id, a) REFERENCES assets (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, b) REFERENCES assets (org_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS passport_versions (
    org_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    version integer NOT NULL,
    digest text NOT NULL,
    body jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, asset_id, version),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE CASCADE
);

-- Digital twin: business services and parts that are not inventory assets, and what depends on what.
CREATE TABLE IF NOT EXISTS twin_nodes (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('service', 'application', 'database', 'storage', 'container', 'vlan',
        'vpn', 'internet', 'ups', 'power', 'datacenter')),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    criticality smallint CHECK (criticality BETWEEN 1 AND 4),
    recovery_minutes integer CHECK (recovery_minutes BETWEEN 1 AND 43200),
    owner_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    unit_id uuid,
    notes text NOT NULL DEFAULT '' CHECK (char_length(notes) <= 1000),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, unit_id) REFERENCES org_units (org_id, id) ON DELETE SET NULL (unit_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS twin_nodes_name ON twin_nodes (org_id, kind, lower(name));
-- source_id needs target_id. Rows of one source with the same alternative are interchangeable: one is enough.
CREATE TABLE IF NOT EXISTS twin_links (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    source_id uuid NOT NULL,
    target_id uuid NOT NULL,
    alternative text CHECK (char_length(alternative) BETWEEN 1 AND 40),
    evidence text NOT NULL DEFAULT '' CHECK (char_length(evidence) <= 300),
    confidence smallint NOT NULL DEFAULT 100 CHECK (confidence BETWEEN 0 AND 100),
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    valid_from timestamptz NOT NULL DEFAULT now(),
    valid_to timestamptz,
    PRIMARY KEY (org_id, id),
    CHECK (source_id <> target_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS twin_links_live ON twin_links (org_id, source_id, target_id) WHERE valid_to IS NULL;

CREATE TABLE IF NOT EXISTS score_history (
    org_id uuid NOT NULL REFERENCES organizations(id),
    day date NOT NULL,
    score text NOT NULL,
    value smallint NOT NULL CHECK (value BETWEEN 0 AND 100),
    inputs jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, day, score)
);
CREATE TABLE IF NOT EXISTS score_weights (
    org_id uuid PRIMARY KEY REFERENCES organizations(id),
    weights jsonb NOT NULL,
    updated_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS detection_rules (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    body text NOT NULL CHECK (char_length(body) <= 20000),
    version integer NOT NULL DEFAULT 1,
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'active', 'disabled', 'deprecated')),
    owner_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    fixtures jsonb NOT NULL DEFAULT '{"positive": [], "negative": []}',
    tested_version integer,
    tested_at timestamptz,
    test_ok boolean,
    test_report jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id)
);
CREATE TABLE IF NOT EXISTS detection_history (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    rule_id uuid NOT NULL,
    version integer NOT NULL,
    action text NOT NULL,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    body text NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, rule_id) REFERENCES detection_rules (org_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS investigations (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL,
    value text NOT NULL CHECK (char_length(value) BETWEEN 1 AND 200),
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    state text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed')),
    conclusion text NOT NULL DEFAULT '' CHECK (char_length(conclusion) <= 4000),
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz,
    PRIMARY KEY (org_id, id)
);
CREATE TABLE IF NOT EXISTS investigation_notes (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    investigation_id uuid NOT NULL,
    author_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    text text NOT NULL CHECK (char_length(text) BETWEEN 1 AND 4000),
    reference jsonb,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, investigation_id) REFERENCES investigations (org_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence_items (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    source text NOT NULL CHECK (char_length(source) BETWEEN 1 AND 200),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
    media_type text NOT NULL,
    size integer NOT NULL CHECK (size BETWEEN 1 AND 200000),
    sha256 text NOT NULL,
    content bytea NOT NULL,
    incident_id uuid,
    investigation_id uuid,
    collected_at timestamptz NOT NULL,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, incident_id) REFERENCES incidents (org_id, id) ON DELETE SET NULL (incident_id),
    FOREIGN KEY (org_id, investigation_id) REFERENCES investigations (org_id, id) ON DELETE SET NULL (investigation_id)
);
-- Chain of custody: append only, the application has no route that changes or removes a line.
CREATE TABLE IF NOT EXISTS evidence_log (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    evidence_id uuid NOT NULL,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL CHECK (action IN ('registered', 'viewed', 'downloaded', 'verified', 'mismatch')),
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, evidence_id) REFERENCES evidence_items (org_id, id)
);

CREATE TABLE IF NOT EXISTS briefings (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL,
    language text NOT NULL,
    starts_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL,
    version integer NOT NULL DEFAULT 1,
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'approved', 'archived')),
    body jsonb NOT NULL,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    decided_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    decided_at timestamptz,
    PRIMARY KEY (org_id, id)
);

CREATE TABLE IF NOT EXISTS calendar_items (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('audit', 'certificate', 'license', 'backup', 'maintenance', 'other')),
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    due_on date NOT NULL,
    asset_id uuid,
    owner_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    done_at timestamptz,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE SET NULL (asset_id)
);
CREATE TABLE IF NOT EXISTS lessons (
    org_id uuid NOT NULL,
    incident_id uuid NOT NULL,
    cause text NOT NULL CHECK (char_length(cause) BETWEEN 1 AND 2000),
    worked text NOT NULL DEFAULT '' CHECK (char_length(worked) <= 2000),
    improve text NOT NULL DEFAULT '' CHECK (char_length(improve) <= 2000),
    author_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, incident_id),
    FOREIGN KEY (org_id, incident_id) REFERENCES incidents (org_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS shift_handovers (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    starts_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL,
    facts jsonb NOT NULL,
    note text NOT NULL DEFAULT '' CHECK (char_length(note) <= 4000),
    from_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    to_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    accepted_at timestamptz,
    PRIMARY KEY (org_id, id)
);
CREATE TABLE IF NOT EXISTS advice_state (
    org_id uuid NOT NULL REFERENCES organizations(id),
    key text NOT NULL,
    state text NOT NULL CHECK (state IN ('snoozed', 'dismissed')),
    until timestamptz,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, key)
);

-- Integration engine. A plugin is a declarative manifest: it holds no code.
CREATE TABLE IF NOT EXISTS org_plugins (
    org_id uuid NOT NULL REFERENCES organizations(id),
    plugin_id text NOT NULL,
    version text NOT NULL,
    manifest jsonb NOT NULL,
    previous jsonb,
    enabled boolean NOT NULL DEFAULT true,
    installed_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    installed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, plugin_id)
);
CREATE TABLE IF NOT EXISTS connectors (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    plugin_id text NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    settings jsonb NOT NULL DEFAULT '{}',
    secret bytea,
    token_hash text UNIQUE,
    enabled boolean NOT NULL DEFAULT true,
    interval_minutes integer NOT NULL DEFAULT 15 CHECK (interval_minutes BETWEEN 1 AND 1440),
    last_try_at timestamptz,
    last_ok_at timestamptz,
    last_error text,
    failures integer NOT NULL DEFAULT 0,
    next_try_at timestamptz,
    received bigint NOT NULL DEFAULT 0,
    stored bigint NOT NULL DEFAULT 0,
    duplicates bigint NOT NULL DEFAULT 0,
    rejected bigint NOT NULL DEFAULT 0,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS connectors_name ON connectors (org_id, lower(name));
CREATE TABLE IF NOT EXISTS connector_log (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    connector_id uuid NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL,
    ok boolean NOT NULL,
    detail jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, connector_id) REFERENCES connectors (org_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS org_indicators (
    org_id uuid NOT NULL REFERENCES organizations(id),
    kind text NOT NULL CHECK (kind IN ('ip', 'domain', 'hash', 'url')),
    value text NOT NULL CHECK (char_length(value) BETWEEN 1 AND 500),
    label text NOT NULL DEFAULT '' CHECK (char_length(label) <= 200),
    confidence smallint CHECK (confidence BETWEEN 0 AND 100),
    connector_id uuid,
    valid_until timestamptz,
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, kind, value)
);
-- Events from connectors have no syslog line; `origin` is the hash that recognises a repeated delivery.
ALTER TABLE security_events ALTER COLUMN syslog_id DROP NOT NULL;
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS connector_id uuid;
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS origin text;
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS received_at timestamptz;
CREATE UNIQUE INDEX IF NOT EXISTS security_events_origin ON security_events (org_id, connector_id, origin) WHERE origin IS NOT NULL;
CREATE INDEX IF NOT EXISTS security_events_target ON security_events (org_id, dst_ip, occurred_at DESC) WHERE dst_ip IS NOT NULL;

CREATE TABLE IF NOT EXISTS recovery_policy (
    org_id uuid PRIMARY KEY REFERENCES organizations(id),
    mode text NOT NULL DEFAULT 'recommend' CHECK (mode IN ('observe', 'recommend', 'approval', 'low_risk')),
    stopped boolean NOT NULL DEFAULT false,
    updated_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS recovery_runs (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    problem text NOT NULL,
    subject text NOT NULL,
    subject_name text NOT NULL,
    action text NOT NULL,
    action_version integer NOT NULL,
    state text NOT NULL CHECK (state IN ('waiting', 'running', 'recovered', 'failed', 'rolled_back', 'rejected')),
    automatic boolean NOT NULL DEFAULT false,
    evidence jsonb NOT NULL,
    steps jsonb NOT NULL DEFAULT '[]',
    requested_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    decided_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    finished_at timestamptz,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS recovery_runs_recent ON recovery_runs (org_id, subject, requested_at DESC);

-- Second sign-in factor (TOTP). The secret is sealed with NAZAR_SECRET_KEY.
CREATE TABLE IF NOT EXISTS account_mfa (
    account_id uuid PRIMARY KEY REFERENCES local_accounts(id) ON DELETE CASCADE,
    secret bytea NOT NULL,
    confirmed_at timestamptz,
    last_step bigint NOT NULL DEFAULT 0,
    recovery text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS intelligence_status (
    id smallint PRIMARY KEY CHECK (id = 1),
    heartbeat_at timestamptz NOT NULL
);

-- Findings can also come from a connector (DefectDojo, Dependency-Track).
ALTER TABLE vulnerabilities DROP CONSTRAINT IF EXISTS vulnerabilities_source_check;
ALTER TABLE vulnerabilities ADD CONSTRAINT vulnerabilities_source_check CHECK (source IN ('manual', 'pentest', 'import'));
