-- Detection Engineering Center, Purple Team lab replays, Red Team report imports and the IOC catalogue.
-- Nothing here is read by a sensor: a published rule is downloaded and installed by an administrator by hand.

CREATE TABLE IF NOT EXISTS rule_library (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    format text NOT NULL CHECK (format IN ('sigma', 'yara', 'wazuh', 'suricata', 'correlation')),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 300),
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'published', 'disabled')),
    version integer NOT NULL DEFAULT 1,
    body text NOT NULL CHECK (char_length(body) <= 65536),
    sha256 text NOT NULL,
    techniques text[] NOT NULL DEFAULT '{}',
    level text,
    origin text NOT NULL DEFAULT 'human' CHECK (origin IN ('human', 'ai', 'scenario', 'import')),
    fp_notes text NOT NULL DEFAULT '' CHECK (char_length(fp_notes) <= 2000),
    validation jsonb NOT NULL,
    regression jsonb,
    approved_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    approved_at timestamptz,
    approved_version integer,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS rule_library_state ON rule_library (org_id, format, state);

CREATE TABLE IF NOT EXISTS rule_library_versions (
    org_id uuid NOT NULL,
    rule_id uuid NOT NULL,
    version integer NOT NULL,
    body text NOT NULL,
    sha256 text NOT NULL,
    validation jsonb NOT NULL,
    author_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    at timestamptz NOT NULL DEFAULT now(),
    note text NOT NULL DEFAULT '' CHECK (char_length(note) <= 1000),
    PRIMARY KEY (org_id, rule_id, version),
    FOREIGN KEY (org_id, rule_id) REFERENCES rule_library (org_id, id) ON DELETE CASCADE
);

-- Every change to a rule, chained: each row holds the hash of the one before, so a removed or edited row shows.
CREATE TABLE IF NOT EXISTS rule_library_events (
    org_id uuid NOT NULL REFERENCES organizations(id),
    seq bigint GENERATED ALWAYS AS IDENTITY,
    rule_id uuid NOT NULL,
    version integer NOT NULL,
    action text NOT NULL,
    actor_id uuid,  -- no foreign key: the hash chain covers it, so deleting an account must not change it
    at timestamptz NOT NULL DEFAULT now(),
    detail jsonb NOT NULL DEFAULT '{}',
    prev_hash text NOT NULL,
    hash text NOT NULL,
    PRIMARY KEY (org_id, seq)
);
CREATE INDEX IF NOT EXISTS rule_library_events_rule ON rule_library_events (org_id, rule_id, seq);

-- One offline replay of a lab scenario. Its figures stay here and never enter the statistics of real events.
CREATE TABLE IF NOT EXISTS purple_runs (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    scenario text NOT NULL,
    scenario_version text NOT NULL,
    fixture_sha256 text NOT NULL,
    rules jsonb NOT NULL,
    skipped text[] NOT NULL DEFAULT '{}',
    scorecard jsonb NOT NULL,
    result jsonb NOT NULL,
    retest jsonb,
    previous_id uuid,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS purple_runs_scenario ON purple_runs (org_id, scenario, seq DESC);

-- A report the Red Team produced earlier (Nmap, Caldera, Metasploit). Read once; no tool is started.
CREATE TABLE IF NOT EXISTS purple_imports (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    format text NOT NULL CHECK (format IN ('nmap', 'caldera', 'metasploit')),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    synthetic boolean NOT NULL,
    summary jsonb NOT NULL,
    events jsonb NOT NULL,
    techniques text[] NOT NULL DEFAULT '{}',
    sha256 text NOT NULL,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS purple_imports_once ON purple_imports (org_id, sha256);

CREATE TABLE IF NOT EXISTS ioc_catalog (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    type text NOT NULL CHECK (type IN ('ip', 'domain', 'url', 'sha256', 'sha1', 'md5', 'cert_sha256')),
    value text NOT NULL CHECK (char_length(value) BETWEEN 1 AND 2048),
    source text NOT NULL CHECK (char_length(source) BETWEEN 1 AND 200),
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now(),
    confidence text NOT NULL DEFAULT 'medium' CHECK (confidence IN ('low', 'medium', 'high')),
    incident_id uuid,
    expires_at timestamptz,
    evidence_id text,
    note text NOT NULL DEFAULT '' CHECK (char_length(note) <= 2000),
    synthetic boolean NOT NULL DEFAULT false,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS ioc_catalog_value ON ioc_catalog (org_id, type, lower(value));
CREATE INDEX IF NOT EXISTS ioc_catalog_seen ON ioc_catalog (org_id, last_seen DESC);
