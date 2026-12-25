-- Alert groups, automatic investigations and the schedule of background work. Original records are never moved or
-- changed: a group holds keys that lead back to them.
CREATE TABLE IF NOT EXISTS alert_groups (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    state text NOT NULL DEFAULT 'new' CHECK (state IN ('new', 'acknowledged', 'suppressed', 'closed')),
    severity text NOT NULL,
    score smallint NOT NULL DEFAULT 0 CHECK (score BETWEEN 0 AND 100),
    parts jsonb NOT NULL DEFAULT '[]',
    first_at timestamptz NOT NULL,
    last_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    owner_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    acknowledged_at timestamptz,
    due_at timestamptz,
    escalated_at timestamptz,
    closed_at timestamptz,
    classification text CHECK (classification IN ('true_positive', 'false_positive', 'expected', 'duplicate')),
    investigation_id uuid,
    root text,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS alert_groups_last ON alert_groups (org_id, last_at DESC);
-- One line per distinct signal of a group: repeats raise the counter.
CREATE TABLE IF NOT EXISTS alert_members (
    org_id uuid NOT NULL,
    group_id uuid NOT NULL,
    source text NOT NULL CHECK (source IN ('event', 'outage', 'datacenter', 'ai', 'slow')),
    key text NOT NULL,
    name text NOT NULL,
    category text NOT NULL DEFAULT '',
    severity text NOT NULL,
    device text,
    asset_id uuid,
    node_id uuid,
    src_ip inet,
    count bigint NOT NULL DEFAULT 1,
    blocked bigint NOT NULL DEFAULT 0,
    passed bigint NOT NULL DEFAULT 0,
    first_at timestamptz NOT NULL,
    last_at timestamptz NOT NULL,
    refs text[] NOT NULL DEFAULT '{}',
    joined_by text NOT NULL DEFAULT 'first',
    PRIMARY KEY (org_id, group_id, source, key),
    FOREIGN KEY (org_id, group_id) REFERENCES alert_groups (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS alert_members_signal ON alert_members (org_id, key, last_at DESC);
CREATE INDEX IF NOT EXISTS alert_members_address ON alert_members (org_id, src_ip, last_at DESC) WHERE src_ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS alert_members_key ON alert_members (org_id, source, key, last_at DESC);
CREATE TABLE IF NOT EXISTS alert_log (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    group_id uuid NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL,
    detail text NOT NULL DEFAULT '' CHECK (char_length(detail) <= 1000),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, group_id) REFERENCES alert_groups (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS alert_log_group ON alert_log (org_id, group_id, id);
-- Every original record joins one group once, whoever reads it and however often it is delivered or read again.
CREATE TABLE IF NOT EXISTS alert_refs (
    org_id uuid NOT NULL REFERENCES organizations(id),
    source text NOT NULL,
    ref text NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, source, ref)
);
CREATE INDEX IF NOT EXISTS alert_refs_at ON alert_refs (at);
-- Signals that could not be placed. They are tried again a few times and then wait here for a person.
CREATE TABLE IF NOT EXISTS alert_errors (
    org_id uuid NOT NULL REFERENCES organizations(id),
    source text NOT NULL,
    key text NOT NULL,
    signal jsonb NOT NULL,
    error text NOT NULL,
    attempts smallint NOT NULL DEFAULT 1,
    next_try_at timestamptz,
    at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, source, key)
);
CREATE TABLE IF NOT EXISTS alert_marks (
    org_id uuid NOT NULL REFERENCES organizations(id),
    source text NOT NULL,
    last_id bigint NOT NULL,
    PRIMARY KEY (org_id, source)
);
CREATE TABLE IF NOT EXISTS maintenance_windows (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    starts_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL,
    assets uuid[] NOT NULL DEFAULT '{}',
    room_id uuid,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    CHECK (ends_at > starts_at)
);

ALTER TABLE investigations ADD COLUMN IF NOT EXISTS origin text NOT NULL DEFAULT 'person';
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS group_id uuid;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS findings jsonb;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS version integer NOT NULL DEFAULT 0;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS updated_at timestamptz;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS reopened_at timestamptz;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS stage text NOT NULL DEFAULT 'new' CHECK (stage IN ('new', 'triaged', 'investigating', 'waiting_evidence', 'waiting_fix', 'retest', 'closed'));
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS owner_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS due_at timestamptz;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS paused_at timestamptz;
UPDATE investigations SET stage = 'closed' WHERE state = 'closed' AND stage <> 'closed';
CREATE UNIQUE INDEX IF NOT EXISTS investigations_group ON investigations (org_id, group_id) WHERE group_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS investigation_log (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    investigation_id uuid NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL,
    detail text NOT NULL DEFAULT '' CHECK (char_length(detail) <= 1000),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, investigation_id) REFERENCES investigations (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS investigation_log_case ON investigation_log (org_id, investigation_id, id);
CREATE TABLE IF NOT EXISTS investigation_versions (
    org_id uuid NOT NULL,
    investigation_id uuid NOT NULL,
    version integer NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    why text NOT NULL,
    findings jsonb NOT NULL,
    PRIMARY KEY (org_id, investigation_id, version),
    FOREIGN KEY (org_id, investigation_id) REFERENCES investigations (org_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS job_settings (
    org_id uuid NOT NULL REFERENCES organizations(id),
    key text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    every_minutes integer CHECK (every_minutes BETWEEN 5 AND 1440),
    at_time time,
    weekday smallint CHECK (weekday BETWEEN 1 AND 7),
    timezone text NOT NULL DEFAULT 'UTC' CHECK (char_length(timezone) <= 60),
    timeout_seconds integer NOT NULL DEFAULT 120 CHECK (timeout_seconds BETWEEN 5 AND 900),
    retries smallint NOT NULL DEFAULT 2 CHECK (retries BETWEEN 0 AND 5),
    updated_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    PRIMARY KEY (org_id, key)
);
-- (org, job, slot) is unique, so two workers, or one started twice, can never do the same work twice.
CREATE TABLE IF NOT EXISTS job_runs (
    org_id uuid NOT NULL REFERENCES organizations(id),
    key text NOT NULL,
    slot timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('running', 'done', 'failed', 'retry', 'cancelled')),
    attempts smallint NOT NULL DEFAULT 1,
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    detail jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, key, slot)
);
CREATE INDEX IF NOT EXISTS job_runs_started ON job_runs (org_id, started_at DESC);
