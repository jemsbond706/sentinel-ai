-- Real collectors: an agent inside the customer network that connects out to Nazar (no inbound port),
-- enrolls once with a short-lived one-time token, and pings only the assets an administrator assigned,
-- each inside an approved Scope Manager authorization. Secrets are stored as SHA-256 hashes only.
CREATE TABLE IF NOT EXISTS collector_agents (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 60),
    enrollment_hash text CHECK (enrollment_hash ~ '^[0-9a-f]{64}$'),
    enrollment_expires_at timestamptz NOT NULL,
    secret_hash text UNIQUE CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
    interval_seconds integer NOT NULL DEFAULT 60 CHECK (interval_seconds BETWEEN 30 AND 3600),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'active', 'revoked')),
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    enrolled_at timestamptz,
    last_seen_at timestamptz,
    agent_version text CHECK (char_length(agent_version) <= 40),
    agent_host text CHECK (char_length(agent_host) <= 120),
    revoked_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    revoked_at timestamptz,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name),
    -- An enrollment token is usable once: it is cleared when the agent enrolls or the collector is revoked.
    CHECK (state <> 'active' OR (secret_hash IS NOT NULL AND enrollment_hash IS NULL AND enrolled_at IS NOT NULL)),
    CHECK (state <> 'revoked' OR (revoked_at IS NOT NULL AND enrollment_hash IS NULL AND secret_hash IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS collector_agents_enrollment
    ON collector_agents (enrollment_hash) WHERE enrollment_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS collector_agent_targets (
    org_id uuid NOT NULL,
    collector_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    PRIMARY KEY (org_id, collector_id, asset_id),
    FOREIGN KEY (org_id, collector_id) REFERENCES collector_agents(org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE CASCADE
);
-- One collector per asset, so two agents never report conflicting state for the same device.
CREATE UNIQUE INDEX IF NOT EXISTS collector_agent_targets_asset
    ON collector_agent_targets (org_id, asset_id);

CREATE TABLE IF NOT EXISTS collector_agent_events (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    collector_id uuid NOT NULL,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL CHECK (action IN ('created', 'token', 'enrolled', 'targets', 'revoked', 'refused')),
    detail text NOT NULL DEFAULT '' CHECK (char_length(detail) <= 300),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS collector_agent_events_org ON collector_agent_events (org_id, id DESC);

ALTER TABLE monitoring_samples ADD COLUMN IF NOT EXISTS collector_id uuid;
