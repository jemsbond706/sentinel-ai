-- AI Defense, phase 1: one event store for AI threats, an inventory of the organization's AI assets
-- (including unapproved "shadow AI") and the AI Firewall policy. Additive only: no existing table changes.

-- One row per detected AI threat. The raw prompt or response is never stored: only its SHA-256, its length,
-- and a short excerpt with secrets and personal data already masked.
CREATE TABLE IF NOT EXISTS ai_events (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    category text NOT NULL CHECK (category IN (
        'prompt_injection', 'jailbreak', 'system_prompt_leak', 'secret_leak', 'personal_data',
        'token_abuse', 'shadow_ai', 'manual')),
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status text NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'acknowledged', 'resolved', 'false_positive')),
    source text NOT NULL CHECK (source IN ('ai_firewall', 'manual', 'demo')),
    title text NOT NULL CHECK (char_length(title) BETWEEN 3 AND 200),
    -- What the AI Firewall did: allowed (monitor/alert), blocked, redacted or held for approval.
    action text NOT NULL DEFAULT 'none' CHECK (action IN ('none', 'allowed', 'blocked', 'redacted', 'held')),
    direction text CHECK (direction IN ('prompt', 'response')),
    confidence real NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    evidence jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence) = 'array'),
    excerpt text NOT NULL DEFAULT '' CHECK (char_length(excerpt) <= 400),
    content_sha256 text CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    content_length integer CHECK (content_length >= 0),
    ai_asset_id uuid,
    incident_id uuid,
    -- Demo rows exist only when an administrator turns Demo Mode on; they are never counted as real.
    is_demo boolean NOT NULL DEFAULT false,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status_note text NOT NULL DEFAULT '' CHECK (char_length(status_note) <= 2000),
    PRIMARY KEY (org_id, id),
    CHECK (is_demo = (source = 'demo'))
);
CREATE INDEX IF NOT EXISTS ai_events_recent ON ai_events (org_id, is_demo, created_at DESC);
CREATE INDEX IF NOT EXISTS ai_events_open ON ai_events (org_id, status) WHERE status IN ('open', 'acknowledged');

-- AI assets: local models, cloud AI services, AI APIs, agents, MCP servers, RAG and vector stores.
-- approved = false marks shadow AI: in use, but not sanctioned by the organization.
CREATE TABLE IF NOT EXISTS ai_assets (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 120),
    kind text NOT NULL CHECK (kind IN (
        'local_model', 'cloud_service', 'ai_api', 'agent', 'mcp_server', 'rag', 'vector_db', 'inference_server')),
    provider text NOT NULL DEFAULT '' CHECK (char_length(provider) <= 80),
    owner text NOT NULL DEFAULT '' CHECK (char_length(owner) <= 80),
    endpoint text NOT NULL DEFAULT '' CHECK (char_length(endpoint) <= 300),
    data_access text NOT NULL DEFAULT 'none' CHECK (data_access IN ('none', 'public', 'internal', 'confidential', 'personal')),
    approved boolean NOT NULL DEFAULT false,
    notes text NOT NULL DEFAULT '' CHECK (char_length(notes) <= 2000),
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS ai_assets_name ON ai_assets (org_id, lower(name));

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ai_events_asset_fk') THEN
        ALTER TABLE ai_events ADD CONSTRAINT ai_events_asset_fk FOREIGN KEY (org_id, ai_asset_id)
            REFERENCES ai_assets (org_id, id) ON DELETE SET NULL (ai_asset_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ai_events_incident_fk') THEN
        ALTER TABLE ai_events ADD CONSTRAINT ai_events_incident_fk FOREIGN KEY (org_id, incident_id)
            REFERENCES incidents (org_id, id) ON DELETE SET NULL (incident_id);
    END IF;
END $$;

-- AI Firewall policy, one row per organization. Absent row = defaults (monitor only, demo off).
CREATE TABLE IF NOT EXISTS ai_firewall_policy (
    org_id uuid PRIMARY KEY REFERENCES organizations(id),
    mode text NOT NULL DEFAULT 'monitor'
        CHECK (mode IN ('monitor', 'alert', 'block', 'redact', 'require_approval')),
    -- Lowest severity the mode acts on (block / redact / require approval). Monitor and alert record everything.
    min_severity text NOT NULL DEFAULT 'high' CHECK (min_severity IN ('low', 'medium', 'high', 'critical')),
    demo_enabled boolean NOT NULL DEFAULT false,
    updated_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
