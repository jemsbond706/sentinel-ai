-- Sprint 7: Claude (Anthropic API) as an opt-in external AI provider with model routing,
-- per-organization consent, monthly budget and usage metering.

ALTER TABLE org_settings DROP CONSTRAINT IF EXISTS org_settings_ai_mode_check;
ALTER TABLE org_settings ADD CONSTRAINT org_settings_ai_mode_check
    CHECK (ai_mode IN ('off', 'builtin', 'ollama', 'claude'));
ALTER TABLE org_settings ADD COLUMN IF NOT EXISTS claude_consent_at timestamptz;
ALTER TABLE org_settings ADD COLUMN IF NOT EXISTS claude_consent_by uuid
    REFERENCES local_accounts(id) ON DELETE SET NULL;
ALTER TABLE org_settings ADD COLUMN IF NOT EXISTS claude_budget_usd numeric(10, 2) NOT NULL DEFAULT 15
    CHECK (claude_budget_usd BETWEEN 0 AND 10000);

CREATE TABLE IF NOT EXISTS ai_usage (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    provider text NOT NULL,
    model text,
    tier text CHECK (tier IN ('critical', 'standard', 'fast')),
    task text NOT NULL,
    effort text,
    input_tokens integer NOT NULL DEFAULT 0,
    output_tokens integer NOT NULL DEFAULT 0,
    cache_read_tokens integer NOT NULL DEFAULT 0,
    cache_write_tokens integer NOT NULL DEFAULT 0,
    cost_usd numeric(12, 6) NOT NULL DEFAULT 0,
    latency_ms integer,
    status text NOT NULL CHECK (status IN ('ok', 'error', 'fallback', 'budget')),
    reason text,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS ai_usage_month ON ai_usage (org_id, occurred_at DESC);
