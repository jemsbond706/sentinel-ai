-- Scope Manager: written authorization for security assessment. Records only; no tool runs here.
CREATE TABLE IF NOT EXISTS scope_authorizations (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    title text NOT NULL CHECK (char_length(title) BETWEEN 3 AND 120),
    target_owner text NOT NULL CHECK (char_length(target_owner) BETWEEN 2 AND 120),
    legal_basis text NOT NULL CHECK (legal_basis IN ('own_assets', 'written_contract', 'internal_policy')),
    evidence_sha256 text CHECK (evidence_sha256 ~ '^[0-9a-f]{64}$'),
    notes text NOT NULL DEFAULT '' CHECK (char_length(notes) <= 1000),
    valid_from timestamptz NOT NULL,
    valid_to timestamptz NOT NULL,
    max_rps integer NOT NULL CHECK (max_rps BETWEEN 1 AND 100),
    window_start time,
    window_end time,
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'approved', 'revoked')),
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    approved_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    approved_at timestamptz,
    revoked_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    revoked_at timestamptz,
    revoke_reason text CHECK (char_length(revoke_reason) <= 300),
    PRIMARY KEY (org_id, id),
    CHECK (valid_to > valid_from AND valid_to - valid_from <= interval '366 days'),
    CHECK ((window_start IS NULL) = (window_end IS NULL)),
    -- Four-eyes rule: the person who drafted an authorization can never approve it.
    CHECK (approved_by IS NULL OR approved_by IS DISTINCT FROM created_by),
    CHECK (state <> 'approved' OR approved_at IS NOT NULL),
    CHECK (state <> 'revoked' OR revoked_at IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS scope_targets (
    org_id uuid NOT NULL,
    authorization_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('network', 'hostname')),
    value text NOT NULL CHECK (char_length(value) BETWEEN 1 AND 253),
    excluded boolean NOT NULL DEFAULT false,
    FOREIGN KEY (org_id, authorization_id) REFERENCES scope_authorizations (org_id, id) ON DELETE CASCADE,
    UNIQUE (org_id, authorization_id, kind, value, excluded)
);
CREATE INDEX IF NOT EXISTS scope_targets_auth ON scope_targets (org_id, authorization_id);

CREATE TABLE IF NOT EXISTS scope_events (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    authorization_id uuid NOT NULL,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    action text NOT NULL CHECK (action IN ('created', 'approved', 'revoked', 'deleted', 'checked')),
    detail text NOT NULL DEFAULT '' CHECK (char_length(detail) <= 300),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS scope_events_org ON scope_events (org_id, id DESC);
