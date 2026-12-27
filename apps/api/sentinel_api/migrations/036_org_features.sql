-- Per-organization feature toggles. A missing row means the module is enabled (opt-out),
-- so an organization starts with everything on and only stores the modules it switched off.
CREATE TABLE IF NOT EXISTS org_features (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    feature text NOT NULL,
    enabled boolean NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, feature)
);
