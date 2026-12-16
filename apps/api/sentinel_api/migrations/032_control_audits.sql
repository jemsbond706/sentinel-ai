-- Firewall / security-control rule audits ("expertise"). An analyst provides a configuration (pasted or uploaded);
-- Nazar parses the rules and checks whether they are set correctly, producing an evidence report. The config is
-- never applied to a device and is not kept raw: only the parsed rules and the findings are stored.
CREATE TABLE IF NOT EXISTS control_audits (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 160),
    control_kind text NOT NULL CHECK (control_kind IN (
        'firewall', 'waf', 'ids', 'proxy', 'cloud_sg', 'router_acl', 'host_firewall', 'other')),
    format text NOT NULL CHECK (char_length(format) <= 30),
    asset_id uuid,
    rule_count integer NOT NULL DEFAULT 0 CHECK (rule_count >= 0),
    verdict text NOT NULL CHECK (verdict IN ('solid', 'weak', 'critical')),
    score smallint NOT NULL CHECK (score BETWEEN 0 AND 100),
    report jsonb NOT NULL CHECK (jsonb_typeof(report) = 'object'),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE SET NULL (asset_id)
);
CREATE INDEX IF NOT EXISTS control_audits_recent ON control_audits (org_id, created_at DESC);
