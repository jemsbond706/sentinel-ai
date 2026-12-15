-- Nazar AI agent (tier 1: opens incidents itself; tier 2: proposes actions a person approves).
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS origin text NOT NULL DEFAULT 'manual'
    CHECK (origin IN ('manual', 'agent'));
-- What the agent correlated (e.g. 'attack:203.0.113.9'): one open incident per key.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS correlation_key text CHECK (char_length(correlation_key) <= 200);
CREATE UNIQUE INDEX IF NOT EXISTS incidents_open_correlation ON incidents (org_id, correlation_key)
    WHERE correlation_key IS NOT NULL AND status NOT IN ('resolved', 'closed');

CREATE TABLE IF NOT EXISTS agent_proposals (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('block_ip')),
    target text NOT NULL CHECK (char_length(target) <= 64),
    vendor text CHECK (char_length(vendor) <= 60),
    incident_id uuid,
    reason text NOT NULL CHECK (char_length(reason) <= 1000),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'rejected', 'applied', 'expired')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decided_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    decided_at timestamptz,
    applied_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    applied_at timestamptz,
    note text CHECK (char_length(note) <= 500),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, incident_id) REFERENCES incidents(org_id, id) ON DELETE SET NULL (incident_id),
    CHECK (state = 'pending' OR state = 'expired' OR decided_at IS NOT NULL),
    CHECK (state <> 'applied' OR applied_at IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS agent_proposals_open ON agent_proposals (org_id, kind, target)
    WHERE state IN ('pending', 'approved');
CREATE INDEX IF NOT EXISTS agent_proposals_recent ON agent_proposals (org_id, created_at DESC);
