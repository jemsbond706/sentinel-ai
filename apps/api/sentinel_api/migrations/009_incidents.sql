-- Incident management: incidents, their audited timeline, and playbook checklists attached to them.
CREATE TABLE IF NOT EXISTS incidents (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (char_length(title) BETWEEN 3 AND 160),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 4000),
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status text NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
    asset_id uuid,
    alert_id uuid,
    techniques text[] NOT NULL DEFAULT '{}' CHECK (cardinality(techniques) <= 20),
    assignee_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    resolved_at timestamptz,
    closed_at timestamptz,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE SET NULL (asset_id),
    FOREIGN KEY (org_id, alert_id) REFERENCES monitoring_alerts(org_id, id) ON DELETE SET NULL (alert_id),
    CHECK (status NOT IN ('resolved', 'closed') OR resolved_at IS NOT NULL),
    CHECK (status <> 'closed' OR closed_at IS NOT NULL)
);
-- One incident per monitoring alert.
CREATE UNIQUE INDEX IF NOT EXISTS incidents_alert ON incidents (org_id, alert_id) WHERE alert_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS incidents_recent ON incidents (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS incident_events (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id uuid NOT NULL,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    kind text NOT NULL CHECK (kind IN ('created', 'status', 'note', 'updated', 'playbook', 'step')),
    detail text NOT NULL DEFAULT '' CHECK (char_length(detail) <= 2000),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (org_id, incident_id) REFERENCES incidents(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS incident_events_incident ON incident_events (org_id, incident_id, id);

CREATE TABLE IF NOT EXISTS incident_playbooks (
    org_id uuid NOT NULL,
    incident_id uuid NOT NULL,
    playbook text NOT NULL CHECK (playbook ~ '^[a-z_]{2,40}$'),
    completed smallint[] NOT NULL DEFAULT '{}',
    started_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, incident_id, playbook),
    FOREIGN KEY (org_id, incident_id) REFERENCES incidents(org_id, id) ON DELETE CASCADE
);
