-- Sprint 6: blue team detections and incidents, attack surface (defensive red team),
-- AI analysis settings and geolocated traffic for the threat map.

CREATE TABLE IF NOT EXISTS org_settings (
    org_id uuid PRIMARY KEY REFERENCES organizations(id),
    site_name text NOT NULL DEFAULT 'HQ',
    site_lat double precision NOT NULL DEFAULT 41.3111 CHECK (site_lat BETWEEN -90 AND 90),
    site_lon double precision NOT NULL DEFAULT 69.2797 CHECK (site_lon BETWEEN -180 AND 180),
    ai_mode text NOT NULL DEFAULT 'builtin' CHECK (ai_mode IN ('off', 'builtin', 'ollama')),
    detection_cursor bigint NOT NULL DEFAULT 0,
    anomaly_checked_at timestamptz
);

-- Detection rules. Built-in rules are created per organization and can be tuned.
CREATE TABLE IF NOT EXISTS detection_rules (
    org_id uuid NOT NULL REFERENCES organizations(id),
    key text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    threshold integer NOT NULL CHECK (threshold BETWEEN 1 AND 100000),
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 10 AND 86400),
    PRIMARY KEY (org_id, key)
);

CREATE TABLE IF NOT EXISTS incidents (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    rule_key text NOT NULL,
    dedup_key text NOT NULL,
    title text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status text NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
    mitre text,
    asset_id uuid,
    source_ip inet,
    first_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    event_count integer NOT NULL DEFAULT 1,
    evidence jsonb NOT NULL DEFAULT '[]',
    simulated boolean NOT NULL DEFAULT false,
    ai_summary text,
    ai_provider text,
    closed_at timestamptz,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE SET NULL (asset_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS incidents_active
    ON incidents (org_id, rule_key, dedup_key) WHERE status IN ('open', 'investigating');
CREATE INDEX IF NOT EXISTS incidents_recent ON incidents (org_id, last_seen DESC);

CREATE TABLE IF NOT EXISTS incident_events (
    org_id uuid NOT NULL,
    incident_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('opened', 'status', 'note', 'ai')),
    detail text,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (org_id, incident_id) REFERENCES incidents(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS incident_events_incident ON incident_events (org_id, incident_id, id);

-- Indicators of compromise supplied by the operator (IP addresses and domains).
CREATE TABLE IF NOT EXISTS ioc_indicators (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('ip', 'domain')),
    value text NOT NULL CHECK (length(value) BETWEEN 3 AND 253),
    note text,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, kind, value)
);

-- Attack surface findings from non-intrusive checks of the organization's own assets.
CREATE TABLE IF NOT EXISTS exposure_findings (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    asset_id uuid NOT NULL,
    check_key text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    detail jsonb NOT NULL DEFAULT '{}',
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'accepted', 'fixed')),
    first_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, asset_id, check_key),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE CASCADE
);

-- Detection validation runs (synthetic events injected into the organization's own pipeline).
CREATE TABLE IF NOT EXISTS simulation_runs (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    scenario text NOT NULL,
    injected integer NOT NULL,
    started_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id)
);

ALTER TABLE collector_jobs DROP CONSTRAINT IF EXISTS collector_jobs_kind_check;
ALTER TABLE collector_jobs ADD CONSTRAINT collector_jobs_kind_check
    CHECK (kind IN ('discovery', 'probe', 'exposure'));

-- Traffic extracted from firewall logs, with geolocation for the threat map.
CREATE TABLE IF NOT EXISTS traffic_events (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    asset_id uuid,
    vendor text,
    action text NOT NULL CHECK (action IN ('allow', 'deny', 'threat')),
    src inet NOT NULL,
    dst inet NOT NULL,
    dst_port integer,
    src_country text,
    src_city text,
    src_lat double precision,
    src_lon double precision,
    dst_country text,
    dst_city text,
    dst_lat double precision,
    dst_lon double precision,
    simulated boolean NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS traffic_events_recent ON traffic_events (org_id, received_at DESC);
