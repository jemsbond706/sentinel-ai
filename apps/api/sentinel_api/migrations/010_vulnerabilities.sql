-- Vulnerability register: one row per distinct finding (deduplicated by fingerprint), with an SLA due date.
CREATE TABLE IF NOT EXISTS vulnerabilities (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    title text NOT NULL CHECK (char_length(title) BETWEEN 3 AND 200),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 4000),
    remediation text NOT NULL DEFAULT '' CHECK (char_length(remediation) <= 4000),
    severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    cvss numeric(3, 1) CHECK (cvss BETWEEN 0.1 AND 10.0),
    cvss_vector text CHECK (char_length(cvss_vector) <= 200),
    cve text[] NOT NULL DEFAULT '{}' CHECK (cardinality(cve) <= 20),
    cwe text CHECK (cwe ~ '^CWE-[0-9]{1,5}$'),
    asset_id uuid,
    source text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual')),
    status text NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_progress', 'accepted', 'fixed', 'false_positive')),
    accepted_until timestamptz,
    due_at timestamptz NOT NULL,
    occurrences integer NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
    first_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    resolved_at timestamptz,
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, fingerprint),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE SET NULL (asset_id),
    CHECK (status <> 'accepted' OR accepted_until IS NOT NULL),
    CHECK (status NOT IN ('fixed', 'false_positive') OR resolved_at IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS vulnerabilities_open ON vulnerabilities (org_id, status, due_at);

CREATE TABLE IF NOT EXISTS vulnerability_events (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    vulnerability_id uuid NOT NULL,
    actor_id uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    kind text NOT NULL CHECK (kind IN ('created', 'seen_again', 'status')),
    detail text NOT NULL DEFAULT '' CHECK (char_length(detail) <= 2000),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (org_id, vulnerability_id) REFERENCES vulnerabilities(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS vulnerability_events_vuln ON vulnerability_events (org_id, vulnerability_id, id);
