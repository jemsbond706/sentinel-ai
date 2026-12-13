-- Live topology: where each device is drawn and which links people added or removed.
-- Links not stored here are inferred from addresses and device kinds on every request.
CREATE TABLE IF NOT EXISTS topology_positions (
    org_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    x real NOT NULL CHECK (x BETWEEN -100000 AND 100000),
    y real NOT NULL CHECK (y BETWEEN -100000 AND 100000),
    updated_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, asset_id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE CASCADE
);

-- 'manual' draws a link a person added; 'hidden' suppresses an inferred link a person removed.
-- The pair is stored in a fixed order (a < b) so one link has one row whichever end was clicked first.
CREATE TABLE IF NOT EXISTS topology_links (
    org_id uuid NOT NULL,
    a uuid NOT NULL,
    b uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('manual', 'hidden')),
    label text NOT NULL DEFAULT '' CHECK (char_length(label) <= 60),
    created_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, a, b),
    CHECK (a < b),
    FOREIGN KEY (org_id, a) REFERENCES assets (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, b) REFERENCES assets (org_id, id) ON DELETE CASCADE
);
