-- Data centre: rooms, racks, power, cooling and environment equipment, where their readings come from and what they were.
-- Everything is read only: there is no table, and no code, for a command to a device.
CREATE TABLE IF NOT EXISTS dc_rooms (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    unit_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, unit_id) REFERENCES org_units (org_id, id) ON DELETE SET NULL (unit_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS dc_rooms_name ON dc_rooms (org_id, lower(name));
CREATE TABLE IF NOT EXISTS dc_racks (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    room_id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    units smallint NOT NULL DEFAULT 42 CHECK (units BETWEEN 1 AND 60),
    max_kw real CHECK (max_kw > 0 AND max_kw <= 200),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, room_id) REFERENCES dc_rooms (org_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS dc_racks_name ON dc_racks (org_id, room_id, lower(name));
CREATE TABLE IF NOT EXISTS dc_rack_items (
    org_id uuid NOT NULL,
    rack_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    position smallint NOT NULL CHECK (position BETWEEN 1 AND 60),
    height smallint NOT NULL DEFAULT 1 CHECK (height BETWEEN 1 AND 60),
    PRIMARY KEY (org_id, asset_id),
    FOREIGN KEY (org_id, rack_id) REFERENCES dc_racks (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS dc_sources (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    protocol text NOT NULL,
    host text NOT NULL DEFAULT '' CHECK (char_length(host) <= 253),
    port integer NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
    username text NOT NULL DEFAULT '' CHECK (char_length(username) <= 120),
    secret bytea,
    token_hash text,
    options jsonb NOT NULL DEFAULT '{}',
    tls text NOT NULL DEFAULT 'verify' CHECK (tls IN ('verify', 'off')),
    ca_cert text NOT NULL DEFAULT '',
    interval_seconds integer NOT NULL DEFAULT 60 CHECK (interval_seconds BETWEEN 30 AND 86400),
    timeout_seconds smallint NOT NULL DEFAULT 5 CHECK (timeout_seconds BETWEEN 1 AND 30),
    enabled boolean NOT NULL DEFAULT true,
    last_try_at timestamptz,
    last_ok_at timestamptz,
    last_error text,
    failures integer NOT NULL DEFAULT 0,
    next_try_at timestamptz,
    PRIMARY KEY (org_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS dc_sources_name ON dc_sources (org_id, lower(name));
CREATE TABLE IF NOT EXISTS dc_source_errors (
    org_id uuid NOT NULL,
    source_id uuid NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    code text NOT NULL,
    FOREIGN KEY (org_id, source_id) REFERENCES dc_sources (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS dc_source_errors_at ON dc_source_errors (org_id, source_id, at DESC);
CREATE TABLE IF NOT EXISTS dc_equipment (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    room_id uuid NOT NULL,
    rack_id uuid,
    kind text NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    model text NOT NULL DEFAULT '' CHECK (char_length(model) <= 120),
    asset_id uuid,
    -- What its power reading measures, for PUE: the whole facility, the IT load, or nothing that may be summed.
    meters text CHECK (meters IN ('facility', 'it')),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, room_id) REFERENCES dc_rooms (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, rack_id) REFERENCES dc_racks (org_id, id) ON DELETE SET NULL (rack_id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE SET NULL (asset_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS dc_equipment_name ON dc_equipment (org_id, room_id, lower(name));
CREATE TABLE IF NOT EXISTS dc_points (
    org_id uuid NOT NULL,
    equipment_id uuid NOT NULL,
    metric text NOT NULL,
    source_id uuid,
    address jsonb NOT NULL DEFAULT '{}',
    scale double precision NOT NULL DEFAULT 1,
    shift double precision NOT NULL DEFAULT 0,
    states jsonb,
    low_critical double precision,
    low_warning double precision,
    high_warning double precision,
    high_critical double precision,
    value double precision,
    at timestamptz,
    PRIMARY KEY (org_id, equipment_id, metric),
    FOREIGN KEY (org_id, equipment_id) REFERENCES dc_equipment (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, source_id) REFERENCES dc_sources (org_id, id) ON DELETE SET NULL (source_id)
);
CREATE TABLE IF NOT EXISTS dc_readings (
    org_id uuid NOT NULL,
    equipment_id uuid NOT NULL,
    metric text NOT NULL,
    at timestamptz NOT NULL,
    value double precision NOT NULL,
    PRIMARY KEY (org_id, equipment_id, metric, at),
    FOREIGN KEY (org_id, equipment_id, metric) REFERENCES dc_points (org_id, equipment_id, metric) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS dc_readings_at ON dc_readings (at);
CREATE TABLE IF NOT EXISTS dc_alarms (
    org_id uuid NOT NULL,
    id uuid NOT NULL,
    equipment_id uuid NOT NULL,
    metric text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('critical', 'high')),
    value double precision NOT NULL,
    opened_at timestamptz NOT NULL,
    cleared_at timestamptz,
    acknowledged_at timestamptz,
    acknowledged_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, equipment_id) REFERENCES dc_equipment (org_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS dc_alarms_open ON dc_alarms (org_id, equipment_id, metric) WHERE cleared_at IS NULL;
CREATE INDEX IF NOT EXISTS dc_alarms_opened ON dc_alarms (org_id, opened_at DESC);
