-- SNMP facts a collector agent read from a device (v2c or v3). The credentials stay in the agent's local file;
-- only the four system values arrive here. One row per asset: the latest read.
CREATE TABLE IF NOT EXISTS asset_snmp_facts (
    org_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    collector_id uuid,
    observed_at timestamptz NOT NULL,
    ok boolean NOT NULL,
    version text NOT NULL CHECK (version IN ('v2c', 'v3')),
    error text CHECK (error IN ('timeout', 'auth', 'error', 'unavailable')),
    sys_name text CHECK (char_length(sys_name) <= 255),
    sys_descr text CHECK (char_length(sys_descr) <= 500),
    sys_object_id text CHECK (sys_object_id ~ '^[0-9][0-9.]{0,127}$'),
    uptime_seconds bigint CHECK (uptime_seconds >= 0),
    vendor text CHECK (char_length(vendor) <= 40),
    -- The last values that were read stay when a later read fails, so the device is still recognisable.
    last_ok_at timestamptz,
    PRIMARY KEY (org_id, asset_id),
    FOREIGN KEY (org_id, asset_id) REFERENCES assets(org_id, id) ON DELETE CASCADE,
    CHECK (ok = (error IS NULL))
);
