-- Threat intelligence shared by every organization: public blocklists, CISA KEV, FIRST EPSS and cached
-- reputation answers about public attacker addresses. Nothing organization-specific is stored here.
CREATE TABLE IF NOT EXISTS intel_feeds (
    feed text PRIMARY KEY CHECK (feed ~ '^[a-z0-9_]{2,40}$'),
    fetched_at timestamptz,
    attempted_at timestamptz,
    entries integer NOT NULL DEFAULT 0,
    error text CHECK (char_length(error) <= 200)
);

CREATE TABLE IF NOT EXISTS intel_indicators (
    feed text NOT NULL,
    network cidr NOT NULL,
    note text CHECK (char_length(note) <= 200),
    PRIMARY KEY (feed, network)
);
CREATE INDEX IF NOT EXISTS intel_indicators_network ON intel_indicators USING gist (network inet_ops);

CREATE TABLE IF NOT EXISTS intel_ip (
    ip inet PRIMARY KEY,
    data jsonb NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS kev (
    cve text PRIMARY KEY,
    vendor text,
    product text,
    name text,
    date_added date,
    due_date date,
    ransomware boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS epss (
    cve text PRIMARY KEY,
    score real NOT NULL,
    percentile real NOT NULL
);

-- Which reputation services the intel worker has keys for (the API has no outbound access to check).
CREATE TABLE IF NOT EXISTS intel_status (
    id smallint PRIMARY KEY CHECK (id = 1),
    heartbeat_at timestamptz NOT NULL,
    providers text[] NOT NULL DEFAULT '{}'
);
