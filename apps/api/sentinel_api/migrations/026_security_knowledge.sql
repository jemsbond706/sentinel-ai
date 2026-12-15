-- Security knowledge bases shared by every organization, downloaded by the intel worker:
-- MITRE ATT&CK (tactics, techniques, mitigations, groups), MITRE CAPEC, MITRE CWE, MITRE D3FEND,
-- SigmaHQ detection rules, NVD CVE details and freely licensed standards (OWASP, NIST).
-- Nothing organization-specific is stored here.

CREATE TABLE IF NOT EXISTS attack_tactics (
    id text PRIMARY KEY CHECK (id ~ '^TA[0-9]{4}$'),
    shortname text NOT NULL,
    name text NOT NULL,
    ord smallint NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_techniques (
    id text PRIMARY KEY CHECK (id ~ '^T[0-9]{4}(\.[0-9]{3})?$'),
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    tactics text[] NOT NULL DEFAULT '{}',
    platforms text[] NOT NULL DEFAULT '{}',
    parent text,
    modified timestamptz
);
CREATE INDEX IF NOT EXISTS attack_techniques_parent ON attack_techniques (parent);

CREATE TABLE IF NOT EXISTS attack_mitigations (
    id text PRIMARY KEY CHECK (id ~ '^M[0-9]{4}$'),
    name text NOT NULL,
    description text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS attack_technique_mitigations (
    technique text NOT NULL,
    mitigation text NOT NULL,
    note text NOT NULL DEFAULT '',
    PRIMARY KEY (technique, mitigation)
);

CREATE TABLE IF NOT EXISTS attack_groups (
    id text PRIMARY KEY CHECK (id ~ '^G[0-9]{4}$'),
    name text NOT NULL,
    aliases text[] NOT NULL DEFAULT '{}',
    description text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS attack_group_techniques (
    group_id text NOT NULL,
    technique text NOT NULL,
    PRIMARY KEY (group_id, technique)
);
CREATE INDEX IF NOT EXISTS attack_group_techniques_technique ON attack_group_techniques (technique);

CREATE TABLE IF NOT EXISTS cwe (
    id integer PRIMARY KEY CHECK (id > 0),
    name text NOT NULL,
    abstraction text,
    status text,
    description text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS capec (
    id integer PRIMARY KEY CHECK (id > 0),
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    severity text,
    likelihood text,
    cwe integer[] NOT NULL DEFAULT '{}',
    techniques text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS capec_cwe ON capec USING gin (cwe);
CREATE INDEX IF NOT EXISTS capec_techniques ON capec USING gin (techniques);

CREATE TABLE IF NOT EXISTS d3fend_countermeasures (
    technique text NOT NULL,
    countermeasure text NOT NULL CHECK (countermeasure ~ '^[A-Za-z0-9]{2,120}$'),
    name text NOT NULL,
    tactic text,
    artifact text,
    PRIMARY KEY (technique, countermeasure)
);

CREATE TABLE IF NOT EXISTS sigma_rules (
    id uuid PRIMARY KEY,
    title text NOT NULL,
    status text,
    level text,
    description text NOT NULL DEFAULT '',
    product text,
    service text,
    category text,
    techniques text[] NOT NULL DEFAULT '{}',
    path text NOT NULL,
    author text,
    modified date,
    false_positives text[] NOT NULL DEFAULT '{}',
    body text NOT NULL
);
CREATE INDEX IF NOT EXISTS sigma_rules_techniques ON sigma_rules USING gin (techniques);

CREATE TABLE IF NOT EXISTS nvd_cve (
    cve text PRIMARY KEY CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
    description text NOT NULL DEFAULT '',
    cvss real,
    severity text,
    vector text,
    cvss_version text,
    cwe integer[] NOT NULL DEFAULT '{}',
    products text[] NOT NULL DEFAULT '{}',
    status text,
    published timestamptz,
    modified timestamptz,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    missing boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS kb_standards (
    slug text PRIMARY KEY CHECK (slug ~ '^[a-z0-9_]{2,40}$'),
    media_type text NOT NULL CHECK (media_type IN ('text/plain', 'application/pdf')),
    body bytea NOT NULL CHECK (octet_length(body) <= 10485760),
    sha256 text NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now()
);

-- ATT&CK IDs that MITRE revoked, and the technique that replaced each (T1562 -> T1685 in v20).
CREATE TABLE IF NOT EXISTS attack_revoked (
    old text PRIMARY KEY,
    new text NOT NULL
);

-- Version of each downloaded knowledge base, as its publisher states it (ATT&CK 20.1, D3FEND 1.6.0, ...).
CREATE TABLE IF NOT EXISTS kb_meta (
    feed text PRIMARY KEY,
    version text
);

-- Whether the intel worker has NVD lookups enabled (the API has no outbound access to check).
ALTER TABLE intel_status ADD COLUMN IF NOT EXISTS nvd boolean NOT NULL DEFAULT false;
