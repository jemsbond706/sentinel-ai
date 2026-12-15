-- Platform administration: operators who manage organizations, accounts and the systems assigned to
-- organizations. The operator flag can only be granted from the server CLI, never through the API.
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS display_name text
    CHECK (display_name IS NULL OR char_length(display_name) BETWEEN 1 AND 120);
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS platform_operator boolean NOT NULL DEFAULT false;
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS disabled boolean NOT NULL DEFAULT false;
-- Set when an operator issues or resets a one-time password; cleared when the person chooses their own.
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS must_change_password boolean NOT NULL DEFAULT false;
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();

-- Systems and projects assigned to an organization: web applications, networks, servers. Later steps
-- (web application testing, red team) work only on systems registered here and covered by a scope.
CREATE TABLE IF NOT EXISTS systems (
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    kind text NOT NULL CHECK (kind IN ('web_app', 'network', 'server', 'application', 'other')),
    location text NOT NULL CHECK (char_length(location) BETWEEN 1 AND 300),
    environment text NOT NULL DEFAULT 'production'
        CHECK (environment IN ('production', 'staging', 'development', 'lab')),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name)
);

CREATE TABLE IF NOT EXISTS platform_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT now(),
    actor text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS platform_audit_at ON platform_audit (at DESC);
