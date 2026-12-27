-- Identity: organization structure, professional roles, custom roles, resource scope and approvals.
CREATE TABLE IF NOT EXISTS org_units (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    parent_id uuid,
    kind text NOT NULL CHECK (kind IN ('regional_office', 'branch', 'department', 'division', 'team')),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, parent_id) REFERENCES org_units(org_id, id)
);
CREATE INDEX IF NOT EXISTS org_units_parent ON org_units (org_id, parent_id);

CREATE TABLE IF NOT EXISTS org_roles (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 80),
    permissions jsonb NOT NULL CHECK (jsonb_typeof(permissions) = 'object'),
    mode text NOT NULL DEFAULT 'professional' CHECK (mode IN ('easy', 'professional', 'expert')),
    dashboard text NOT NULL DEFAULT 'tpl:executive' CHECK (char_length(dashboard) <= 80),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name)
);

ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS first_name text NOT NULL DEFAULT '' CHECK (char_length(first_name) <= 80);
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS last_name text NOT NULL DEFAULT '' CHECK (char_length(last_name) <= 80);
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS middle_name text NOT NULL DEFAULT '' CHECK (char_length(middle_name) <= 80);
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS email text NOT NULL DEFAULT '' CHECK (char_length(email) <= 200);
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS phone text NOT NULL DEFAULT '' CHECK (char_length(phone) <= 40);
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS employee_id text NOT NULL DEFAULT '' CHECK (char_length(employee_id) <= 40);
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS position text NOT NULL DEFAULT '' CHECK (char_length(position) <= 120);
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS expires_at timestamptz;
ALTER TABLE local_accounts ADD COLUMN IF NOT EXISTS session_minutes integer CHECK (session_minutes BETWEEN 5 AND 1440);

ALTER TABLE memberships ADD COLUMN IF NOT EXISTS role_key text CHECK (char_length(role_key) <= 40);
ALTER TABLE memberships ADD COLUMN IF NOT EXISTS custom_role_id uuid;
-- 'units': only the listed branches/departments (and everything below them). No unit listed = no data.
ALTER TABLE memberships ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT 'organization'
    CHECK (scope IN ('organization', 'units'));
ALTER TABLE memberships ADD COLUMN IF NOT EXISTS modules text[];
ALTER TABLE memberships ADD COLUMN IF NOT EXISTS allow_export boolean NOT NULL DEFAULT true;
ALTER TABLE memberships ADD COLUMN IF NOT EXISTS allow_ai boolean NOT NULL DEFAULT true;
ALTER TABLE memberships ADD COLUMN IF NOT EXISTS home_dashboard text CHECK (char_length(home_dashboard) <= 80);
DO $$ BEGIN
    ALTER TABLE memberships ADD CONSTRAINT memberships_custom_role
        FOREIGN KEY (org_id, custom_role_id) REFERENCES org_roles(org_id, id);
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS member_units (
    account_id uuid NOT NULL REFERENCES local_accounts(id) ON DELETE CASCADE,
    org_id uuid NOT NULL,
    unit_id uuid NOT NULL,
    PRIMARY KEY (account_id, org_id, unit_id),
    FOREIGN KEY (org_id, unit_id) REFERENCES org_units(org_id, id) ON DELETE CASCADE
);

ALTER TABLE assets ADD COLUMN IF NOT EXISTS unit_id uuid;
DO $$ BEGIN
    ALTER TABLE assets ADD CONSTRAINT assets_unit
        FOREIGN KEY (org_id, unit_id) REFERENCES org_units(org_id, id) ON DELETE SET NULL (unit_id);
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
CREATE INDEX IF NOT EXISTS assets_unit_idx ON assets (org_id, unit_id) WHERE unit_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS iam_audit (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS iam_audit_org ON iam_audit (org_id, id DESC);

-- Four-eyes approval for sensitive operations. The person who asked can never decide.
CREATE TABLE IF NOT EXISTS approval_policy (
    org_id uuid PRIMARY KEY REFERENCES organizations(id),
    kinds text[] NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS approvals (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('datasource.delete', 'role.elevate')),
    summary text NOT NULL CHECK (char_length(summary) <= 300),
    payload jsonb NOT NULL,
    requested_by uuid NOT NULL REFERENCES local_accounts(id) ON DELETE CASCADE,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'rejected')),
    decided_by uuid REFERENCES local_accounts(id) ON DELETE SET NULL,
    decided_at timestamptz,
    PRIMARY KEY (org_id, id)
);

-- The interface mode is assigned with the account. A mode a person had chosen before this change is kept.
UPDATE local_accounts a SET experience_mode = p.mode FROM user_preferences p
    WHERE p.account_id = a.id AND p.mode IS NOT NULL;
UPDATE user_preferences SET mode = NULL WHERE mode IS NOT NULL;

-- The calm "nazar" theme (default for new accounts).
ALTER TABLE user_preferences DROP CONSTRAINT IF EXISTS user_preferences_theme_check;
ALTER TABLE user_preferences ADD CONSTRAINT user_preferences_theme_check CHECK (theme IN (
    'nazar', 'cyber-dark', 'cyber-blue', 'cyber-green', 'cyber-purple', 'graphite',
    'enterprise-light', 'oled-black', 'command-center', 'cyberpunk'));
