-- AI Agent Command Center: the fifth direction. Additive only; nothing existing is changed except the list of
-- directions a person may be limited to. Rollback: DROP the six cc_ tables and restore the old constraint.

-- A person may be limited to some directions; the command center is now one of them.
ALTER TABLE memberships DROP CONSTRAINT IF EXISTS memberships_workspaces_check;
ALTER TABLE memberships ADD CONSTRAINT memberships_workspaces_check
    CHECK (workspaces <@ ARRAY['system', 'blue', 'red', 'ai', 'command']::text[]);

-- Emergency stop and the mode of the organization's agents. No row means: not stopped, observer.
CREATE TABLE IF NOT EXISTS cc_control (
    org_id uuid PRIMARY KEY REFERENCES organizations (id) ON DELETE CASCADE,
    stopped boolean NOT NULL DEFAULT false,
    stopped_by text CHECK (char_length(stopped_by) <= 120),
    stopped_at timestamptz,
    reason text CHECK (char_length(reason) <= 300),
    mode text NOT NULL DEFAULT 'observer' CHECK (mode IN ('observer', 'advisor', 'supervised')),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- An agent the organization switched off. No row means enabled.
CREATE TABLE IF NOT EXISTS cc_agent_settings (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    agent_id text NOT NULL CHECK (agent_id ~ '^[BSRAG][0-9]{2}$'),
    enabled boolean NOT NULL DEFAULT true,
    updated_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, agent_id)
);

-- One run of one agent. The same (agent, idempotency key) is one task however often it is asked for.
CREATE TABLE IF NOT EXISTS cc_tasks (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    agent_id text NOT NULL CHECK (agent_id ~ '^[BSRAG][0-9]{2}$'),
    state text NOT NULL CHECK (state IN ('QUEUED', 'RUNNING', 'WAITING_INPUT', 'WAITING_APPROVAL', 'RETRYING', 'SUCCEEDED', 'FAILED', 'TIMED_OUT', 'CANCELED', 'SKIPPED', 'BLOCKED')),
    trigger text NOT NULL CHECK (trigger IN ('manual', 'scheduled', 'event')),
    requested_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    requester text CHECK (char_length(requester) <= 120),
    idempotency_key text NOT NULL CHECK (char_length(idempotency_key) BETWEEN 8 AND 64),
    window_hours integer NOT NULL CHECK (window_hours BETWEEN 1 AND 720),
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    error text CHECK (char_length(error) <= 120),
    output jsonb,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, agent_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS cc_tasks_recent ON cc_tasks (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS cc_tasks_agent ON cc_tasks (org_id, agent_id, created_at DESC);

-- What happened to a task, in order. Added to, never changed (roles.py).
CREATE TABLE IF NOT EXISTS cc_task_events (
    org_id uuid NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    task_id uuid NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    kind text NOT NULL CHECK (char_length(kind) <= 40),
    detail jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (org_id, id),
    FOREIGN KEY (org_id, task_id) REFERENCES cc_tasks (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS cc_task_events_task ON cc_task_events (org_id, task_id, id);

-- A proposed action waiting for a person. Nothing executes it: `execution` is what really happened to it.
CREATE TABLE IF NOT EXISTS cc_plans (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    action text NOT NULL CHECK (char_length(action) <= 40),
    target text NOT NULL CHECK (char_length(target) BETWEEN 1 AND 200),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 3 AND 500),
    state text NOT NULL CHECK (state IN ('WAITING_APPROVAL', 'APPROVED', 'REJECTED', 'EXPIRED', 'DENIED')),
    verdict jsonb NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    execution text NOT NULL DEFAULT 'NOT_EXECUTED' CHECK (execution IN ('NOT_EXECUTED')),
    requested_by uuid NOT NULL REFERENCES local_accounts (id),
    requested_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    decided_by uuid REFERENCES local_accounts (id) ON DELETE SET NULL,
    decided_at timestamptz,
    decision_reason text CHECK (char_length(decision_reason) <= 500),
    PRIMARY KEY (org_id, id)
);
CREATE INDEX IF NOT EXISTS cc_plans_recent ON cc_plans (org_id, requested_at DESC);

-- Who did what in the command center. Each entry carries the hash of the one before it; the services can only add.
CREATE TABLE IF NOT EXISTS cc_audit (
    org_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    seq bigint NOT NULL CHECK (seq > 0),
    at timestamptz NOT NULL,
    at_text text NOT NULL,
    actor text NOT NULL CHECK (char_length(actor) <= 120),
    action text NOT NULL CHECK (char_length(action) <= 60),
    detail jsonb NOT NULL DEFAULT '{}',
    prev text NOT NULL CHECK (prev ~ '^[0-9a-f]{64}$'),
    hash text NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (org_id, seq)
);
