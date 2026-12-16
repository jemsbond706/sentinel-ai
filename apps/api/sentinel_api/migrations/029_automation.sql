-- SOAR: automation rules ("when this happens, do that") and the record of every run.
-- Rules act only inside Nazar (incidents, enrichment, playbooks, notifications) or prepare a block proposal that
-- an administrator approves (agent_proposals, tier 2). Nothing here logs in to a device.
CREATE TABLE IF NOT EXISTS automation_rules (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 3 AND 120),
    enabled boolean NOT NULL DEFAULT true,
    trigger text NOT NULL CHECK (trigger IN ('attack', 'device_down', 'incident', 'ai_threat')),
    min_severity text NOT NULL DEFAULT 'high' CHECK (min_severity IN ('low', 'medium', 'high', 'critical')),
    min_events integer NOT NULL DEFAULT 3 CHECK (min_events BETWEEN 1 AND 10000),
    actions text[] NOT NULL CHECK (
        cardinality(actions) BETWEEN 1 AND 5
        AND actions <@ ARRAY['incident', 'enrich', 'playbook', 'notify', 'propose_block']::text[]),
    playbook text CHECK (char_length(playbook) <= 60),
    created_by uuid REFERENCES local_accounts(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    last_fired_at timestamptz,
    fired integer NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id, id),
    UNIQUE (org_id, name)
);

CREATE TABLE IF NOT EXISTS automation_runs (
    org_id uuid NOT NULL REFERENCES organizations(id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    rule_id uuid NOT NULL,
    subject text NOT NULL CHECK (char_length(subject) <= 200),
    started_at timestamptz NOT NULL DEFAULT now(),
    status text NOT NULL CHECK (status IN ('done', 'waiting_approval', 'partial', 'failed')),
    steps jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(steps) = 'array'),
    incident_id uuid,
    PRIMARY KEY (org_id, id),
    -- One run per rule and subject (an attacker per day, an alert, an incident, an AI event).
    UNIQUE (org_id, rule_id, subject),
    FOREIGN KEY (org_id, rule_id) REFERENCES automation_rules(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS automation_runs_recent ON automation_runs (org_id, started_at DESC);
