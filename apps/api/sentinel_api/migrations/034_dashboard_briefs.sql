-- AI situation brief for the home dashboard: one stored, plain-language summary per
-- (organization, language). The brief is generated on demand from data Nazar already holds;
-- the slow local-model call is cached here so the dashboard renders instantly and a person
-- can refresh it. No raw security data is stored here beyond the small rolled-up facts shown.

CREATE TABLE IF NOT EXISTS dashboard_briefs (
    org_id       uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    locale       text NOT NULL CHECK (locale IN ('uz', 'en', 'ru')),
    generated_at timestamptz NOT NULL DEFAULT now(),
    generated_by uuid,
    posture      text NOT NULL CHECK (posture IN ('good', 'attention', 'critical')),
    headline     text NOT NULL CHECK (char_length(headline) BETWEEN 1 AND 200),
    highlights   jsonb NOT NULL DEFAULT '[]'::jsonb,
    action       text NOT NULL DEFAULT '' CHECK (char_length(action) <= 400),
    facts        jsonb NOT NULL DEFAULT '{}'::jsonb,
    model        text,
    ai_used      boolean NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, locale)
);
