-- What the measurements suggest about the coming days. Rewritten by every run; never a measurement itself.
CREATE TABLE IF NOT EXISTS forecasts (
    org_id uuid NOT NULL REFERENCES organizations(id),
    kind text NOT NULL,
    subject text NOT NULL,
    subject_id uuid,
    metric text NOT NULL,
    body jsonb NOT NULL,
    made_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, kind, subject, metric)
);
