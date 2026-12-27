-- User-built dashboards (Kibana-style): a person arranges widgets from a fixed catalog into a
-- layout and saves it. Only the layout is stored here — which widgets, how they are drawn, and in
-- what order and size. The data each widget shows is always read live from the figures Nazar
-- already holds, through GET /custom-dashboards/metrics; no security data is copied into this table.

CREATE TABLE IF NOT EXISTS custom_dashboards (
    org_id      uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    id          uuid NOT NULL DEFAULT gen_random_uuid(),
    name        text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    created_by  uuid,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    -- [{ "id": "w1", "widget": "events_timeline", "viz": "bars", "size": "md" }, ...]
    layout      jsonb NOT NULL DEFAULT '[]'::jsonb,
    PRIMARY KEY (org_id, id)
);

CREATE INDEX IF NOT EXISTS custom_dashboards_org ON custom_dashboards (org_id, updated_at DESC);
