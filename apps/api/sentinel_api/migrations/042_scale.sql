-- Records are looked up by the device or account they name; without these every such search reads the whole period.
CREATE INDEX IF NOT EXISTS security_events_device ON security_events (org_id, lower(device), occurred_at DESC) WHERE device IS NOT NULL;
CREATE INDEX IF NOT EXISTS security_events_subject ON security_events (org_id, lower(subject), occurred_at DESC) WHERE subject IS NOT NULL;
