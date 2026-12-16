-- Indexes for the live maps, which poll every 10-30 seconds per open page.
-- Collector throughput (/live/system) counts one collector's samples of the last minutes; the primary key starts
-- with asset_id, so without this every poll read the organization's whole sample history.
CREATE INDEX IF NOT EXISTS monitoring_samples_collector
    ON monitoring_samples (org_id, collector_id, observed_at DESC);
-- Whether a device's own address sent logs recently (coverage) and the vendor seen in its latest logs.
CREATE INDEX IF NOT EXISTS syslog_messages_sender
    ON syslog_messages (org_id, sender, received_at DESC);
