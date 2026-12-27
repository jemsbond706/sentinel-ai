-- Where a reading comes from and when it was taken stay with it for good: a simulator never becomes a real figure, and
-- reading an old measurement again does not make it a new one.
-- origin: production, synthetic, or unknown for what was stored before this and cannot be told any more.
ALTER TABLE dc_readings ADD COLUMN IF NOT EXISTS origin text;
ALTER TABLE dc_readings ADD COLUMN IF NOT EXISTS received_at timestamptz;
ALTER TABLE dc_points ADD COLUMN IF NOT EXISTS origin text;
ALTER TABLE dc_points ADD COLUMN IF NOT EXISTS received_at timestamptz;
ALTER TABLE dc_alarms ADD COLUMN IF NOT EXISTS origin text;
ALTER TABLE forecasts ADD COLUMN IF NOT EXISTS origin text;
ALTER TABLE alert_members ADD COLUMN IF NOT EXISTS origin text;
ALTER TABLE alert_groups ADD COLUMN IF NOT EXISTS origin text;
-- Only rows without an origin are touched, so running this again changes nothing. Zabbix and InfluxDB readings were
-- stored with the time of the question instead of the measurement: they are kept, but no longer counted as real.
UPDATE dc_readings r SET origin = CASE WHEN s.synthetic THEN 'synthetic' WHEN s.id IS NULL OR s.protocol IN ('zabbix', 'influxdb') THEN 'unknown' ELSE 'production' END
  FROM dc_points p LEFT JOIN dc_sources s ON s.org_id = p.org_id AND s.id = p.source_id
  WHERE r.origin IS NULL AND p.org_id = r.org_id AND p.equipment_id = r.equipment_id AND p.metric = r.metric;
UPDATE dc_alarms x SET origin = coalesce((SELECT CASE WHEN s.synthetic THEN 'synthetic' WHEN s.id IS NULL OR s.protocol IN ('zabbix', 'influxdb') THEN 'unknown' ELSE 'production' END FROM dc_points p LEFT JOIN dc_sources s ON s.org_id = p.org_id AND s.id = p.source_id
  WHERE p.org_id = x.org_id AND p.equipment_id = x.equipment_id AND p.metric = x.metric), 'unknown') WHERE origin IS NULL;
UPDATE dc_points p SET origin = coalesce((SELECT CASE WHEN s.synthetic THEN 'synthetic' WHEN s.protocol IN ('zabbix', 'influxdb') THEN 'unknown' ELSE 'production' END FROM dc_sources s WHERE s.org_id = p.org_id AND s.id = p.source_id), 'unknown')
  WHERE origin IS NULL AND at IS NOT NULL;
DELETE FROM forecasts WHERE origin IS NULL; -- computed again within the hour
UPDATE alert_members m SET origin = CASE
    WHEN m.source = 'datacenter' THEN coalesce((SELECT CASE WHEN count(DISTINCT x.origin) = 1 THEN min(x.origin) ELSE 'unknown' END FROM dc_alarms x WHERE x.org_id = m.org_id AND x.id::text = ANY(m.refs)), 'unknown')
    WHEN m.source IN ('outage', 'slow') AND EXISTS (SELECT 1 FROM assets a WHERE a.org_id = m.org_id AND a.id = m.asset_id AND a.simulated) THEN 'synthetic'
    ELSE 'production' END WHERE origin IS NULL;
UPDATE alert_groups g SET origin = coalesce((SELECT CASE WHEN count(DISTINCT m.origin) = 1 THEN min(m.origin) ELSE 'unknown' END FROM alert_members m WHERE m.org_id = g.org_id AND m.group_id = g.id), 'unknown') WHERE origin IS NULL;
-- The first draft of 047 labelled some legacy alarms production despite their unknown opening reading.
-- Repair previous runs only where that original reading still proves the classification was untrusted.
-- A newly received production measurement must not be downgraded, even if it uses Zabbix or InfluxDB.
UPDATE dc_alarms x SET origin = 'unknown'
  WHERE x.origin = 'production' AND EXISTS (
    SELECT 1 FROM dc_readings r
    WHERE r.org_id = x.org_id AND r.equipment_id = x.equipment_id AND r.metric = x.metric
      AND r.at = x.opened_at AND r.origin = 'unknown' AND r.received_at IS NULL
  );
UPDATE alert_members m SET origin = 'unknown'
  WHERE m.origin = 'production' AND m.source = 'datacenter' AND EXISTS (
    SELECT 1 FROM dc_alarms x WHERE x.org_id = m.org_id AND x.id::text = ANY(m.refs) AND x.origin = 'unknown'
  );
UPDATE alert_groups g SET origin = 'unknown'
  WHERE g.origin = 'production' AND EXISTS (
    SELECT 1 FROM alert_members m WHERE m.org_id = g.org_id AND m.group_id = g.id AND m.origin = 'unknown'
  );
ALTER TABLE dc_readings ALTER COLUMN received_at SET DEFAULT now();
-- What does not say where it comes from is not counted as real.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['dc_readings', 'dc_alarms', 'forecasts', 'alert_members', 'alert_groups'] LOOP
    EXECUTE format('ALTER TABLE %I ALTER COLUMN origin SET NOT NULL, ALTER COLUMN origin SET DEFAULT ''unknown''', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['dc_readings', 'dc_points', 'dc_alarms', 'forecasts', 'alert_members', 'alert_groups'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = t || '_origin') THEN
      EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK (origin IN (''production'', ''synthetic'', ''unknown''))', t, t || '_origin');
    END IF;
  END LOOP;
END $$;
