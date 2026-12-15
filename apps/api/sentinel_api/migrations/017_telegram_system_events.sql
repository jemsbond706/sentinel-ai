-- Telegram notices for device health/operations events from syslog (link, VPN, HA, power, disk, ...).
ALTER TABLE telegram_links ADD COLUMN IF NOT EXISTS system_events text NOT NULL DEFAULT 'important'
    CHECK (system_events IN ('important', 'all', 'off'));
