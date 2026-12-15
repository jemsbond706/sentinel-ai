-- Telegram attack notices from FortiGate logs: per-chat level and a cursor into syslog_messages.
ALTER TABLE telegram_links ADD COLUMN IF NOT EXISTS attacks text NOT NULL DEFAULT 'high'
    CHECK (attacks IN ('critical', 'high', 'all', 'off'));
-- Last syslog message id already examined for this chat; NULL means "start from now".
ALTER TABLE telegram_links ADD COLUMN IF NOT EXISTS syslog_cursor bigint;
