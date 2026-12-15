-- Telegram bot: a person links their own private chat to their Nazar account with a one-time code.
-- The bot is read-only; it answers with the data of that account's organization only.
CREATE TABLE IF NOT EXISTS telegram_links (
    account_id uuid PRIMARY KEY REFERENCES local_accounts(id) ON DELETE CASCADE,
    chat_id bigint NOT NULL UNIQUE,
    mode text NOT NULL DEFAULT 'professional' CHECK (mode IN ('easy', 'professional', 'expert')),
    locale text NOT NULL DEFAULT 'uz' CHECK (locale IN ('uz', 'ru', 'en')),
    notify boolean NOT NULL DEFAULT true,
    linked_at timestamptz NOT NULL DEFAULT now(),
    -- Alerts and incidents opened after this moment have not been sent to the chat yet.
    notified_until timestamptz NOT NULL DEFAULT now()
);

-- One row: the bot's own heartbeat and public username, so the web can show a working link.
CREATE TABLE IF NOT EXISTS telegram_bot_status (
    id smallint PRIMARY KEY CHECK (id = 1),
    heartbeat_at timestamptz NOT NULL,
    username text CHECK (username IS NULL OR username ~ '^[A-Za-z0-9_]{5,64}$')
);
