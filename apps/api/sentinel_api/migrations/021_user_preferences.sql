-- Per-account interface preferences: the server, not a browser cookie, is the source of truth.
-- NULL means "not chosen": mode then falls back to the experience mode assigned with the account,
-- theme to the web default. The cookies the web app keeps are only a cache of these values.
-- The CHECK constraints are named so a later migration can widen them (DROP ... IF EXISTS, then ADD).
CREATE TABLE IF NOT EXISTS user_preferences (
    account_id uuid PRIMARY KEY REFERENCES local_accounts(id) ON DELETE CASCADE,
    mode text CONSTRAINT user_preferences_mode_check
        CHECK (mode IN ('easy', 'professional', 'expert')),
    theme text CONSTRAINT user_preferences_theme_check CHECK (theme IN (
        'cyber-dark', 'cyber-blue', 'cyber-green', 'cyber-purple', 'graphite',
        'enterprise-light', 'oled-black', 'command-center', 'cyberpunk'
    )),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
