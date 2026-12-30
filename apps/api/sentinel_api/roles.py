"""Who may do what in the database. Applied after every migration, so a table added later is covered too.

The owner of the schema only migrates. Every running service signs in with its own account, and none of those is a
superuser, owns a table or may switch row security off:

- `nazar_api`       serves people. While it answers a request of a member, PostgreSQL itself shows only the rows of that
                    member's organization (see storage.py), so a query that forgets `org_id` returns nothing foreign.
                    It can add to the audit tables but not change or delete them, and cannot make a platform operator.
- `nazar_worker`    collector, analyzer and the intelligence worker: all organizations, no passwords, no second factors.
- `nazar_syslog`, `nazar_intel`, `nazar_telegram`, `nazar_webscan`, `nazar_mail`
                    talk to other networks, so each may touch only its own tables.
- `nazar_backup`    reads everything, changes nothing, and hands it only to the encrypted nightly copy.
"""

from __future__ import annotations

import os

from psycopg import sql

API, WORKER = "nazar_api", "nazar_worker"
SYSLOG, INTEL, TELEGRAM, WEBSCAN, MAIL = "nazar_syslog", "nazar_intel", "nazar_telegram", "nazar_webscan", "nazar_mail"  # fmt: skip
# Role -> the variable of the migration service that holds its password.
ROLES = {role: f"{role.upper()}_PASSWORD" for role in (API, WORKER, SYSLOG, INTEL, TELEGRAM, WEBSCAN, MAIL)}  # fmt: skip

BACKUP = "nazar_backup"

# Rows that say who did what. The application adds and reads them; nobody it serves can rewrite them.
APPEND_ONLY = ("activity_anchors", "activity_log_resets", "asset_events", "cc_audit", "cc_task_events", "collector_agent_events", "collector_policy_events", "discovery_audit", "evidence_log", "grc_results", "grc_sync", "iam_audit", "incident_events", "investigation_log", "monitoring_alert_events", "pentest_events", "platform_audit", "scope_events", "vulnerability_events")  # fmt: skip
# Nothing but the API needs these at all.
SECRET_TABLES = ("account_mfa", "account_mfa_codes")
SECRET_COLUMNS = {"local_accounts": ("password_salt", "password_hash")}
FEEDS = ("epss", "intel_feeds", "intel_indicators", "intel_ip", "intel_status", "kb_meta", "kb_standards", "kev", "nvd_cve")  # fmt: skip
# Role -> table -> rights. A right may name its columns.
NARROW: dict[str, dict[str, str]] = {
    SYSLOG: {
        "syslog_sources": "SELECT, UPDATE (received, dropped, refused, last_seen, last_sender, trimmed_at)",
        "syslog_messages": "SELECT, INSERT, DELETE",
        "syslog_receiver_status": "SELECT, INSERT, UPDATE",
    },
    INTEL: {
        **{t: "SELECT, INSERT, UPDATE, DELETE" for t in FEEDS},
        "security_events": "SELECT",
        "vulnerabilities": "SELECT",
    },
    TELEGRAM: {
        **{t: "SELECT" for t in ("assets", "dc_alarms", "dc_equipment", "epss", "incidents", "intel_feeds", "intel_indicators", "kev", "memberships", "monitoring_alerts", "monitoring_samples", "organizations", "syslog_messages", "syslog_sources", "vulnerabilities")},
        "intel_ip": "SELECT, INSERT, UPDATE",
        "telegram_links": "SELECT, INSERT, UPDATE, DELETE",
        "telegram_bot_status": "SELECT, INSERT, UPDATE",
    },
    WEBSCAN: {
        **{t: "SELECT" for t in ("organizations", "scope_authorizations", "scope_targets", "systems")},
        "scope_events": "SELECT, INSERT",
        "web_scans": "SELECT, UPDATE",
        "web_findings": "SELECT, INSERT, UPDATE, DELETE",
        "webscan_worker_status": "SELECT, INSERT, UPDATE",
    },
    MAIL: {
        "alert_groups": "SELECT",
        "alert_members": "SELECT",
        "organizations": "SELECT",
        "mail_settings": "SELECT, UPDATE (cursor_at, last_sent_at, last_error, test_requested_at)",
        "mail_log": "SELECT, INSERT, UPDATE, DELETE",
        "mail_worker_status": "SELECT, INSERT, UPDATE",
    },
}  # fmt: skip
# These see a person's name and state, never the password columns.
READS_ACCOUNTS = (WORKER, TELEGRAM, WEBSCAN)

# '*' is every organization (sign-in, platform operators, background work), otherwise exactly one. Unset is none.
# The sub-selects are evaluated once per statement, not once per row.
TENANT = """(SELECT current_setting('nazar.org', true)) = '*' OR {column} = (SELECT CASE
    WHEN current_setting('nazar.org', true) ~ '^[0-9a-f-]{{36}}$' THEN current_setting('nazar.org', true)::uuid END)"""


def columns(c, table: str) -> list[str]:
    return [r[0] for r in c.execute("SELECT attname FROM pg_attribute WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum", (table,)).fetchall()]  # fmt: skip


def named(names) -> sql.Composable:
    return sql.SQL(", ").join(map(sql.Identifier, names))


def grant(c, rights: str | sql.Composable, table: str, role: str) -> None:
    rights = sql.SQL(rights) if isinstance(rights, str) else rights
    c.execute(sql.SQL("GRANT {} ON {} TO {}").format(rights, sql.Identifier(table), sql.Identifier(role)))  # fmt: skip


def account(c, role: str, variable: str, database: str) -> None:
    who = sql.Identifier(role)
    if not c.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
        c.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(who))
    c.execute(sql.SQL("ALTER ROLE {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").format(who))  # fmt: skip
    if password := os.getenv(variable, ""):
        if len(password) < 24:
            raise RuntimeError(f"{variable} must have at least 24 characters.")
        # Only the verifier travels, so a statement log never holds the password.
        verifier = c.pgconn.encrypt_password(password.encode(), role.encode(), b"scram-sha-256").decode()  # fmt: skip
        c.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(who, sql.Literal(verifier)))  # fmt: skip
    c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database), who))  # fmt: skip
    c.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(who))


def apply(c) -> None:
    """In the transaction of the migration, as the owner of the schema."""
    if not c.execute("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user").fetchone()[0]:  # fmt: skip
        raise RuntimeError("The migration needs the owner account of the database, which may create roles.")  # fmt: skip
    # Roles belong to the whole server; another database of it may be migrated at the same moment.
    c.execute("SELECT pg_advisory_xact_lock(48120402)")
    tables = [r[0] for r in c.execute("SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') ORDER BY 1").fetchall()]  # fmt: skip
    database = c.execute("SELECT current_database()").fetchone()[0]
    c.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    c.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(database)))  # fmt: skip
    for role, variable in {**ROLES, BACKUP: "NAZAR_BACKUP_PASSWORD"}.items():
        account(c, role, variable, database)
    # Row security does not apply to it, otherwise the copy would be missing rows without a word.
    c.execute(sql.SQL("ALTER ROLE {} BYPASSRLS").format(sql.Identifier(BACKUP)))
    c.execute(sql.SQL("GRANT pg_read_all_data TO {}").format(sql.Identifier(BACKUP)))
    for role in ROLES:
        who = sql.Identifier(role)
        c.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(who))  # fmt: skip
        c.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {}").format(who))  # fmt: skip

    for table in tables:
        everything = "SELECT, INSERT, UPDATE, DELETE"
        if table == "local_accounts":
            every = columns(c, table)
            safe = named(x for x in every if x != "platform_operator")
            grant(c, "SELECT, DELETE", table, API)
            grant(c, sql.SQL("INSERT ({0}), UPDATE ({0})").format(safe), table, API)
            shown = named(x for x in every if x not in SECRET_COLUMNS[table])
            for role in READS_ACCOUNTS:
                grant(c, sql.SQL("SELECT ({})").format(shown), table, role)
            continue
        grant(c, "SELECT, INSERT" if table in APPEND_ONLY else everything, table, API)
        if table not in SECRET_TABLES:
            grant(c, "SELECT, INSERT" if table in APPEND_ONLY else everything, table, WORKER)  # fmt: skip
        for role, allowed in NARROW.items():
            if table in allowed:
                grant(c, allowed[table], table, role)

    others = named(r for r in ROLES if r != API)
    for table in tables:
        column = "id" if table == "organizations" else "org_id" if "org_id" in columns(c, table) else None  # fmt: skip
        if not column:
            continue
        name = sql.Identifier(table)
        c.execute(sql.SQL("ALTER TABLE {} ENABLE ROW LEVEL SECURITY").format(name))
        c.execute(sql.SQL("DROP POLICY IF EXISTS nazar_tenant ON {}").format(name))
        c.execute(sql.SQL("DROP POLICY IF EXISTS nazar_background ON {}").format(name))
        c.execute(sql.SQL("CREATE POLICY nazar_tenant ON {} TO {} USING ({})").format(name, sql.Identifier(API), sql.SQL(TENANT).format(column=sql.Identifier(column))))  # fmt: skip
        c.execute(sql.SQL("CREATE POLICY nazar_background ON {} TO {} USING (true)").format(name, others))  # fmt: skip
