"""Telegram link management (web side) and the read-only data the bot answers with.

A person links their own private Telegram chat to their Nazar account:
1. In the web Profile they ask for a one-time code (`POST /telegram/link-code`): 8 characters, 10 minutes,
   single use, stored only in Redis.
2. They open the bot with that code (a t.me deep link carries it) and the bot binds the chat.

The bot never acts on anything: it reads the summary of the linked account's own organization, and only
while that account is enabled, has replaced any one-time password and still belongs to an organization.
"""

import secrets
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict
from redis.exceptions import RedisError

from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .credentials import digest
from .inventory import Member
from .storage import connect_postgres, connect_redis

CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L: easy to read aloud
CODE_LENGTH = 8
CODE_SECONDS = 600
CODES_PER_WINDOW = 5
BOT_ONLINE_SECONDS = 120
Mode = Literal["easy", "professional", "expert"]
Locale = Literal["uz", "ru", "en"]

router = APIRouter(
    prefix="/telegram",
    tags=["telegram"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)


def unavailable(error: Exception) -> HTTPException:
    return HTTPException(503, "Service temporarily unavailable")


def code_key(code: str) -> str:
    return "nazar:tg-code:" + digest(code)


def account_code_key(account_id) -> str:
    return f"nazar:tg-code-of:{account_id}"


def new_code() -> str:
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))


CYRILLIC_LOOKALIKES = str.maketrans("АВЕКМНРСТХУЗ", "ABEKMHPCTXY3")


def normalize_code(text: str) -> str | None:
    """Accept what a person types: case and spaces/dashes do not matter. Anything else is not a code."""
    # A Russian keyboard layout gives Cyrillic look-alikes (А, В, Е, К, М, Н, Р, С, Т, Х, У): read them as Latin.
    code = "".join(
        ch for ch in text.upper().translate(CYRILLIC_LOOKALIKES) if ch not in " -"
    )
    if len(code) != CODE_LENGTH or any(ch not in CODE_ALPHABET for ch in code):
        return None
    return code


def bot_status(connection) -> dict:
    row = connection.execute(
        "SELECT heartbeat_at, username FROM telegram_bot_status WHERE id = 1"
    ).fetchone()
    if not row:
        return {"online": False, "username": None}
    online = row[0] >= datetime.now(UTC) - timedelta(seconds=BOT_ONLINE_SECONDS)
    return {"online": online, "username": row[1]}


@router.get("/link")
def link_status(member: Member) -> dict:
    try:
        with connect_postgres() as connection:
            row = connection.execute(
                """SELECT mode, locale, notify, linked_at FROM telegram_links
                   WHERE account_id = %s""",
                (member.actor_id,),
            ).fetchone()
            bot = bot_status(connection)
    except psycopg.Error as error:
        raise unavailable(error) from error
    link = (
        {"mode": row[0], "locale": row[1], "notify": row[2], "linked_at": row[3]}
        if row
        else None
    )
    return {"linked": link is not None, "link": link, "bot": bot}


class CodeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    locale: Locale = "uz"
    mode: Mode = "professional"


@router.post("/link-code", status_code=201)
def link_code(payload: CodeInput, member: Member) -> dict:
    """Issue a single-use code. A new code replaces the previous one of the same account."""
    code = new_code()
    value = f"{member.actor_id}|{payload.locale}|{payload.mode}"
    try:
        with connect_redis() as client:
            window = f"nazar:tg-codes-issued:{member.actor_id}"
            with client.pipeline() as transaction:
                transaction.incr(window)
                transaction.expire(window, CODE_SECONDS, nx=True)
                issued, _ = transaction.execute()
            if issued > CODES_PER_WINDOW:
                raise HTTPException(
                    429, {"code": "too_many_codes"}, headers={"Retry-After": "600"}
                )
            previous = client.get(account_code_key(member.actor_id))
            with client.pipeline() as transaction:
                if previous:
                    transaction.delete(previous)
                transaction.set(code_key(code), value, ex=CODE_SECONDS)
                transaction.set(
                    account_code_key(member.actor_id), code_key(code), ex=CODE_SECONDS
                )
                transaction.execute()
        with connect_postgres() as connection:
            bot = bot_status(connection)
    except (RedisError, psycopg.Error) as error:
        raise unavailable(error) from error
    return {"code": code, "expires_in": CODE_SECONDS, "bot": bot}


def redeem_code(code: str) -> tuple[UUID, str, str] | None:
    """Take a code out of Redis (single use). Returns (account id, locale, mode) or None."""
    with connect_redis() as client:
        value = client.getdel(code_key(code))
        if not value:
            return None
        account_id, locale, mode = value.split("|")
        client.delete(account_code_key(account_id))
    return UUID(account_id), locale, mode


class SettingsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    notify: bool | None = None
    mode: Mode | None = None
    locale: Locale | None = None


@router.patch("/link")
def update_link(payload: SettingsInput, member: Member) -> dict:
    changes = payload.model_dump(exclude_none=True)
    try:
        with connect_postgres() as connection:
            if changes:
                columns = ", ".join(
                    f"{name} = %s" for name in changes
                )  # names come from the model
                updated = connection.execute(
                    f"UPDATE telegram_links SET {columns} WHERE account_id = %s",
                    (*changes.values(), member.actor_id),
                ).rowcount
                if not updated:
                    raise HTTPException(404, {"code": "not_linked"})
    except psycopg.Error as error:
        raise unavailable(error) from error
    return link_status(member)


@router.delete("/link", status_code=204)
def unlink(member: Member) -> None:
    try:
        with connect_postgres() as connection:
            removed = connection.execute(
                "DELETE FROM telegram_links WHERE account_id = %s", (member.actor_id,)
            ).rowcount
    except psycopg.Error as error:
        raise unavailable(error) from error
    if removed:
        write_event(
            member.org_id,
            "auth",
            "telegram.unlinked",
            f"{member.username} unlinked their Telegram chat",
            level="security",
            actor=member.username,
        )


# ---------- read side used by the bot ----------

LINKED = """SELECT t.account_id, t.chat_id, t.mode, t.locale, t.notify, t.notified_until,
                   t.attacks, t.syslog_cursor, t.system_events,
                   a.username, m.org_id, m.role
            FROM telegram_links t
            JOIN local_accounts a ON a.id = t.account_id
            LEFT JOIN memberships m ON m.account_id = t.account_id
            WHERE NOT a.disabled AND NOT a.must_change_password AND m.org_id IS NOT NULL"""


def linked_chat(connection, chat_id: int) -> dict | None:
    """The link of a chat, only while the account may still see its organization."""
    with connection.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(LINKED + " AND t.chat_id = %s", (chat_id,)).fetchone()


def chats_to_notify(connection) -> list[dict]:
    with connection.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(LINKED + " AND t.notify").fetchall()


def bind_chat(
    connection, account_id: UUID, chat_id: int, locale: str, mode: str
) -> dict | None:
    """Bind a chat to an account; a chat or an account has at most one link (the newest wins)."""
    connection.execute("DELETE FROM telegram_links WHERE chat_id = %s", (chat_id,))
    connection.execute(
        """INSERT INTO telegram_links (account_id, chat_id, locale, mode)
           VALUES (%s, %s, %s, %s)
           ON CONFLICT (account_id) DO UPDATE SET chat_id = EXCLUDED.chat_id,
             locale = EXCLUDED.locale, mode = EXCLUDED.mode, linked_at = now(),
             notified_until = now(), syslog_cursor = NULL""",
        (account_id, chat_id, locale, mode),
    )
    return linked_chat(connection, chat_id)


def snapshot(connection, org_id: UUID) -> dict:
    """Everything the bot can say about one organization. Addresses are never included."""
    with connection.cursor(row_factory=dict_row) as cursor:
        counts = cursor.execute(
            """SELECT
                 (SELECT count(*) FROM assets WHERE org_id = %(o)s) AS assets,
                 (SELECT count(*) FROM assets a WHERE a.org_id = %(o)s AND (
                    SELECT s.reachable FROM monitoring_samples s
                    WHERE s.org_id = a.org_id AND s.asset_id = a.id
                    ORDER BY s.observed_at DESC LIMIT 1) = false) AS down,
                 (SELECT count(*) FROM monitoring_alerts
                    WHERE org_id = %(o)s AND resolved_at IS NULL) AS alerts,
                 (SELECT count(*) FROM monitoring_alerts
                    WHERE org_id = %(o)s AND resolved_at IS NULL AND acknowledged_at IS NULL) AS unreviewed,
                 (SELECT count(*) FROM incidents
                    WHERE org_id = %(o)s AND status NOT IN ('resolved', 'closed')) AS incidents,
                 (SELECT count(*) FROM incidents WHERE org_id = %(o)s
                    AND status NOT IN ('resolved', 'closed') AND severity = 'critical') AS critical,
                 (SELECT count(*) FROM vulnerabilities
                    WHERE org_id = %(o)s AND status IN ('open', 'in_progress')) AS vulns,
                 (SELECT count(*) FROM vulnerabilities WHERE org_id = %(o)s
                    AND status IN ('open', 'in_progress') AND due_at <= now()) AS overdue,
                 (SELECT count(*) FROM syslog_messages WHERE org_id = %(o)s
                    AND severity <= 3 AND received_at >= now() - interval '24 hours') AS syslog_errors""",
            {"o": org_id},
        ).fetchone()
        alerts = cursor.execute(
            """SELECT device_name, opened_at, acknowledged_at FROM monitoring_alerts
               WHERE org_id = %s AND resolved_at IS NULL
               ORDER BY (acknowledged_at IS NOT NULL), opened_at LIMIT 10""",
            (org_id,),
        ).fetchall()
        incidents = cursor.execute(
            """SELECT seq, title, severity, status, created_at FROM incidents
               WHERE org_id = %s AND status NOT IN ('resolved', 'closed')
               ORDER BY array_position(ARRAY['critical','high','medium','low'], severity), created_at
               LIMIT 10""",
            (org_id,),
        ).fetchall()
        vulns = cursor.execute(
            """SELECT title, severity, due_at FROM vulnerabilities
               WHERE org_id = %s AND status IN ('open', 'in_progress')
               ORDER BY array_position(ARRAY['critical','high','medium','low'], severity), due_at
               LIMIT 10""",
            (org_id,),
        ).fetchall()
    return {
        **counts,
        "alert_rows": alerts,
        "incident_rows": incidents,
        "vuln_rows": vulns,
    }


def news_since(connection, org_id: UUID, since: datetime) -> dict:
    """Alerts and high/critical incidents opened after `since`, for push notifications."""
    with connection.cursor(row_factory=dict_row) as cursor:
        alerts = cursor.execute(
            """SELECT device_name, opened_at FROM monitoring_alerts
               WHERE org_id = %s AND opened_at > %s ORDER BY opened_at LIMIT 20""",
            (org_id, since),
        ).fetchall()
        incidents = cursor.execute(
            """SELECT seq, title, severity, created_at FROM incidents
               WHERE org_id = %s AND created_at > %s AND severity IN ('critical', 'high')
               ORDER BY created_at LIMIT 20""",
            (org_id, since),
        ).fetchall()
        # Power, cooling and environment of real equipment; a simulator never wakes anybody up.
        rooms = cursor.execute(
            """SELECT e.name, x.metric, x.severity, x.opened_at, x.cleared_at FROM dc_alarms x
               JOIN dc_equipment e ON e.org_id = x.org_id AND e.id = x.equipment_id
               WHERE x.org_id = %(o)s AND x.origin = 'production'
                 AND (x.opened_at > %(s)s AND x.cleared_at IS NULL
                      OR x.cleared_at > %(s)s AND x.opened_at <= %(s)s)
               ORDER BY greatest(x.opened_at, x.cleared_at) LIMIT 20""",
            {"o": org_id, "s": since},
        ).fetchall()
    return {"alerts": alerts, "incidents": incidents, "rooms": rooms}
