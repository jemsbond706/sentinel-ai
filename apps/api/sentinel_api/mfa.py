"""Second sign-in factor (`/auth/mfa`): time-based codes (RFC 6238), compatible with every authenticator app.

The secret is encrypted with NAZAR_SECRET_KEY, a code works once, and recovery codes are stored only as hashes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Annotated
from urllib.parse import quote

import psycopg
from redis.exceptions import RedisError
from fastapi import APIRouter, Depends
from pydantic import Field, SecretStr

from . import vault
from .auth import BoundedBodyRoute, MFA_MISSING, Account, Bearer, account, mfa_policy, password_ok, limit_attempts, no_cache, revoke_sessions, session_key, unavailable  # fmt: skip
from .common import Strict, fail
from .credentials import digest
from .storage import connect_everyone

router = APIRouter(prefix="/auth/mfa", tags=["authentication"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
STEP = 30
ENROLLMENT_HOURS = 72


def code_at(secret: bytes, step: int) -> str:
    mac = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at : at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def matching_step(secret: bytes, code: str, last: int, clock: float | None = None) -> int | None:  # fmt: skip
    """The step whose code was typed: one step of clock difference is allowed, a used step never again."""
    current = int((clock if clock is not None else time.time()) // STEP)
    for step in (current, current - 1, current + 1):
        if step > last and hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def bound(account_id) -> str:
    return f"mfa:{account_id}"


def required(connection, account_id) -> bool:
    return bool(connection.execute("SELECT 1 FROM account_mfa WHERE account_id = %s AND confirmed_at IS NOT NULL", (account_id,)).fetchone())  # fmt: skip


def verify(connection, account_id, code: str) -> bool:
    """Check and use up a code (or a recovery code) in one transaction."""
    row = connection.execute("SELECT secret, last_step, recovery FROM account_mfa WHERE account_id = %s FOR UPDATE", (account_id,)).fetchone()  # fmt: skip
    if not row:
        return False
    code = code.replace(" ", "").replace("-", "").lower()
    if len(code) == 6 and code.isdigit():
        try:
            secret = base64.b32decode(vault.unseal(row[0], bound(account_id)))
        except vault.VaultError as error:
            raise unavailable() from error
        step = matching_step(secret, code, row[1])
        if step is None:
            return False
        connection.execute("UPDATE account_mfa SET last_step = %s WHERE account_id = %s", (step, account_id))  # fmt: skip
        return True
    hashed = digest(code)
    if hashed not in row[2]:
        return False
    connection.execute("UPDATE account_mfa SET recovery = array_remove(recovery, %s) WHERE account_id = %s", (hashed, account_id))  # fmt: skip
    return True


User = Annotated[Account, Depends(account)]


@router.get("")
def status(user: User) -> dict:
    try:
        with connect_everyone() as connection:
            row = connection.execute("SELECT confirmed_at, cardinality(recovery) FROM account_mfa WHERE account_id = %s", (user.id,)).fetchone()  # fmt: skip
    except psycopg.Error as error:
        raise unavailable() from error
    return {"enabled": bool(row and row[0]), "since": row[0] if row else None, "recovery_left": row[1] if row and row[0] else 0, "available": vault.ready(), "required": demanded(user)}  # fmt: skip


def demanded(user: Account) -> bool:
    """Whether the policy asks this person for a second factor, set up or not."""
    policy = mfa_policy()
    if policy != "admins":
        return policy == "everyone"
    with connect_everyone() as connection:
        return user.platform_operator or bool(connection.execute("SELECT 1 FROM memberships WHERE account_id = %s AND role = 'admin'", (user.id,)).fetchone())  # fmt: skip


def confirm_password(connection, user: Account, password: SecretStr) -> None:
    limit_attempts(user.username)
    row = connection.execute("SELECT auth_source, password_salt, password_hash FROM local_accounts WHERE id = %s", (user.id,)).fetchone()  # fmt: skip
    if not row or not password_ok(
        row[0], user.username, password.get_secret_value(), row[1], row[2]
    ):
        raise fail(403, "wrong_password")


def issue(connection, account_id) -> str:
    """A new enrollment code; an earlier one stops working. It is shown once and stored only as a hash."""
    code = "-".join(secrets.token_hex(2) for _ in range(4))
    connection.execute(
        """INSERT INTO account_mfa_codes (account_id, code_hash, expires_at) VALUES (%s, %s, now() + make_interval(hours => %s))
           ON CONFLICT (account_id) DO UPDATE SET code_hash = EXCLUDED.code_hash, issued_at = now(), expires_at = EXCLUDED.expires_at""",
        (account_id, digest(plain(code)), ENROLLMENT_HOURS),
    )
    return code


def issue_if_due(cursor, account_id) -> str | None:
    """For a person who will have to set up the second factor at the next sign-in. `cursor` returns dictionaries."""
    row = cursor.execute("SELECT " + MFA_MISSING + " AS due FROM local_accounts a WHERE a.id = %(id)s", {"id": account_id, "mfa": mfa_policy()}).fetchone()  # fmt: skip
    return issue(cursor, account_id) if row and row["due"] else None


def plain(code: str) -> str:
    return code.replace(" ", "").replace("-", "").lower()


def check_enrollment(connection, user: Account, code: SecretStr | None) -> None:
    """The password alone may not bind an administrator's account to somebody's phone."""
    if not demanded(user):
        return
    if code is None or not code.get_secret_value().strip():
        raise fail(403, "enrollment_code_required")
    row = connection.execute("SELECT code_hash FROM account_mfa_codes WHERE account_id = %s AND expires_at > now()", (user.id,)).fetchone()  # fmt: skip
    if not row or not hmac.compare_digest(row[0], digest(plain(code.get_secret_value()))):  # fmt: skip
        raise fail(403, "wrong_enrollment_code")


class PasswordOnly(Strict):
    password: SecretStr
    enrollment_code: SecretStr | None = Field(None, max_length=40)


@router.post("/setup")
def setup(payload: PasswordOnly, user: User) -> dict:
    """A new secret, not active until a code from the app has been typed."""
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    try:
        with connect_everyone() as connection:
            confirm_password(connection, user, payload.password)
            if required(connection, user.id):
                raise fail(409, "already_enabled")
            check_enrollment(connection, user, payload.enrollment_code)
            try:
                sealed = vault.seal(secret, bound(user.id))
            except vault.VaultError as error:
                raise fail(409, error.code) from error
            connection.execute(
                "INSERT INTO account_mfa (account_id, secret) VALUES (%s, %s) ON CONFLICT (account_id) DO UPDATE SET secret = EXCLUDED.secret, last_step = 0, recovery = '{}', created_at = now()",
                (user.id, sealed),
            )
    except (psycopg.Error, RedisError) as error:
        raise unavailable() from error
    label = quote(f"NAZAR:{user.username}")
    return {"secret": secret, "uri": f"otpauth://totp/{label}?secret={secret}&issuer=NAZAR&digits=6&period=30"}  # fmt: skip


class Code(Strict):
    code: str = Field(max_length=20)


@router.post("/confirm")
def confirm(payload: Code, user: User, credentials: Bearer) -> dict:
    codes = [secrets.token_hex(5) for _ in range(8)]
    try:
        limit_attempts(user.username)
        with connect_everyone() as connection:
            if required(connection, user.id):
                raise fail(409, "already_enabled")
            if not verify(connection, user.id, payload.code[:20]):
                raise fail(403, "wrong_code")
            connection.execute("UPDATE account_mfa SET confirmed_at = now(), recovery = %s WHERE account_id = %s", ([digest(x) for x in codes], user.id))  # fmt: skip
            connection.execute("DELETE FROM account_mfa_codes WHERE account_id = %s", (user.id,))  # fmt: skip
        revoke_sessions(user.id, keep=session_key(credentials))
    except (psycopg.Error, RedisError) as error:
        raise unavailable() from error
    return {"recovery_codes": codes}


class Disable(Strict):
    password: SecretStr
    code: str


@router.post("/disable", status_code=204)
def disable(payload: Disable, user: User) -> None:
    try:
        if demanded(user):
            raise fail(409, "mfa_policy")
        with connect_everyone() as connection:
            confirm_password(connection, user, payload.password)
            if not verify(connection, user.id, payload.code[:20]):
                raise fail(403, "wrong_code")
            connection.execute("DELETE FROM account_mfa WHERE account_id = %s", (user.id,))  # fmt: skip
    except (psycopg.Error, RedisError) as error:
        raise unavailable() from error
